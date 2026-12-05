//! Attesting witness: cosign growth only after an Arbor append proof shows it
//! followed an allowed policy, and sign a separate attestation saying so.
//!
//! A standard cosignature means only "this checkpoint is consistent with what
//! I saw before". An attestation adds "every leaf appended between these two
//! checkpoints was proven, in zero knowledge, to satisfy policy X, and the
//! policy state continues from the last batch I attested".
//!
//! The witness checks, for the chain of proofs covering one transition:
//! - each proof verifies under the configured verifier key ([`AppendVerifier`]),
//! - the proofs link: the first starts at the stored `(size, root)`, each
//!   continues the previous one, and the last ends at the checkpoint's,
//! - every statement has a policy on the allowlist, all the same policy,
//! - the policy state chains: from the last attested `state_after`, or from
//!   the public genesis commitment when the chain starts at an empty log,
//! - the window ends no later than `now + WINDOW_SKEW_S_MAX`.
//!
//! The attestation is a signed note (Ed25519, type 0x01) by a key named
//! `<witness name>/arbor-attestation`, derived from the witness's Ed25519
//! seed, so any signed-note verifier can check it.

use arbor_core::{AppendProof, AppendStatement, Hash};
use arbor_proof_file::ProofFile;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use arbor_tiles::note::{key_id, SIGNATURE_TYPE_ED25519};
use arbor_tiles::{Checkpoint, VerifierKey};

/// Most append proofs one request may chain.
pub const ATTEST_PROOFS_MAX: usize = 16;
/// Most allowlisted policies.
pub const POLICIES_MAX: usize = 64;
/// How far past the witness's clock a policy window may end.
pub const WINDOW_SKEW_S_MAX: u64 = 3600;
/// Suffix of the attestation key name.
pub const ATTESTATION_KEY_SUFFIX: &str = "/arbor-attestation";
const ATTESTATION_SEED_DOMAIN: &[u8] = b"arbor-witness/attestation-key/v1\n";

/// Verifies Arbor append proofs. Production uses `arbor-verify` (feature
/// `jolt`); tests and the simulator use a fake.
pub trait AppendVerifier: Send + Sync {
    /// Hex SHA-256 of the verifier key, as proof files name it.
    fn key_id(&self) -> &str;
    /// `Ok(true)` when the proof verifies, `Ok(false)` when it does not, and
    /// `Err` for a malformed or unsupported proof.
    fn verify(&self, proof: &AppendProof) -> Result<bool, String>;
}

#[cfg(feature = "jolt")]
pub use jolt::JoltVerifier;

#[cfg(feature = "jolt")]
mod jolt {
    use super::AppendVerifier;
    use arbor_core::AppendProof;

    /// `arbor_verify::Verifier` with its key ID computed once.
    pub struct JoltVerifier {
        verifier: arbor_verify::Verifier,
        key_id: String,
    }

    impl JoltVerifier {
        pub fn new(verifier: arbor_verify::Verifier) -> Result<JoltVerifier, String> {
            let key_id = verifier.key_id().map_err(|e| e.to_string())?;
            assert_eq!(key_id.len(), 64);
            Ok(JoltVerifier { verifier, key_id })
        }

        /// Load a verifier key file written by `Verifier::key_bytes`.
        pub fn from_key_bytes(bytes: &[u8]) -> Result<JoltVerifier, String> {
            let verifier =
                arbor_verify::Verifier::from_key_bytes(bytes).map_err(|e| e.to_string())?;
            JoltVerifier::new(verifier)
        }
    }

    impl AppendVerifier for JoltVerifier {
        fn key_id(&self) -> &str {
            &self.key_id
        }

        fn verify(&self, proof: &AppendProof) -> Result<bool, String> {
            self.verifier
                .verify_append(proof)
                .map_err(|e| e.to_string())
        }
    }
}

/// What the witness attests and for which logs.
pub struct AttestConfig {
    pub verifier: Box<dyn AppendVerifier>,
    /// Policy IDs the witness attests to.
    pub policies: Vec<Hash>,
    /// Origins whose growth the witness cosigns only with a valid proof.
    pub require_proof: Vec<String>,
}

impl AttestConfig {
    pub fn check(&self) -> Result<(), String> {
        if self.policies.is_empty() || self.policies.len() > POLICIES_MAX {
            return Err(format!(
                "attesting needs 1 to {POLICIES_MAX} allowed policies"
            ));
        }
        Ok(())
    }
}

/// The policy chain the witness has attested for one log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationHead {
    /// Every leaf from this index to the stored size was attested.
    pub since_size: u64,
    pub policy_id: Hash,
    pub state_after: Hash,
}

/// What a valid chain of proofs establishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested {
    pub head: AttestationHead,
    pub state_before: Hash,
    pub window_not_before: u64,
    pub window_not_after: u64,
    pub proofs_count: usize,
}

/// Check a chain of proofs for the transition `(size_old, root_old)` to the
/// checkpoint. `head` is the stored attestation chain, if it reaches `size_old`.
pub fn check_chain(
    config: &AttestConfig,
    proofs: &[ProofFile],
    size_old: u64,
    root_old: &Hash,
    checkpoint: &Checkpoint,
    head: Option<&AttestationHead>,
    now_s: u64,
) -> Result<Attested, String> {
    if proofs.is_empty() || proofs.len() > ATTEST_PROOFS_MAX {
        return Err(format!("send 1 to {ATTEST_PROOFS_MAX} proofs"));
    }
    assert!(size_old < checkpoint.size);
    let first = first_policy(&proofs[0].statement)?;
    if !config.policies.contains(&first.policy_id) {
        return Err(format!("policy {} is not allowed", hex(&first.policy_id)));
    }
    // Continue the stored chain when it reaches here under the same policy;
    // a chain starting at an empty log must start at the genesis state.
    let continued = head.filter(|h| h.policy_id == first.policy_id);
    let state_expected = match (continued, size_old) {
        (Some(h), _) => Some(h.state_after),
        (None, 0) => Some(arbor_policy::State::genesis_commitment().0),
        (None, _) => None,
    };
    if state_expected.is_some_and(|s| s != first.state_before) {
        return Err("the policy state does not continue the attested chain".into());
    }

    let (mut size, mut root, mut state) = (size_old, *root_old, first.state_before);
    let (mut window_not_before, mut window_not_after) = (u64::MAX, 0);
    for (index, file) in proofs.iter().enumerate() {
        let statement = &file.statement;
        let policy = first_policy(statement)?;
        if statement.tree_size_old != size || statement.root_old != root {
            return Err(format!("proof {index} does not start where the chain is"));
        }
        if policy.policy_id != first.policy_id || policy.state_before != state {
            return Err(format!("proof {index} breaks the policy chain"));
        }
        // The policy must govern this log: its signed entries name its
        // origin, so a policy for another log would let that log's entries
        // replay here.
        let governed = file
            .policy()
            .map_err(|e| format!("proof {index}: {e}"))?
            .expect("first_policy found one")
            .origin;
        if governed != checkpoint.origin {
            return Err(format!(
                "proof {index}'s policy governs log {governed:?}, not {:?}",
                checkpoint.origin
            ));
        }
        if hex(&file.verifier_key_id) != config.verifier.key_id() {
            return Err(format!("proof {index} names another verifier key"));
        }
        if !config.verifier.verify(&file.append_proof())? {
            return Err(format!("proof {index} does not verify"));
        }
        size = statement.tree_size_new;
        root = statement.root_new;
        state = policy.state_after;
        window_not_before = window_not_before.min(policy.window_not_before);
        window_not_after = window_not_after.max(policy.window_not_after);
    }
    if size != checkpoint.size || root != checkpoint.root_hash {
        return Err("the proofs do not end at the checkpoint".into());
    }
    // An attestation says every leaf up to `new` was proven to follow the
    // policy. Entries under a still-open signed manifest are not yet proven
    // signed, so wait for a proof that closes it.
    let last = first_policy(&proofs[proofs.len() - 1].statement)?;
    if last.entries_pending > 0 {
        return Err(format!(
            "{} entries are under an open signed manifest; attest once a proof closes it",
            last.entries_pending
        ));
    }
    if window_not_after > now_s.saturating_add(WINDOW_SKEW_S_MAX) {
        return Err("the policy window ends in the future".into());
    }
    let since_size = continued.map_or(size_old, |h| h.since_size);
    assert!(since_size <= size_old);
    Ok(Attested {
        head: AttestationHead {
            since_size,
            policy_id: first.policy_id,
            state_after: state,
        },
        state_before: first.state_before,
        window_not_before,
        window_not_after,
        proofs_count: proofs.len(),
    })
}

fn first_policy(statement: &AppendStatement) -> Result<arbor_core::PolicyStatement, String> {
    statement
        .policy
        .ok_or_else(|| "a proof checked no policy".to_string())
}

/// The witness's attestation signing key.
pub struct AttestationKey {
    pub name: String,
    signer: Box<dyn crate::Ed25519Signer>,
}

impl AttestationKey {
    /// Derived from the witness's Ed25519 seed so no new key file is needed;
    /// the domain separator keeps it distinct from the cosigning key.
    pub fn derive(witness_name: &str, ed25519_seed: &[u8; 32]) -> AttestationKey {
        let mut hasher = Sha256::new();
        hasher.update(ATTESTATION_SEED_DOMAIN);
        hasher.update(ed25519_seed);
        let seed: [u8; 32] = hasher.finalize().into();
        AttestationKey::new(witness_name, Box::new(SigningKey::from_bytes(&seed)))
    }

    /// An attestation key held elsewhere (an HSM or KMS).
    pub fn new(witness_name: &str, signer: Box<dyn crate::Ed25519Signer>) -> AttestationKey {
        AttestationKey {
            name: format!("{witness_name}{ATTESTATION_KEY_SUFFIX}"),
            signer,
        }
    }

    pub fn verifier_key(&self) -> VerifierKey {
        VerifierKey::ed25519(&self.name, self.signer.public_key()).expect("valid name")
    }

    /// Sign the attestation for a checkpoint transition.
    pub fn sign(
        &self,
        witness_name: &str,
        checkpoint: &Checkpoint,
        size_old: u64,
        root_old: &Hash,
        attested: &Attested,
        verifier_key_id: &str,
        now_s: u64,
    ) -> Result<Vec<u8>, crate::SignerError> {
        let text = attestation_text(
            witness_name,
            checkpoint,
            size_old,
            root_old,
            attested,
            verifier_key_id,
            now_s,
        );
        let public = self.signer.public_key();
        let mut body = key_id(&self.name, SIGNATURE_TYPE_ED25519, &public)
            .to_be_bytes()
            .to_vec();
        body.extend_from_slice(&self.signer.sign(text.as_bytes())?);
        Ok(format!("{text}\n\u{2014} {} {}\n", self.name, BASE64.encode(body)).into_bytes())
    }
}

/// The attestation note text. Line order and spelling are the format.
pub fn attestation_text(
    witness_name: &str,
    checkpoint: &Checkpoint,
    size_old: u64,
    root_old: &Hash,
    attested: &Attested,
    verifier_key_id: &str,
    now_s: u64,
) -> String {
    format!(
        "arbor-attestation/v1\nwitness {witness_name}\norigin {}\ntime {now_s}\n\
         old {size_old} {}\nnew {} {}\nattested-since {}\npolicy {}\nstate {} {}\n\
         window {} {}\nverifier {verifier_key_id}\nproofs {}\n",
        checkpoint.origin,
        BASE64.encode(root_old),
        checkpoint.size,
        BASE64.encode(checkpoint.root_hash),
        attested.head.since_size,
        hex(&attested.head.policy_id),
        BASE64.encode(attested.state_before),
        BASE64.encode(attested.head.state_after),
        attested.window_not_before,
        attested.window_not_after,
        attested.proofs_count,
    )
}

pub use arbor_proof_file::hex;
