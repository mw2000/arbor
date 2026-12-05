//! Policy proofs end to end: an operator that proves private batches under a
//! policy, and an auditor that accepts them from the public statement alone.
//!
//! The operator holds every entry, the policy state (last timestamp, ledger
//! balances), and the salts. For each batch it checks the policy natively
//! (so a bad batch fails fast with a reason), then proves the append with the
//! real guest, which runs the same check over the same leaf bytes. The
//! auditor receives only an [`AppendProof`] and checks, in order: the proof,
//! that the log grew from the root it already trusts, that the policy is the
//! one it expects, and that the private state continues from the previous
//! batch's commitment.

use std::time::Instant;

use arbor_core::{
    empty_tree_root, AppendProof, AppendWitness, CommittedEntry, CompactRange, EntriesNew, Hash,
    LeafMode, PolicyWitness,
};
use arbor_policy::{check_batch, Policy, PolicyId, Salt, State, Window};
use arbor_verify::Verifier;
use jolt_sdk::PrivateInput;

/// Where the guest ELF is built and cached across runs.
const GUEST_TARGET_DIR: &str = "/tmp/arbor-guest-targets";

type ProveFn = Box<
    dyn Fn(
        PrivateInput<AppendWitness>,
    ) -> (
        arbor_core::AppendStatement,
        jolt_sdk::RV64IMACProof,
        jolt_sdk::JoltDevice,
    ),
>;

/// Compiles the guest once and returns a prover and the matching verifier.
pub fn setup() -> (ProveFn, Verifier) {
    let started = Instant::now();
    println!("Compiling the guest and preprocessing (once; cached in {GUEST_TARGET_DIR})...");
    let mut program = guest::compile_prove_append(GUEST_TARGET_DIR);
    let shared = guest::preprocess_shared_prove_append(&mut program).expect("preprocess");
    let prover_preprocessing = guest::preprocess_prover_prove_append(shared);
    let verifier = Verifier::from_preprocessing(
        guest::verifier_preprocessing_from_prover_prove_append(&prover_preprocessing),
    );
    let prove = guest::build_prover_prove_append(program, prover_preprocessing);
    println!("  ready in {:.1}s\n", started.elapsed().as_secs_f64());
    (Box::new(prove), verifier)
}

/// The log operator: holds the entries, the policy state, and the salts.
pub struct Operator {
    policy_bytes: Vec<u8>,
    state: State,
    salt: Salt,
    tree: CompactRange,
}

impl Operator {
    /// A fresh log whose policy state starts at the public genesis commitment.
    pub fn new(policy: &Policy) -> Self {
        Self {
            policy_bytes: policy.encode(),
            state: State::default(),
            salt: [0; 32],
            tree: CompactRange::new(),
        }
    }

    /// The private state after every batch so far. Never sent to auditors.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Checks `entries` against the policy without proving. A batch that fails
    /// here has no proof: the guest runs the same check and would panic.
    pub fn check(&self, entries: &[Vec<u8>], window: Window) -> Result<(), String> {
        check_batch(
            &self.policy_bytes,
            self.state.clone(),
            &self.salt,
            &fresh_salt(),
            window,
            entries,
        )
        .map(|_| ())
        .map_err(|rejection| format!("{rejection:?}"))
    }

    /// Proves one batch and advances the tree, state, and salt.
    pub fn prove_batch(
        &mut self,
        prove: &ProveFn,
        entries: Vec<Vec<u8>>,
        window: Window,
    ) -> AppendProof {
        self.check(&entries, window)
            .expect("operator only proves batches that pass");
        let salt_after = fresh_salt();
        // The log stores only commitments; each entry gets a fresh nonce,
        // which the operator keeps to issue its owner a receipt.
        let entries_new = EntriesNew::Committed(
            entries
                .iter()
                .map(|entry| CommittedEntry {
                    nonce: fresh_salt(),
                    entry: entry.clone(),
                })
                .collect(),
        );
        let log_leaves = entries_new.log_leaves();
        let witness = AppendWitness {
            frontier_old: self.tree.frontier().to_vec(),
            tree_size_old: self.tree.size(),
            entries_new,
            policy: Some(PolicyWitness {
                policy_bytes: self.policy_bytes.clone(),
                state_before: self.state.encode(),
                salt_before: self.salt,
                salt_after,
                window_not_before: window.not_before,
                window_not_after: window.not_after,
            }),
        };

        let started = Instant::now();
        let (statement, proof, device) = prove(PrivateInput::new(witness));
        assert!(
            !device.panic,
            "the guest rejected a batch the native check accepted"
        );
        let proof_bytes = jolt_sdk::serialize_verifier_object(&proof).expect("serialize proof");
        println!(
            "  Proved {} entries in {:.1}s ({} KiB proof)",
            entries.len(),
            started.elapsed().as_secs_f64(),
            proof_bytes.len() / 1024
        );

        let (_, state_after) = check_batch(
            &self.policy_bytes,
            self.state.clone(),
            &self.salt,
            &salt_after,
            window,
            &entries,
        )
        .expect("checked above");
        for leaf in &log_leaves {
            self.tree.append(leaf);
        }
        assert_eq!(statement.root_new, self.tree.root());
        self.state = state_after;
        self.salt = salt_after;
        AppendProof::new(statement, proof_bytes)
    }
}

/// The auditor: trusts one root and one policy, and nothing the operator says.
pub struct Auditor {
    verifier: Verifier,
    policy_id: PolicyId,
    root: Hash,
    tree_size: u64,
    state: Hash,
    window_max: Window,
}

impl Auditor {
    /// Starts at the empty log and the genesis policy state.
    pub fn new(verifier: Verifier, policy: &Policy, window_max: Window) -> Self {
        Self {
            verifier,
            policy_id: policy.id(),
            root: empty_tree_root(),
            tree_size: 0,
            state: State::genesis_commitment().0,
            window_max,
        }
    }

    /// Accepts a batch and advances the trusted root and state commitment.
    pub fn accept(&mut self, proof: &AppendProof) -> Result<(), String> {
        let statement = proof.statement;
        let policy = statement.policy.ok_or("the proof checked no policy")?;
        if statement.leaf_mode != LeafMode::Committed {
            return Err("the log stores plain entries, not commitments".into());
        }
        if !self
            .verifier
            .verify_append(proof)
            .map_err(|e| e.to_string())?
        {
            return Err("the zero-knowledge proof does not verify".into());
        }
        if statement.root_old != self.root || statement.tree_size_old != self.tree_size {
            return Err("the batch does not extend the root I trust".into());
        }
        if policy.policy_id != self.policy_id.0 {
            return Err("the batch was checked against a different policy".into());
        }
        if policy.state_before != self.state {
            return Err("the policy state does not continue from the last batch".into());
        }
        if policy.window_not_before < self.window_max.not_before
            || policy.window_not_after > self.window_max.not_after
        {
            return Err("the timestamp window is outside what I accept".into());
        }
        self.root = statement.root_new;
        self.tree_size = statement.tree_size_new;
        self.state = policy.state_after;
        Ok(())
    }
}

fn fresh_salt() -> Salt {
    let mut salt = [0u8; 32];
    getrandom::getrandom(&mut salt).expect("OS randomness");
    salt
}

/// Prints the public statement: everything an auditor learns about a batch.
pub fn print_statement(proof: &AppendProof) {
    let statement = &proof.statement;
    println!("  Public statement (all the auditor sees):");
    println!(
        "    tree {} -> {} leaves, root {} -> {}",
        statement.tree_size_old,
        statement.tree_size_new,
        crate::hex(&statement.root_old),
        crate::hex(&statement.root_new)
    );
    if let Some(policy) = statement.policy {
        println!("    policy_id    {}", crate::hex(&policy.policy_id));
        println!(
            "    state        {} -> {}",
            crate::hex(&policy.state_before),
            crate::hex(&policy.state_after)
        );
        println!(
            "    window       [{}, {}], {} entries checked",
            policy.window_not_before, policy.window_not_after, policy.entry_count
        );
    }
}

/// A key that signs log entries: an HSM or cloud KMS (P-256) or a service's
/// own Ed25519 key.
pub enum EntrySigner {
    P256(p256::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
}

impl EntrySigner {
    /// A deterministic demo key; real deployments use keys in an HSM or KMS.
    pub fn p256_from_seed(seed: u8) -> Self {
        let mut secret = [seed; 32];
        secret[0] = 0x11;
        Self::P256(p256::ecdsa::SigningKey::from_bytes(&secret.into()).expect("valid scalar"))
    }

    pub fn ed25519_from_seed(seed: u8) -> Self {
        Self::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
    }

    /// The key the policy allowlists.
    pub fn public_key(&self) -> arbor_policy::SignerKey {
        match self {
            Self::P256(key) => {
                let point = key.verifying_key().to_encoded_point(false);
                let mut xy = [0u8; 64];
                xy.copy_from_slice(&point.as_bytes()[1..]);
                arbor_policy::SignerKey::P256(xy)
            }
            Self::Ed25519(key) => arbor_policy::SignerKey::Ed25519(key.verifying_key().to_bytes()),
        }
    }

    /// Signs an entry envelope and returns the leaf bytes.
    pub fn sign(&self, entry: &arbor_policy::EntryBuilder) -> Vec<u8> {
        let signer_id = self.public_key().id();
        match self {
            Self::P256(key) => entry.build(&signer_id, |message| {
                use p256::ecdsa::signature::Signer as _;
                let signature: p256::ecdsa::Signature = key.sign(message);
                // KMS signatures may have high s; the policy requires low s.
                arbor_policy::rules::p256::normalize_s(&signature.to_bytes().into())
            }),
            Self::Ed25519(key) => entry.build(&signer_id, |message| {
                use ed25519_dalek::Signer as _;
                key.sign(message).to_bytes()
            }),
        }
    }
}
