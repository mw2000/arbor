//! Standalone verification for Arbor proofs.
//!
//! - **Append proofs** (format v2): zero-knowledge Jolt proofs that the log
//!   grew from `(root_old, tree_size_old)` to `(root_new, tree_size_new)`.
//!   The verifier sees only the [`AppendStatement`] and the proof; the old
//!   frontier and the new leaves stay with the prover.
//! - **Entry receipts**: an entry owner's inclusion proof against the
//!   `root_new` of a verified statement.
//! - **Disclosure proofs**: zero-knowledge proofs of one fact about the
//!   committed log or policy state (a balance, or totals over a range), which
//!   [`DisclosureVerifier`] checks and [`link_balance`] and [`link_range`] tie to
//!   verified append statements.
//! - **Inclusion and consistency proofs**: plain RFC 6962 Merkle proofs.
//!
//! # Example
//!
//! ```ignore
//! use arbor_verify::Verifier;
//!
//! // An auditor loads the published verifier key (no guest toolchain).
//! let verifier = Verifier::from_key_bytes(&std::fs::read("arbor-verifier.key")?)?;
//! assert!(verifier.verify_append(&append_proof)?);
//! // The proof says only this:
//! let statement = append_proof.statement;
//! ```

// Force linker to include jolt-inlines-sha2 inventory registrations.
extern crate jolt_inlines_sha2;

pub use arbor_core::proof::{ConsistencyProof, InclusionProof};
pub use arbor_core::receipt::{verify_receipt, EntryReceipt};
pub use arbor_core::Hash;
pub use arbor_core::{AppendProof, AppendStatement, APPEND_STATEMENT_VERSION};
pub use disclosure::{link_balance, link_range, DisclosureVerifier, LinkError};

mod disclosure;
pub mod dory_setup;

use jolt_sdk::{JoltVerifierPreprocessing, RV64IMACProof};

/// SHA-256 of the append guest's verifier key (`Verifier::key_id`), derived
/// from the guest ELF and the deterministic Dory setup ([`dory_setup`]).
/// Anyone with this source tree, the pinned toolchain, and the jolt CLI
/// regenerates it; nobody needs a key file from the operator. Changes with
/// every change to guest code: update it in the same commit
/// (`cargo test --release -p arbor-verify --test reproducible_keys -- --ignored` prints the new value).
pub const APPEND_VERIFIER_KEY_ID: &str =
    "6e02ab77cee07167111887acf974230a202d69a75a1df2a46c16f82afb43a0e6";
/// SHA-256 of the disclosure guest's verifier key.
pub const DISCLOSURE_VERIFIER_KEY_ID: &str =
    "158c4fddcb7ad0c30a5e9535dd06411ff1c0cfaf1ebfddf17b816c02b2055399";
/// SHA-256 of the append guest ELF (`arbor-guest`, function `prove_append`).
pub const APPEND_GUEST_ELF_SHA256: &str =
    "64ce5aa0bf64f11a0fd8a93cfa32e7ccb9b0235b73bc5b0f0265253f26355268";
/// SHA-256 of the disclosure guest ELF (`arbor-disclosure`, `prove_disclosure`).
pub const DISCLOSURE_GUEST_ELF_SHA256: &str =
    "ea219320eb502edeb192fb495abc75d66040a1f802c7e2b864a58409569ec9c2";

/// Largest serialized Jolt proof the verifier will decode. ZK append proofs
/// are a few hundred KiB; this bounds allocation on untrusted input.
pub const PROOF_BYTES_MAX: usize = 16 << 20;

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("unsupported append statement version {0} (expected {APPEND_STATEMENT_VERSION})")]
    UnsupportedVersion(u32),

    #[error("unsupported disclosure statement version {0}")]
    UnsupportedDisclosureVersion(u32),

    #[error("statement shrinks the log: tree_size_new < tree_size_old")]
    StatementShrinks,

    #[error("proof is {0} bytes, over the {PROOF_BYTES_MAX}-byte limit")]
    ProofTooLarge(usize),

    #[error("failed to deserialize Jolt proof: {0}")]
    DeserializeProof(String),

    #[error("proof is not zero-knowledge; refusing a proof that may reveal private inputs")]
    NotZeroKnowledge,

    #[error("invalid verifier key: {0}")]
    VerifierKey(String),

    #[error("Jolt verifier setup failed: {0}")]
    Setup(String),

    #[error("Dory setup: {0}")]
    DorySetup(#[from] dory_setup::SetupError),

    #[error("verifier key {actual} is not the pinned {expected}")]
    KeyNotPinned { actual: String, expected: String },
}

type VerifyFn = dyn Fn(AppendStatement, bool, RV64IMACProof) -> Result<(), jolt_sdk::jolt_verifier::VerifierError>
    + Send
    + Sync;

pub(crate) fn check_key_id(actual: String, expected: &str) -> Result<(), VerifyError> {
    if actual != expected {
        return Err(VerifyError::KeyNotPinned {
            actual,
            expected: expected.to_string(),
        });
    }
    Ok(())
}

/// Decodes a serialized Jolt proof from untrusted bytes and refuses any
/// proof made without zero knowledge.
pub(crate) fn decode_zk_proof(proof_bytes: &[u8]) -> Result<RV64IMACProof, VerifyError> {
    if proof_bytes.len() > PROOF_BYTES_MAX {
        return Err(VerifyError::ProofTooLarge(proof_bytes.len()));
    }
    let jolt_proof: RV64IMACProof = jolt_sdk::deserialize_verifier_object(proof_bytes)
        .map_err(|e| VerifyError::DeserializeProof(e.to_string()))?;
    // Jolt verifies clear and ZK proofs alike; only ZK hides the witness.
    let blind_fold = jolt_sdk::jolt_verifier::ZkConfig::BlindFold;
    if !jolt_proof.claims.is_zk() {
        return Err(VerifyError::NotZeroKnowledge);
    }
    if jolt_proof.protocol.zk != blind_fold {
        return Err(VerifyError::NotZeroKnowledge);
    }
    Ok(jolt_proof)
}

/// Verifier for Arbor append proofs.
///
/// Build it once from the guest's verifier preprocessing (the verifier key)
/// and reuse it; each [`Verifier::verify_append`] call is independent.
pub struct Verifier {
    preprocessing: JoltVerifierPreprocessing,
    verify_fn: Box<VerifyFn>,
}

impl Verifier {
    /// Compile the guest and derive the verifier key. Needs the `jolt` CLI
    /// and is slow; auditors should use [`Verifier::from_key_bytes`].
    pub fn new(target_dir: &str) -> Result<Self, VerifyError> {
        dory_setup::install_pinned()?;
        tracing::info!("compiling guest program...");
        let mut program = guest::compile_prove_append(target_dir);
        let shared = guest::preprocess_shared_prove_append(&mut program)
            .map_err(|e| VerifyError::Setup(format!("shared preprocessing failed: {e}")))?;
        let prover = guest::preprocess_prover_prove_append(shared);
        Ok(Self::from_preprocessing(
            guest::verifier_preprocessing_from_prover_prove_append(&prover),
        ))
    }

    /// Build a verifier from verifier preprocessing the caller already has,
    /// for example one derived from the prover's preprocessing.
    pub fn from_preprocessing(preprocessing: JoltVerifierPreprocessing) -> Self {
        let verify_fn = guest::build_verifier_prove_append(preprocessing.clone());
        Self {
            preprocessing,
            verify_fn: Box::new(verify_fn),
        }
    }

    /// Load a verifier key written by [`Verifier::key_bytes`].
    pub fn from_key_bytes(bytes: &[u8]) -> Result<Self, VerifyError> {
        let preprocessing = jolt_sdk::deserialize_verifier_object(bytes)
            .map_err(|e| VerifyError::VerifierKey(e.to_string()))?;
        Ok(Self::from_preprocessing(preprocessing))
    }

    /// The verifier key: the guest's verifier preprocessing, which commits
    /// to the guest program. Publish it, or its [`Verifier::key_id`], so
    /// auditors check proofs against the right program.
    pub fn key_bytes(&self) -> Result<Vec<u8>, VerifyError> {
        jolt_sdk::serialize_verifier_object(&self.preprocessing)
            .map_err(|e| VerifyError::VerifierKey(e.to_string()))
    }

    /// SHA-256 of [`Verifier::key_bytes`], hex encoded.
    pub fn key_id(&self) -> Result<String, VerifyError> {
        use sha2::{Digest, Sha256};
        Ok(dory_setup::hex(&Sha256::digest(self.key_bytes()?)))
    }

    /// Fails unless this key is [`APPEND_VERIFIER_KEY_ID`]: the key anyone
    /// regenerates from this source tree and the public Dory seed.
    pub fn check_pinned(&self) -> Result<(), VerifyError> {
        check_key_id(self.key_id()?, APPEND_VERIFIER_KEY_ID)
    }

    /// Verify an append proof against its public statement only.
    ///
    /// Returns `Ok(true)` when the proof shows the statement holds,
    /// `Ok(false)` when Jolt rejects it, and `Err` for a malformed bundle,
    /// an unsupported version, or a proof made without zero knowledge.
    pub fn verify_append(&self, proof: &AppendProof) -> Result<bool, VerifyError> {
        let statement = proof.statement;
        if statement.version != APPEND_STATEMENT_VERSION {
            return Err(VerifyError::UnsupportedVersion(statement.version));
        }
        if statement.tree_size_new < statement.tree_size_old {
            return Err(VerifyError::StatementShrinks);
        }
        let jolt_proof = decode_zk_proof(&proof.proof_bytes)?;

        // The panic flag is public and must be false: a guest run that
        // rejected its witness proves nothing.
        match (self.verify_fn)(statement, false, jolt_proof) {
            Ok(()) => Ok(true),
            Err(error) => {
                tracing::debug!(%error, "append proof rejected");
                Ok(false)
            }
        }
    }

    /// Verify an entry receipt for `leaf_data`. The caller must already
    /// trust `receipt.statement`, normally by verifying its append proof.
    pub fn verify_receipt(receipt: &EntryReceipt, leaf_data: &[u8]) -> bool {
        verify_receipt(receipt, leaf_data)
    }

    /// Verify a Merkle inclusion proof. `leaf_hash` is the RFC 6962 leaf
    /// hash (`SHA256(0x00 || data)`).
    pub fn verify_inclusion(
        proof: &InclusionProof,
        leaf_hash: &Hash,
        expected_root: &Hash,
    ) -> bool {
        proof.verify(leaf_hash, expected_root)
    }

    /// Verify a Merkle consistency proof.
    pub fn verify_consistency(proof: &ConsistencyProof, old_root: &Hash, new_root: &Hash) -> bool {
        proof.verify(old_root, new_root)
    }
}
