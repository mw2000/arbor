//! Verifying disclosure proofs and linking them to verified append statements.
//!
//! A disclosure proof alone says "this fact holds for the state (or range)
//! named in the claim". It becomes a fact about the audited log only when the
//! claim's commitment or roots are ones the append chain proved, which
//! [`link_balance`] and [`link_range`] check.

use arbor_core::{AppendStatement, LeafMode};
use arbor_disclosure::{
    BalanceClaim, DisclosureProof, DisclosureStatement, RangeClaim, DISCLOSURE_STATEMENT_VERSION,
};
use jolt_sdk::{JoltVerifierPreprocessing, RV64IMACProof};

use crate::{decode_zk_proof, VerifyError};

type VerifyFn = dyn Fn(
        DisclosureStatement,
        bool,
        RV64IMACProof,
    ) -> Result<(), jolt_sdk::jolt_verifier::VerifierError>
    + Send
    + Sync;

/// Verifier for disclosure proofs. The disclosure guest is its own program,
/// so it has its own verifier key, distinct from the append verifier's.
pub struct DisclosureVerifier {
    preprocessing: JoltVerifierPreprocessing,
    verify_fn: Box<VerifyFn>,
}

impl DisclosureVerifier {
    /// Compile the disclosure guest and derive its verifier key. Needs the
    /// `jolt` CLI; auditors should use [`DisclosureVerifier::from_key_bytes`].
    pub fn new(target_dir: &str) -> Result<Self, VerifyError> {
        crate::dory_setup::install_pinned()?;
        let mut program = arbor_disclosure::compile_prove_disclosure(target_dir);
        let shared = arbor_disclosure::preprocess_shared_prove_disclosure(&mut program)
            .map_err(|e| VerifyError::Setup(format!("shared preprocessing failed: {e}")))?;
        let prover = arbor_disclosure::preprocess_prover_prove_disclosure(shared);
        Ok(Self::from_preprocessing(
            arbor_disclosure::verifier_preprocessing_from_prover_prove_disclosure(&prover),
        ))
    }

    pub fn from_preprocessing(preprocessing: JoltVerifierPreprocessing) -> Self {
        let verify_fn = arbor_disclosure::build_verifier_prove_disclosure(preprocessing.clone());
        Self {
            preprocessing,
            verify_fn: Box::new(verify_fn),
        }
    }

    /// Load a verifier key written by [`DisclosureVerifier::key_bytes`].
    pub fn from_key_bytes(bytes: &[u8]) -> Result<Self, VerifyError> {
        let preprocessing = jolt_sdk::deserialize_verifier_object(bytes)
            .map_err(|e| VerifyError::VerifierKey(e.to_string()))?;
        Ok(Self::from_preprocessing(preprocessing))
    }

    /// The verifier key; publish it so auditors check the right program.
    pub fn key_bytes(&self) -> Result<Vec<u8>, VerifyError> {
        jolt_sdk::serialize_verifier_object(&self.preprocessing)
            .map_err(|e| VerifyError::VerifierKey(e.to_string()))
    }

    /// SHA-256 of [`DisclosureVerifier::key_bytes`], hex encoded.
    pub fn key_id(&self) -> Result<String, VerifyError> {
        use sha2::{Digest, Sha256};
        Ok(crate::dory_setup::hex(&Sha256::digest(self.key_bytes()?)))
    }

    /// Fails unless this key is [`crate::DISCLOSURE_VERIFIER_KEY_ID`].
    pub fn check_pinned(&self) -> Result<(), VerifyError> {
        crate::check_key_id(self.key_id()?, crate::DISCLOSURE_VERIFIER_KEY_ID)
    }

    /// Verify a disclosure proof against its statement only. `Ok(true)` means
    /// the claim holds for the state or range it names; link it to the log
    /// with [`link_balance`] or [`link_range`].
    pub fn verify(&self, proof: &DisclosureProof) -> Result<bool, VerifyError> {
        let version = proof.statement.version;
        if version != DISCLOSURE_STATEMENT_VERSION {
            return Err(VerifyError::UnsupportedDisclosureVersion(version));
        }
        let jolt_proof = decode_zk_proof(&proof.proof_bytes)?;
        // The panic flag is public and must be false: the guest panics on any
        // witness that does not support its claim.
        match (self.verify_fn)(proof.statement.clone(), false, jolt_proof) {
            Ok(()) => Ok(true),
            Err(error) => {
                tracing::debug!(%error, "disclosure proof rejected");
                Ok(false)
            }
        }
    }
}

/// Why a verified claim is not about the audited log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    #[error("the append statement has no policy, so it commits to no state")]
    NoPolicy,
    #[error("the claim's state is not the append statement's state_after")]
    StateMismatch,
    #[error("the claim's start is not the first append statement's old checkpoint")]
    StartMismatch,
    #[error("the claim's end is not the last append statement's new checkpoint")]
    EndMismatch,
    #[error("the claim reads leaves in a different mode than the log stores them")]
    LeafModeMismatch,
}

/// Checks that a verified balance claim is about the policy state `batch`
/// left behind, so the balance is the one the ledger rule computed at
/// checkpoint `(batch.root_new, batch.tree_size_new)`.
pub fn link_balance(claim: &BalanceClaim, batch: &AppendStatement) -> Result<(), LinkError> {
    let policy = batch.policy.as_ref().ok_or(LinkError::NoPolicy)?;
    if policy.state_after != claim.state {
        return Err(LinkError::StateMismatch);
    }
    Ok(())
}

/// Checks that a verified range claim covers exactly the leaves appended by a
/// verified chain of append statements from `first` through `last` (one
/// statement may be both), read in the log's leaf mode.
///
/// Totals are complete for that range. A count of zero proves non-membership
/// only when `totals.entries_unreadable` is also zero.
pub fn link_range(
    claim: &RangeClaim,
    first: &AppendStatement,
    last: &AppendStatement,
) -> Result<(), LinkError> {
    assert!(first.tree_size_old <= last.tree_size_new);
    if claim.root_old != first.root_old || claim.tree_size_old != first.tree_size_old {
        return Err(LinkError::StartMismatch);
    }
    if claim.root_new != last.root_new || claim.tree_size_new != last.tree_size_new {
        return Err(LinkError::EndMismatch);
    }
    let modes: [LeafMode; 2] = [first.leaf_mode, last.leaf_mode];
    if modes.iter().any(|mode| *mode != claim.leaf_mode) {
        return Err(LinkError::LeafModeMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbor_core::APPEND_STATEMENT_VERSION;
    use arbor_disclosure::{Filter, Totals};

    fn batch(root_old: u8, root_new: u8, sizes: (u64, u64)) -> AppendStatement {
        AppendStatement {
            version: APPEND_STATEMENT_VERSION,
            root_old: [root_old; 32],
            root_new: [root_new; 32],
            tree_size_old: sizes.0,
            tree_size_new: sizes.1,
            leaf_mode: LeafMode::Committed,
            policy: None,
        }
    }

    fn claim(leaf_mode: LeafMode) -> RangeClaim {
        RangeClaim {
            root_old: [1; 32],
            root_new: [3; 32],
            tree_size_old: 0,
            tree_size_new: 9,
            leaf_mode,
            filter: Filter::ANY,
            totals: Totals::default(),
        }
    }

    #[test]
    fn range_links_only_to_its_exact_span_and_leaf_mode() {
        let first = batch(1, 2, (0, 4));
        let last = batch(2, 3, (4, 9));
        assert_eq!(
            link_range(&claim(LeafMode::Committed), &first, &last),
            Ok(())
        );
        // Reading a committed log as plain makes every leaf unreadable and
        // every count zero; such a claim must not link.
        assert_eq!(
            link_range(&claim(LeafMode::Plain), &first, &last),
            Err(LinkError::LeafModeMismatch)
        );
        assert_eq!(
            link_range(&claim(LeafMode::Committed), &last, &last),
            Err(LinkError::StartMismatch)
        );
        assert_eq!(
            link_range(&claim(LeafMode::Committed), &first, &first),
            Err(LinkError::EndMismatch)
        );
    }
}
