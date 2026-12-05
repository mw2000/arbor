//! The auditor's chain check.

use arbor_core::{
    AppendProof, AppendStatement, Hash, LeafMode, PolicyStatement, APPEND_STATEMENT_VERSION,
};
use arbor_policy::{PolicyId, State, Window};
use arbor_verify::Verifier;

use crate::CHAIN_PROOFS_MAX;

/// What the auditor already trusts: the log's root and size, and, for a
/// policed log, the commitment to its private policy state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainHead {
    pub root: Hash,
    pub tree_size: u64,
    /// `None` for a log checked without a policy.
    pub policy_state: Option<Hash>,
    /// Entries at the end of the log covered by a signed manifest whose
    /// digest is not yet checked (the last proof's `entries_pending`). They
    /// are not yet proven signed; an auditor claiming "every entry was
    /// signed" must require 0 at the head it reports.
    pub entries_pending: u32,
}

impl ChainHead {
    /// The empty log, with the public genesis policy state.
    pub fn genesis() -> Self {
        Self {
            root: arbor_core::empty_tree_root(),
            tree_size: 0,
            policy_state: Some(State::genesis_commitment().0),
            entries_pending: 0,
        }
    }
}

/// The policy every proof in the chain must have checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyRequirement {
    pub policy_id: PolicyId,
    /// Every proof's window must lie inside this one.
    pub window: Window,
}

/// What every proof in a chain must show, beyond linking to the one before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainRules {
    /// Private logs require `LeafMode::Committed`: plain leaves are readable by anyone.
    pub leaf_mode: LeafMode,
    /// `None` checks the tree only and ignores any policy statement.
    pub policy: Option<PolicyRequirement>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainErrorKind {
    /// No proofs, or more than `CHAIN_PROOFS_MAX`.
    Length,
    UnsupportedVersion,
    /// The proof appended leaves in a different `LeafMode` than required.
    LeafModeMismatch,
    /// `root_old` or `tree_size_old` is not the current head.
    RootNotLinked,
    /// `tree_size_new` is below `tree_size_old`.
    Shrinks,
    /// A policy is required and the proof checked none, or the head has no state.
    PolicyMissing,
    /// The proof checked a different policy.
    PolicyMismatch,
    /// `state_before` is not the previous `state_after`.
    StateNotLinked,
    /// The proof's window is inverted or outside the required window.
    WindowOutside,
    /// `entry_count` differs from the number of appended leaves, or
    /// `manifest_count` exceeds it.
    EntryCount,
    /// The ZK proof does not verify, or is malformed.
    ProofInvalid,
}

/// The first proof that breaks the chain, by position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainError {
    pub index: usize,
    pub kind: ChainErrorKind,
}

/// Checks that `statements` extend `head` one after another under `rules`,
/// and returns the new head. Pure: verifies no proof. Use it to reject a bad
/// sequence before paying for proof verification, or when proofs were
/// verified elsewhere.
pub fn check_links(
    head: &ChainHead,
    rules: &ChainRules,
    statements: &[AppendStatement],
) -> Result<ChainHead, ChainError> {
    if statements.is_empty() || statements.len() > CHAIN_PROOFS_MAX {
        return Err(ChainError {
            index: 0,
            kind: ChainErrorKind::Length,
        });
    }
    let mut head = *head;
    for (index, statement) in statements.iter().enumerate() {
        head = step(&head, rules, statement).map_err(|kind| ChainError { index, kind })?;
    }
    assert!(head.tree_size >= statements[0].tree_size_old);
    Ok(head)
}

fn step(
    head: &ChainHead,
    rules: &ChainRules,
    statement: &AppendStatement,
) -> Result<ChainHead, ChainErrorKind> {
    if statement.version != APPEND_STATEMENT_VERSION {
        return Err(ChainErrorKind::UnsupportedVersion);
    }
    if statement.leaf_mode != rules.leaf_mode {
        return Err(ChainErrorKind::LeafModeMismatch);
    }
    if statement.root_old != head.root || statement.tree_size_old != head.tree_size {
        return Err(ChainErrorKind::RootNotLinked);
    }
    if statement.tree_size_new < statement.tree_size_old {
        return Err(ChainErrorKind::Shrinks);
    }
    let (policy_state, entries_pending) = match &rules.policy {
        None => (head.policy_state, head.entries_pending),
        Some(required) => {
            let checked = step_policy(head, required, statement)?;
            (Some(checked.state_after), checked.entries_pending)
        }
    };
    Ok(ChainHead {
        root: statement.root_new,
        tree_size: statement.tree_size_new,
        policy_state,
        entries_pending,
    })
}

fn step_policy(
    head: &ChainHead,
    required: &PolicyRequirement,
    statement: &AppendStatement,
) -> Result<PolicyStatement, ChainErrorKind> {
    let state = head.policy_state.ok_or(ChainErrorKind::PolicyMissing)?;
    let checked = statement.policy.ok_or(ChainErrorKind::PolicyMissing)?;
    if checked.policy_id != required.policy_id.0 {
        return Err(ChainErrorKind::PolicyMismatch);
    }
    if checked.state_before != state {
        return Err(ChainErrorKind::StateNotLinked);
    }
    let inside = required.window.not_before <= checked.window_not_before
        && checked.window_not_before <= checked.window_not_after
        && checked.window_not_after <= required.window.not_after;
    if !inside {
        return Err(ChainErrorKind::WindowOutside);
    }
    if u64::from(checked.entry_count) != statement.leaves_appended_count() {
        return Err(ChainErrorKind::EntryCount);
    }
    if checked.manifest_count > checked.entry_count {
        return Err(ChainErrorKind::EntryCount);
    }
    Ok(checked)
}

/// Checks the links of `proofs` from `head`, then verifies every proof, and
/// returns the new head. The links go first so a broken sequence costs no
/// verification.
pub fn verify_chain(
    verifier: &Verifier,
    head: &ChainHead,
    rules: &ChainRules,
    proofs: &[AppendProof],
) -> Result<ChainHead, ChainError> {
    let statements: Vec<AppendStatement> = proofs.iter().map(|proof| proof.statement).collect();
    let head_new = check_links(head, rules, &statements)?;
    for (index, proof) in proofs.iter().enumerate() {
        let invalid = ChainError {
            index,
            kind: ChainErrorKind::ProofInvalid,
        };
        if !verifier.verify_append(proof).map_err(|_| invalid)? {
            return Err(invalid);
        }
    }
    Ok(head_new)
}
