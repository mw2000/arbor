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
    /// The policy in force at the head. `None` means the requirement's
    /// `policy_id`, the one the chain started under; a proven policy
    /// transition sets it.
    pub policy_id: Option<Hash>,
}

impl ChainHead {
    /// The empty log, with the public genesis policy state.
    pub fn genesis() -> Self {
        Self {
            root: arbor_core::empty_tree_root(),
            tree_size: 0,
            policy_state: Some(State::genesis_commitment().0),
            entries_pending: 0,
            policy_id: None,
        }
    }
}

/// The policy the chain starts under. Later proofs check the policy in force
/// at their start: this one, or the one a proven, governance-signed policy
/// transition switched to (see `arbor_policy::transition`).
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
    /// The proof checked a policy other than the one in force.
    PolicyMismatch,
    /// The policy changed without a transition leaf, or the transition's
    /// index is outside the batch.
    PolicyTransition,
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
    let (policy_state, entries_pending, policy_id) = match &rules.policy {
        None => (head.policy_state, head.entries_pending, head.policy_id),
        Some(required) => {
            let checked = step_policy(head, required, statement)?;
            (
                Some(checked.state_after),
                checked.entries_pending,
                Some(checked.policy_id_after),
            )
        }
    };
    Ok(ChainHead {
        root: statement.root_new,
        tree_size: statement.tree_size_new,
        policy_state,
        entries_pending,
        policy_id,
    })
}

fn step_policy(
    head: &ChainHead,
    required: &PolicyRequirement,
    statement: &AppendStatement,
) -> Result<PolicyStatement, ChainErrorKind> {
    let state = head.policy_state.ok_or(ChainErrorKind::PolicyMissing)?;
    let checked = statement.policy.ok_or(ChainErrorKind::PolicyMissing)?;
    if checked.policy_id != head.policy_id.unwrap_or(required.policy_id.0) {
        return Err(ChainErrorKind::PolicyMismatch);
    }
    // The guest switches policy only at a transition leaf it verified.
    match checked.transition_index {
        Some(index) if index >= checked.entry_count => {
            return Err(ChainErrorKind::PolicyTransition)
        }
        None if checked.policy_id_after != checked.policy_id => {
            return Err(ChainErrorKind::PolicyTransition)
        }
        _ => {}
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
    if checked.transition_count > checked.entry_count - checked.manifest_count {
        return Err(ChainErrorKind::EntryCount);
    }
    Ok(checked)
}

/// One proven policy switch, for an audit's policy history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyChange {
    /// The log index of the transition leaf; the leaves after it follow `to`.
    pub leaf_index: u64,
    pub from: Hash,
    pub to: Hash,
}

/// Every policy switch in `statements`, in log order. Call after
/// [`check_links`] accepted them; this only reads the statements.
pub fn policy_changes(statements: &[AppendStatement]) -> Vec<PolicyChange> {
    let mut changes = Vec::new();
    for statement in statements {
        let Some(policy) = statement.policy else {
            continue;
        };
        if let Some(index) = policy.transition_index {
            assert!(u64::from(index) < statement.leaves_appended_count());
            changes.push(PolicyChange {
                leaf_index: statement.tree_size_old + u64::from(index),
                from: policy.policy_id,
                to: policy.policy_id_after,
            });
        }
    }
    changes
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
