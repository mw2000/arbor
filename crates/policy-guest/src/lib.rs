//! A Jolt guest that appends a batch of private entries and checks their policy.
//!
//! This is the measurement harness for `arbor-policy`: it does what the
//! production guest does once the policy hook lands (append the leaves, then
//! run [`arbor_policy::check_batch`] on the same bytes), with cycle markers
//! around each step and each rule. `tests/cycles.rs` traces it and reports
//! cycles per entry for each rule.

#![cfg_attr(feature = "guest", no_std)]

extern crate alloc;

pub mod signatures;

use alloc::vec::Vec;
use arbor_core::{CompactRange, Hash};
use arbor_policy::{
    check_batch_metered, CommittedLeaf, Meter, PartialState, PolicyState, Salt, State, Statement,
    Window, PARTIAL_MAGIC,
};
use serde::{Deserialize, Serialize};

/// Private input: the tree frontier, the entries, the policy, and the state
/// (a full `State` or, as the production guest takes it, a `PartialState`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyAppendInput {
    pub frontier: Vec<Hash>,
    pub tree_size: u64,
    pub entries: Vec<Vec<u8>>,
    /// One nonce per entry for a committed log, whose leaves are
    /// `commit_entry(nonce, entry)` as in the production guest; empty for a
    /// plain log, whose leaves are the entries.
    pub nonces: Vec<[u8; 32]>,
    pub policy: Vec<u8>,
    pub state: Vec<u8>,
    pub salt_before: Salt,
    pub salt_after: Salt,
    pub window: Window,
}

/// Public output: the append statement and the policy statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyAppendOutput {
    pub old_root: Hash,
    pub new_root: Hash,
    pub old_size: u64,
    pub new_size: u64,
    pub policy: Statement,
}

struct CycleMeter;

impl Meter for CycleMeter {
    fn start(&mut self, label: &'static str) {
        jolt::start_cycle_tracking(label);
    }

    fn end(&mut self, label: &'static str) {
        jolt::end_cycle_tracking(label);
    }
}

#[jolt::provable(
    max_input_size = 1048576,
    max_output_size = 4096,
    stack_size = 262144,
    heap_size = 16777216,
    max_trace_length = 16777216
)]
fn append_with_policy(input: PolicyAppendInput) -> PolicyAppendOutput {
    jolt::start_cycle_tracking("append");
    let mut compact = CompactRange::from_parts(input.frontier.clone(), input.tree_size);
    let old_root = compact.root();
    let old_size = compact.size();
    let committed = !input.nonces.is_empty();
    assert!(!committed || input.nonces.len() == input.entries.len());
    jolt::start_cycle_tracking("commit");
    let leaves: Vec<Hash> = input
        .nonces
        .iter()
        .zip(&input.entries)
        .map(|(nonce, entry)| arbor_core::commit_entry(nonce, entry))
        .collect();
    jolt::end_cycle_tracking("commit");
    if committed {
        for leaf in &leaves {
            compact.append(leaf);
        }
    } else {
        for entry in &input.entries {
            compact.append(entry);
        }
    }
    let new_root = compact.root();
    jolt::end_cycle_tracking("append");

    // The same choice as the production guest: a partial state opens only
    // what the batch touches.
    let policy = if input.state.starts_with(&PARTIAL_MAGIC) {
        jolt::start_cycle_tracking("state_decode");
        let state = PartialState::decode(&input.state).expect("state must be canonical");
        jolt::end_cycle_tracking("state_decode");
        check(&input, &leaves, state)
    } else {
        jolt::start_cycle_tracking("state_decode");
        let state = State::decode(&input.state).expect("state must be canonical");
        jolt::end_cycle_tracking("state_decode");
        check(&input, &leaves, state)
    };

    PolicyAppendOutput {
        old_root,
        new_root,
        old_size,
        new_size: compact.size(),
        policy,
    }
}

fn check<S: PolicyState>(input: &PolicyAppendInput, leaves: &[Hash], state: S) -> Statement {
    let committed = !input.nonces.is_empty();
    let opened: Vec<CommittedLeaf<'_>> = input
        .entries
        .iter()
        .zip(leaves)
        .map(|(entry, leaf)| CommittedLeaf {
            entry,
            commitment: *leaf,
        })
        .collect();
    let (salt_before, salt_after) = (&input.salt_before, &input.salt_after);
    let checked = if committed {
        check_batch_metered(
            &input.policy,
            state,
            salt_before,
            salt_after,
            input.window,
            &opened,
            &mut CycleMeter,
        )
    } else {
        check_batch_metered(
            &input.policy,
            state,
            salt_before,
            salt_after,
            input.window,
            &input.entries,
            &mut CycleMeter,
        )
    };
    let (policy, _) = checked.expect("every entry must satisfy the policy");
    policy
}

/// Verifies each signature with a cycle marker around it, for comparing schemes.
#[jolt::provable(
    max_input_size = 65536,
    max_output_size = 4096,
    stack_size = 262144,
    heap_size = 1048576,
    max_trace_length = 16777216
)]
fn verify_signatures(cases: Vec<signatures::SignatureCase>) -> Vec<bool> {
    let mut results = Vec::with_capacity(cases.len());
    for case in &cases {
        let label = case.scheme.label();
        jolt::start_cycle_tracking(label);
        let valid = signatures::verify(case);
        jolt::end_cycle_tracking(label);
        results.push(valid);
    }
    results
}
