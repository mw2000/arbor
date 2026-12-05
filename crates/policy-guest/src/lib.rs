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
use arbor_policy::{check_batch_metered, Meter, Salt, State, Statement, Window};
use serde::{Deserialize, Serialize};

/// Private input: the tree frontier, the entries, the policy, and the state.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyAppendInput {
    pub frontier: Vec<Hash>,
    pub tree_size: u64,
    pub entries: Vec<Vec<u8>>,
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
    let mut compact = CompactRange::from_parts(input.frontier, input.tree_size);
    let old_root = compact.root();
    let old_size = compact.size();
    for entry in &input.entries {
        compact.append(entry);
    }
    let new_root = compact.root();
    jolt::end_cycle_tracking("append");

    jolt::start_cycle_tracking("state_decode");
    let state = State::decode(&input.state).expect("state must be canonical");
    jolt::end_cycle_tracking("state_decode");

    let (policy, _) = check_batch_metered(
        &input.policy,
        state,
        &input.salt_before,
        &input.salt_after,
        input.window,
        &input.entries,
        &mut CycleMeter,
    )
    .expect("every entry must satisfy the policy");

    PolicyAppendOutput {
        old_root,
        new_root,
        old_size,
        new_size: compact.size(),
        policy,
    }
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
