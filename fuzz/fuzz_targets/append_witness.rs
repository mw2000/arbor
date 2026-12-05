//! The append guest's private input, decoded exactly as the guest decodes it
//! (postcard), then run through the guest's computation natively.
//!
//! Differential checks:
//! - decode(encode(w)) == w (packed entries round trip);
//! - committed mode: `apply_append` (hashes inside) and
//!   `apply_append_committed` (leaves hashed first, as the guest does) agree;
//! - every receipt `BatchTree` issues verifies against the statement, and fails
//!   for a different entry;
//! - with a policy: a partial state reaches the full state's statement, and
//!   the incremental `Checker` (admission) agrees with `check_batch` (proving).
#![no_main]

use arbor_core::{
    apply_append, apply_append_committed, verify_receipt, AppendWitness, BatchTree, CommittedEntry,
    EntriesNew,
};
use arbor_policy::{check_batch, open_for_batch, Checker, PartialState, State, Window};
use libfuzzer_sys::fuzz_target;

/// Receipts checked per input; each costs a path of hashes.
const RECEIPTS_MAX: u64 = 8;

fuzz_target!(|data: &[u8]| {
    let Ok(witness) = postcard::from_bytes::<AppendWitness>(data) else {
        return;
    };
    let encoded = postcard::to_allocvec(&witness).expect("a decoded witness encodes");
    let again: AppendWitness = postcard::from_bytes(&encoded).expect("re-decodes");
    assert!(again == witness, "round trip changed the witness");

    let Ok(statement) = apply_append(&witness) else {
        return;
    };
    if let EntriesNew::Committed(entries) = &witness.entries_new {
        let leaves: Vec<_> = entries.iter().map(CommittedEntry::leaf).collect();
        let committed = apply_append_committed(&witness, &leaves).expect("same witness");
        assert_eq!(committed, statement);
    }
    assert!(statement.tree_size_new >= statement.tree_size_old);

    let tree = BatchTree::new(&witness);
    let count = statement.tree_size_new - statement.tree_size_old;
    for offset in 0..count.min(RECEIPTS_MAX) {
        let index = statement.tree_size_old + offset;
        let receipt = tree.receipt(&statement, index).expect("index in batch");
        let entry: &[u8] = match &witness.entries_new {
            EntriesNew::Committed(entries) => &entries[offset as usize].entry,
            EntriesNew::Plain(leaves) => &leaves[offset as usize],
        };
        assert!(verify_receipt(&receipt, entry), "own receipt fails");
        let mut other = entry.to_vec();
        other.push(0);
        assert!(
            !verify_receipt(&receipt, &other),
            "receipt opens another entry"
        );
    }

    let Some(policy) = &witness.policy else {
        return;
    };
    // As the guest: a full state, or a partial one by its magic.
    let window = Window {
        not_before: policy.window_not_before,
        not_after: policy.window_not_after,
    };
    let Ok(full) = State::decode(&policy.state_before) else {
        return;
    };
    let EntriesNew::Committed(entries) = &witness.entries_new else {
        return;
    };
    let (salt_before, salt_after) = (&policy.salt_before, &policy.salt_after);
    let proven = check_batch(
        &policy.policy_bytes,
        full.clone(),
        salt_before,
        salt_after,
        window,
        entries,
    );

    // Admission must accept exactly the batches proving accepts.
    if let Ok(mut checker) = Checker::new(&policy.policy_bytes, window) {
        let mut admitted = full.clone();
        let verdict = checker.apply_all(&mut admitted, entries);
        assert_eq!(
            verdict.is_ok(),
            proven.is_ok(),
            "admission and proving disagree"
        );
        if let (Ok(()), Ok((_, after))) = (&verdict, &proven) {
            assert!(admitted == *after, "admission reached another state");
        }
        if verdict.is_err() {
            assert!(admitted == full, "a rejected submission changed the state");
        }
    }

    // The guest's partial state must prove what the full state proves.
    let Ok(partial) = open_for_batch(&policy.policy_bytes, &full, window, entries) else {
        assert!(
            proven.is_err(),
            "opening failed for a batch the full state accepts"
        );
        return;
    };
    let partial = PartialState::decode(&partial.encode()).expect("own encoding decodes");
    let from_partial = check_batch(
        &policy.policy_bytes,
        partial,
        salt_before,
        salt_after,
        window,
        entries,
    );
    assert_eq!(
        from_partial.as_ref().map(|(statement, _)| statement),
        proven.as_ref().map(|(statement, _)| statement),
        "partial and full states prove different statements"
    );
});
