#![cfg_attr(feature = "guest", no_std)]

//! Jolt guest program for Arbor append proofs (format v2).
//!
//! `prove_append` takes the old frontier, the new leaves, and the optional
//! policy inputs as a Jolt `PrivateInput`, so the verifier never receives
//! them, and returns only the public [`AppendStatement`]. Hosts must enable
//! the `zk` feature on `jolt-sdk`; with it the proof is zero-knowledge
//! (BlindFold) and hides the private input cryptographically. Without it the
//! guest does not compile on the host.
//!
//! # Policy hook
//!
//! When the witness carries a [`PolicyWitness`], [`append_checked`] runs
//! `arbor_policy::check_batch` over the opened entries and puts the resulting
//! [`PolicyStatement`] in the public statement. In committed mode the guest
//! recomputes each appended leaf as `commit_entry(nonce, entry)` from the
//! same entry bytes the policy sees, so the log's commitments and the
//! policed entries cannot diverge. A batch
//! the policy rejects panics, so no proof of it exists. Without a policy
//! witness the statement's `policy` is `None`.

extern crate alloc;
use alloc::vec::Vec;
// Registers the P-256, secp256k1, and BLAKE3 inlines on hosts; see Cargo.toml.
#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
extern crate jolt_inlines_blake3;
#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
extern crate jolt_inlines_p256;
#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
extern crate jolt_inlines_secp256k1;

pub use arbor_core::{
    apply_append, AppendProof, AppendStatement, AppendWitness, CommittedEntry, EntriesNew,
    LeafMode, PolicyStatement, PolicyWitness,
};

/// Bytes the private witness may occupy (postcard encoding). Bounds the
/// batch: about 4,000 leaves of 256 bytes, or 65,536 leaves of 12 bytes.
pub const WITNESS_BYTES_MAX: u64 = 1 << 20;

/// Why the guest rejects a witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestError {
    Append(arbor_core::AppendError),
    /// The policy state bytes are neither a canonical `arbor_policy::State`
    /// nor a well-formed `arbor_policy::PartialState`.
    PolicyState(arbor_policy::DecodeError),
    /// The policy rejected the batch (bad policy, window, or an entry).
    Policy(arbor_policy::Rejection),
}

/// The guest's whole computation, also callable natively: append the leaves,
/// then, when the witness has a policy, check the same leaves against it.
pub fn append_checked(witness: &AppendWitness) -> Result<AppendStatement, GuestError> {
    // Committed leaves are hashed once: the tree appends them and signed
    // manifests chain them, so both see the same commitments.
    let leaves: Vec<arbor_core::Hash> = match &witness.entries_new {
        EntriesNew::Committed(entries) => entries.iter().map(CommittedEntry::leaf).collect(),
        EntriesNew::Plain(_) => Vec::new(),
    };
    let mut statement = match &witness.entries_new {
        EntriesNew::Committed(_) => arbor_core::apply_append_committed(witness, &leaves),
        EntriesNew::Plain(_) => apply_append(witness),
    }
    .map_err(GuestError::Append)?;
    let Some(policy) = &witness.policy else {
        assert!(statement.policy.is_none());
        return Ok(statement);
    };
    // A partial state opens only the accounts this batch touches; a full
    // state costs a hash per account and stays accepted for small states.
    let state_bytes = &policy.state_before;
    let checked = if state_bytes.starts_with(&arbor_policy::PARTIAL_MAGIC) {
        let state =
            arbor_policy::PartialState::decode(state_bytes).map_err(GuestError::PolicyState)?;
        check_policy(policy, state, &witness.entries_new, &leaves)?
    } else {
        let state = arbor_policy::State::decode(state_bytes).map_err(GuestError::PolicyState)?;
        check_policy(policy, state, &witness.entries_new, &leaves)?
    };
    assert_eq!(
        u64::from(checked.entry_count),
        statement.leaves_appended_count()
    );
    assert!(checked.manifest_count <= checked.entry_count);
    assert!(checked.transition_count <= checked.entry_count - checked.manifest_count);
    assert!(checked.transition_index.is_none() || checked.transition_count >= 1);
    assert!(checked
        .transition_index
        .is_none_or(|index| index < checked.entry_count));
    assert!(checked.transition_index.is_some() || checked.policy_id_after == checked.policy_id);
    statement.policy = Some(PolicyStatement {
        policy_id: checked.policy_id.0,
        state_before: checked.state_before.0,
        state_after: checked.state_after.0,
        window_not_before: checked.window.not_before,
        window_not_after: checked.window.not_after,
        entry_count: checked.entry_count,
        manifest_count: checked.manifest_count,
        transition_count: checked.transition_count,
        policy_id_after: checked.policy_id_after.0,
        transition_index: checked.transition_index,
        pending_policy_id: checked.pending.map(|p| p.policy_id),
        pending_effective_time: checked.pending.map_or(0, |p| p.effective_time),
        entries_pending: checked.entries_pending,
    });
    Ok(statement)
}

/// The `PolicyWitness::state_before` bytes for checking `entries_new`
/// against `state`: a partial state that opens only the accounts the check
/// touches, so the guest's cost grows with those accounts times the tree
/// depth instead of with the whole state. Fails as the check itself would.
pub fn open_policy_state(
    policy_bytes: &[u8],
    state: &arbor_policy::State,
    window: arbor_policy::Window,
    entries_new: &EntriesNew,
) -> Result<Vec<u8>, arbor_policy::Rejection> {
    let partial = match entries_new {
        EntriesNew::Committed(entries) => {
            arbor_policy::open_for_batch(policy_bytes, state, window, entries)
        }
        EntriesNew::Plain(entries) => {
            arbor_policy::open_for_batch(policy_bytes, state, window, entries)
        }
    }?;
    Ok(partial.encode())
}

/// Runs the policy over the batch's entries, opened from their commitments
/// in committed mode.
fn check_policy<S: arbor_policy::PolicyState>(
    policy: &PolicyWitness,
    state: S,
    entries_new: &EntriesNew,
    leaves: &[arbor_core::Hash],
) -> Result<arbor_policy::Statement, GuestError> {
    let window = arbor_policy::Window {
        not_before: policy.window_not_before,
        not_after: policy.window_not_after,
    };
    let (salt_before, salt_after) = (&policy.salt_before, &policy.salt_after);
    let bytes = &policy.policy_bytes;
    let (checked, _state_after) = match entries_new {
        EntriesNew::Committed(entries) => {
            let opened: Vec<arbor_policy::CommittedLeaf<'_>> = entries
                .iter()
                .zip(leaves)
                .map(|(entry, leaf)| arbor_policy::CommittedLeaf {
                    entry: &entry.entry,
                    commitment: *leaf,
                })
                .collect();
            arbor_policy::check_batch(bytes, state, salt_before, salt_after, window, &opened)
        }
        EntriesNew::Plain(leaves) => {
            arbor_policy::check_batch(bytes, state, salt_before, salt_after, window, leaves)
        }
    }
    .map_err(GuestError::Policy)?;
    Ok(checked)
}

/// Prove that appending the witness's leaves to the tree its frontier
/// describes, under its policy if any, yields the returned statement.
///
/// The old root is recomputed from the private frontier, which binds the
/// frontier to the public `root_old`. A witness that is malformed or that
/// the policy rejects panics, and no valid proof exists for a panicking run.
#[jolt::provable(
    max_input_size = 4096,
    max_output_size = 4096,
    max_untrusted_advice_size = 1048576,
    stack_size = 65536,
    heap_size = 4194304,
    max_trace_length = 16777216
)]
fn prove_append(witness: jolt::PrivateInput<AppendWitness>) -> AppendStatement {
    match append_checked(&witness) {
        Ok(statement) => statement,
        // The panic message is not public, but keep it free of leaf data.
        Err(_) => panic!("invalid append witness"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbor_core::CompactRange;
    use arbor_policy::{EntryBuilder, OriginId, Policy, State, TimeRule, Violation};

    const ORIGIN: &str = "example.com/guest";

    /// Unsigned: the policy below has no signer rule, so no sequence number either.
    fn entry(timestamp: u64) -> Vec<u8> {
        EntryBuilder::new(OriginId::of(ORIGIN), 0, timestamp).build(&[0; 32], |_| [0; 64])
    }

    fn time_policy_witness(timestamps: &[u64]) -> AppendWitness {
        let policy = Policy {
            time: Some(TimeRule { strict: true }),
            ..Policy::new(ORIGIN)
        };
        AppendWitness {
            frontier_old: vec![],
            tree_size_old: 0,
            entries_new: EntriesNew::Committed(
                timestamps
                    .iter()
                    .map(|t| CommittedEntry {
                        nonce: [*t as u8; 32],
                        entry: entry(*t),
                    })
                    .collect(),
            ),
            policy: Some(PolicyWitness {
                policy_bytes: policy.encode(),
                state_before: State::default().encode(),
                salt_before: [0; 32],
                salt_after: [9; 32],
                window_not_before: 100,
                window_not_after: 200,
            }),
        }
    }

    fn opened_entries(witness: &AppendWitness) -> Vec<Vec<u8>> {
        let EntriesNew::Committed(entries) = &witness.entries_new else {
            panic!("committed witness expected")
        };
        entries.iter().map(|e| e.entry.clone()).collect()
    }

    #[test]
    fn committed_policy_run_appends_commitments_of_policed_entries() {
        let witness = time_policy_witness(&[100, 150, 200]);
        let statement = append_checked(&witness).unwrap();
        assert_eq!(statement.leaf_mode, LeafMode::Committed);
        let mut compact = CompactRange::new();
        for (t, opened) in [100u64, 150, 200].iter().zip(opened_entries(&witness)) {
            compact.append(&arbor_core::commit_entry(&[*t as u8; 32], &opened));
        }
        assert_eq!(statement.root_new, compact.root());
        assert_eq!(statement.policy.unwrap().entry_count, 3);
    }

    #[test]
    fn native_run_matches_compact_range() {
        let mut compact = CompactRange::new();
        compact.append(b"a");
        let witness = AppendWitness {
            frontier_old: compact.frontier().to_vec(),
            tree_size_old: compact.size(),
            entries_new: EntriesNew::Plain(vec![b"b".to_vec(), b"c".to_vec()]),
            policy: None,
        };
        let root_old = compact.root();
        compact.append(b"b");
        compact.append(b"c");

        let statement = prove_append(jolt::PrivateInput::new(witness));
        assert_eq!(statement.root_old, root_old);
        assert_eq!(statement.root_new, compact.root());
        assert_eq!((statement.tree_size_old, statement.tree_size_new), (1, 3));
        assert_eq!(statement.policy, None);
    }

    #[test]
    fn policy_statement_matches_policy_engine() {
        let witness = time_policy_witness(&[100, 150, 200]);
        let statement = append_checked(&witness).unwrap();
        let policy = statement.policy.unwrap();

        let pw = witness.policy.as_ref().unwrap();
        let window = arbor_policy::Window {
            not_before: 100,
            not_after: 200,
        };
        let (expected, _) = arbor_policy::check_batch(
            &pw.policy_bytes,
            State::default(),
            &pw.salt_before,
            &pw.salt_after,
            window,
            &opened_entries(&witness),
        )
        .unwrap();
        assert_eq!(policy.policy_id, expected.policy_id.0);
        assert_eq!(policy.state_before, State::genesis_commitment().0);
        assert_eq!(policy.state_after, expected.state_after.0);
        assert_ne!(policy.state_after, policy.state_before);
        assert_eq!(
            (policy.window_not_before, policy.window_not_after),
            (100, 200)
        );
        assert_eq!(policy.entry_count, 3);
        // The tree part is unchanged by the policy.
        let mut no_policy = witness.clone();
        no_policy.policy = None;
        let plain = append_checked(&no_policy).unwrap();
        assert_eq!(plain.root_new, statement.root_new);
    }

    #[test]
    fn policy_violation_is_rejected() {
        // 150 then 120 breaks strict monotonicity at entry 1.
        let witness = time_policy_witness(&[150, 120]);
        assert_eq!(
            append_checked(&witness),
            Err(GuestError::Policy(arbor_policy::Rejection::Entry {
                index: 1,
                violation: Violation::TimestampNotMonotonic,
            }))
        );
    }

    #[test]
    #[should_panic(expected = "invalid append witness")]
    fn policy_violation_panics_in_guest_function() {
        let witness = time_policy_witness(&[201]);
        prove_append(jolt::PrivateInput::new(witness));
    }

    #[test]
    #[should_panic(expected = "invalid append witness")]
    fn malformed_frontier_panics() {
        let witness = AppendWitness {
            frontier_old: vec![],
            tree_size_old: 3,
            entries_new: EntriesNew::Committed(vec![]),
            policy: None,
        };
        prove_append(jolt::PrivateInput::new(witness));
    }
}
