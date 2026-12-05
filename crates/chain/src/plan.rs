//! The operator's side: split a batch into chained chunk witnesses.

use arbor_core::{AppendWitness, CompactRange, EntriesNew, PolicyWitness, APPEND_BATCH_LEAVES_MAX};
use arbor_policy::{check_batch, Rejection, Salt, State, Window};

/// The private policy inputs carried from chunk to chunk.
#[derive(Clone, Debug)]
pub struct PolicyCarry {
    pub policy_bytes: Vec<u8>,
    /// The state before the first chunk, hidden under `salt`.
    pub state: State,
    pub salt: Salt,
    /// The window every chunk is checked against.
    pub window: Window,
}

/// Witnesses for each chunk, and where the log stands after the last one.
pub struct ChunkPlan {
    pub witnesses: Vec<AppendWitness>,
    pub tree_after: CompactRange,
    /// The policy state and salt after the last chunk, to carry into the next batch.
    pub policy_after: Option<PolicyCarry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// `chunk_entries` is 0 or above `APPEND_BATCH_LEAVES_MAX`, or there are no entries.
    ChunkSize,
    /// The policy rejects an entry; `index` counts from the start of the batch.
    Policy { index: usize, rejection: Rejection },
}

/// Splits `entries` into chunks of at most `chunk_entries` and builds each
/// chunk's witness, in the same leaf mode. Every chunk is checked natively
/// here, so a batch the policy rejects fails before any proving, and the
/// guest's check of each chunk is certain to pass. `salt_fresh` supplies one
/// new salt per chunk. In committed mode the nonces stay with each entry.
pub fn plan_chunks(
    tree: &CompactRange,
    policy: Option<PolicyCarry>,
    entries: &EntriesNew,
    chunk_entries: usize,
    mut salt_fresh: impl FnMut() -> Salt,
) -> Result<ChunkPlan, PlanError> {
    if chunk_entries == 0 || chunk_entries as u64 > APPEND_BATCH_LEAVES_MAX || entries.is_empty() {
        return Err(PlanError::ChunkSize);
    }
    let chunks: Vec<EntriesNew> = match entries {
        EntriesNew::Committed(all) => all
            .chunks(chunk_entries)
            .map(|chunk| EntriesNew::Committed(chunk.to_vec()))
            .collect(),
        EntriesNew::Plain(all) => all
            .chunks(chunk_entries)
            .map(|chunk| EntriesNew::Plain(chunk.to_vec()))
            .collect(),
    };
    assert_eq!(chunks.len(), entries.len().div_ceil(chunk_entries));
    let mut witnesses = Vec::with_capacity(chunks.len());
    let mut tree = tree.clone();
    let mut policy = policy;
    for (chunk_index, chunk) in chunks.into_iter().enumerate() {
        let policy_witness = match policy.as_mut() {
            None => None,
            Some(carry) => Some(advance(carry, &chunk, salt_fresh()).map_err(|rejection| {
                let index = chunk_index * chunk_entries + rejection_index(&rejection);
                PlanError::Policy { index, rejection }
            })?),
        };
        let frontier_old = tree.frontier().to_vec();
        let tree_size_old = tree.size();
        for leaf in chunk.log_leaves() {
            tree.append(&leaf);
        }
        witnesses.push(AppendWitness {
            frontier_old,
            tree_size_old,
            entries_new: chunk,
            policy: policy_witness,
        });
    }
    Ok(ChunkPlan {
        witnesses,
        tree_after: tree,
        policy_after: policy,
    })
}

/// Checks one chunk, returns its witness, and moves `carry` past it.
fn advance(
    carry: &mut PolicyCarry,
    chunk: &EntriesNew,
    salt_after: Salt,
) -> Result<PolicyWitness, Rejection> {
    let state = carry.state.clone();
    let (bytes, salt, window) = (&carry.policy_bytes, &carry.salt, carry.window);
    // Policies check opened entries; `CommittedEntry::as_ref` is the entry, not the leaf.
    let (_, state_after) = match chunk {
        EntriesNew::Committed(entries) => {
            check_batch(bytes, state, salt, &salt_after, window, entries)?
        }
        EntriesNew::Plain(entries) => {
            check_batch(bytes, state, salt, &salt_after, window, entries)?
        }
    };
    let witness = PolicyWitness {
        policy_bytes: carry.policy_bytes.clone(),
        state_before: guest::open_policy_state(bytes, &carry.state, window, chunk)?,
        salt_before: carry.salt,
        salt_after,
        window_not_before: carry.window.not_before,
        window_not_after: carry.window.not_after,
    };
    carry.state = state_after;
    carry.salt = salt_after;
    Ok(witness)
}

fn rejection_index(rejection: &Rejection) -> usize {
    match rejection {
        Rejection::Entry { index, .. } | Rejection::StateMissing { index, .. } => *index as usize,
        _ => 0,
    }
}
