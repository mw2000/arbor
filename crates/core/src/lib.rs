#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod append;
mod commitment;
mod compact_merkle;
mod hash;
pub mod proof;
pub mod receipt;

pub use append::{
    apply_append, apply_append_committed, AppendError, AppendProof, AppendStatement, AppendWitness,
    CommittedEntry, EntriesNew, LeafMode, PolicyStatement, PolicyWitness, APPEND_BATCH_LEAVES_MAX,
    APPEND_STATEMENT_VERSION,
};
pub use commitment::{
    commit_entry, Nonce, ENTRY_BYTES_MAX, LEAF_COMMITMENT_CONTEXT, LEAF_COMMITMENT_KEY,
};
pub use compact_merkle::CompactRange;
pub use hash::{empty_tree_root, hash_node, hash_rfc6962_leaf};
pub use proof::{verify_consistency, verify_inclusion, ConsistencyProof, InclusionProof};
pub use receipt::{verify_receipt, BatchTree, EntryReceipt};

/// Hash output size in bytes (SHA-256).
pub const HASH_BYTES: usize = 32;

pub type Hash = [u8; HASH_BYTES];
