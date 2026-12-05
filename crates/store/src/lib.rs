//! Durable storage for Arbor.
//!
//! [`Store`] holds all engine state: the verified checkpoint, proof jobs, proofs, and client
//! submissions. [`SqliteStore`] is the production implementation and [`MemoryStore`] the
//! reference one for tests and the simulator.
//!
//! [`ProofStore`] and [`SqliteProofStore`] are the older standalone proof table, kept for the
//! benchmarks.

pub mod engine;
mod engine_sqlite;
mod sqlite;

pub use engine::{
    Checkpoint, LeafMatch, ManifestOpen, MemoryStore, PolicyCursor, ProofJob, ProofJobState,
    ProofLease, ProofListing, Store, Submission, SubmissionState, SyncCommit,
};
pub use engine_sqlite::{SqliteStore, STORE_SCHEMA_VERSION, STORE_SECONDS, WITNESS_VERSION};
pub use sqlite::SqliteProofStore;

use arbor_core::{AppendProof, Hash};

/// Errors from proof storage operations.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("proof not found for old_size={old_size}, new_size={new_size}")]
    NotFound { old_size: u64, new_size: u64 },

    #[error("job not found: {0}")]
    JobNotFound(String),

    /// The storage device failed. A failed write may or may not have applied.
    #[error("I/O error: {0}")]
    Io(String),

    /// The store was written by a binary with another schema or witness encoding.
    #[error("{0}")]
    Schema(String),

    /// The write conflicts with stored state (a moved checkpoint, a duplicate ID, a full queue).
    #[error("conflict: {0}")]
    Conflict(String),
}

/// Summary of a stored proof (without the full proof blob).
#[derive(Debug, Clone)]
pub struct ProofSummary {
    /// Auto-increment row ID.
    pub id: i64,
    /// Old tree size before the append.
    pub old_size: u64,
    /// New tree size after the append.
    pub new_size: u64,
    /// Old root hash.
    pub old_root: Hash,
    /// New root hash.
    pub new_root: Hash,
    /// Size of the serialized proof in bytes.
    pub proof_bytes_len: usize,
    /// When the proof was stored (Unix timestamp seconds).
    pub created_at: i64,
}

/// Trait for proof storage backends.
///
/// Implementations must be safe to share across threads (`Send + Sync`).
pub trait ProofStore: Send + Sync {
    /// Store an append proof. Overwrites any existing proof for the same
    /// `(old_size, new_size)` pair.
    fn put(&self, proof: &AppendProof) -> Result<(), StoreError>;

    /// Retrieve an append proof by its tree size transition.
    fn get(&self, old_size: u64, new_size: u64) -> Result<AppendProof, StoreError>;

    /// Retrieve an append proof by its row ID.
    fn get_by_id(&self, id: i64) -> Result<AppendProof, StoreError>;

    /// List summaries of all stored proofs, ordered by new_size ascending.
    fn list(&self) -> Result<Vec<ProofSummary>, StoreError>;

    /// Count the number of stored proofs.
    fn count(&self) -> Result<u64, StoreError>;

    /// Delete a proof by its tree size transition. Returns true if a row was deleted.
    fn delete(&self, old_size: u64, new_size: u64) -> Result<bool, StoreError>;
}
