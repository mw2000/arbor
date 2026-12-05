//! What Arbor needs from a transparency log.
//!
//! [`LogBackend`] is the only interface the Arbor engine uses to talk to a log. Trillian
//! (`arbor-trillian`) and C2SP tlog-tiles (`arbor-tiles`) implement it, and the deterministic
//! simulator (`arbor-sim`) implements it with fault injection.
//!
//! The engine never trusts a backend: it recomputes roots from the leaves it fetches, checks
//! them against [`SignedRoot`]s, and verifies consistency proofs itself. Backends should still
//! verify what their protocol lets them verify (for example checkpoint signatures) and report
//! malformed responses as [`LogError::Invalid`].

use std::future::Future;

pub use arbor_core::proof::{ConsistencyProof, InclusionProof};
pub use arbor_core::{Hash, HASH_BYTES};

/// Most leaves the engine asks for in one [`LogBackend::leaves`] call. Backends may return
/// fewer; they must never return more than requested.
pub const LEAVES_PER_FETCH_MAX: u64 = 1024;

/// Most leaves the engine passes to one [`LogBackend::queue_leaves`] call.
pub const LEAVES_PER_QUEUE_MAX: usize = 1024;

/// Largest leaf, in bytes, the engine accepts or queues.
pub const LEAF_BYTES_MAX: usize = 64 * 1024;

/// Most cosigners a [`SignedRoot`] records.
pub const COSIGNERS_MAX: usize = 64;

/// A witness that cosigned a tree head, and the backend verified it against a key it trusts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cosigner {
    /// The witness's key name, such as `witness.example/w1`.
    pub name: String,
    /// The signed-note key ID of the witness key that verified.
    pub key_id: u32,
    /// When the witness cosigned, in seconds since the Unix epoch.
    pub timestamp_s: u64,
}

/// A tree head the log committed to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignedRoot {
    /// Number of leaves in the tree.
    pub tree_size: u64,
    /// RFC 6962 Merkle root of the first `tree_size` leaves.
    pub root_hash: Hash,
    /// When the log signed this root, in nanoseconds since the Unix epoch (0 if unknown).
    pub timestamp_ns: u64,
    /// The exact bytes the log signed (Trillian `LogRootV1`, a tlog checkpoint note, ...),
    /// kept so an auditor can recheck the signature.
    pub signed_bytes: Vec<u8>,
    /// Witnesses whose cosignatures over this root the backend verified against trusted keys
    /// (at most [`COSIGNERS_MAX`]). Empty for backends without witnesses, such as Trillian.
    /// Receipts can record these to show who vouched for the root.
    pub cosigners: Vec<Cosigner>,
}

/// Errors a backend reports.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LogError {
    /// The log is unreachable, overloaded, timed out, or not ready yet. Retrying may succeed.
    #[error("log unavailable: {0}")]
    Unavailable(String),
    /// The request is outside what the log holds (for example a range past its size).
    #[error("out of range: {0}")]
    OutOfRange(String),
    /// The log answered with something malformed: wrong hash length, too many leaves, a bad
    /// signature. Retrying will not help.
    #[error("invalid log response: {0}")]
    Invalid(String),
}

impl LogError {
    /// Whether retrying the same request may succeed.
    pub fn is_transient(&self) -> bool {
        matches!(self, LogError::Unavailable(_))
    }
}

/// A transparency log Arbor can sync from and audit (the read path).
///
/// The engine builds every proof input from leaves it read back through [`LogBackend::leaves`],
/// never from leaves it submitted: other writers may append to the same log concurrently, and
/// proofs must cover what the log really contains.
///
/// All methods take `&self`; implementations handle their own interior mutability so one backend
/// can serve concurrent RPCs. Returned futures are `Send` so callers can spawn them.
pub trait LogBackend: Send + Sync {
    /// The latest tree head the log has signed.
    fn latest_root(&self) -> impl Future<Output = Result<SignedRoot, LogError>> + Send;

    /// Leaf values at indexes `start..start + count`, in order.
    ///
    /// Returns between 1 and `count` leaves when `start` is below the tree size, and may return
    /// fewer than asked (a short read); never more. `count` is at most [`LEAVES_PER_FETCH_MAX`].
    fn leaves(
        &self,
        start: u64,
        count: u64,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, LogError>> + Send;

    /// Proof that the leaf at `leaf_index` is in the tree of `tree_size` leaves.
    fn inclusion_proof(
        &self,
        leaf_index: u64,
        tree_size: u64,
    ) -> impl Future<Output = Result<InclusionProof, LogError>> + Send;

    /// Proof that the tree of `size_old` leaves is a prefix of the tree of `size_new` leaves.
    fn consistency_proof(
        &self,
        size_old: u64,
        size_new: u64,
    ) -> impl Future<Output = Result<ConsistencyProof, LogError>> + Send;
}

/// A log Arbor can submit leaves to (the write path).
///
/// Separate from [`LogBackend`] because write APIs are not standardized (tile logs use Tessera
/// `POST /add`, Rekor v2 entries, CT `add-chain`, ...), and Arbor can audit a log it cannot
/// write to.
pub trait LogWriter: Send + Sync {
    /// Submit leaves for inclusion. Returns once the log has durably accepted them; they may be
    /// sequenced later. Delivery is at least once: callers retry after a crash, so backends
    /// should deduplicate identical leaf values (Trillian does) or document that they do not.
    ///
    /// Callers pass at most [`LEAVES_PER_QUEUE_MAX`] leaves of at most [`LEAF_BYTES_MAX`] each.
    ///
    /// Order: the leaves of one call must be sequenced in the order given. A policed Arbor log
    /// sends one call at a time and waits until its leaves are in the log before the next, so
    /// log order equals admission order; a writer that reorders one call's leaves makes the
    /// node halt that log (an out-of-order incident). A policed log also needs deduplication:
    /// the node resends after crashes and timeouts, and a second copy of a leaf is a foreign
    /// leaf there.
    fn queue_leaves(&self, leaves: &[Vec<u8>])
        -> impl Future<Output = Result<(), LogError>> + Send;
}

/// Convert hashes received as byte strings, rejecting any that are not [`HASH_BYTES`] long.
pub fn hashes_from_bytes(hashes: &[Vec<u8>]) -> Result<Vec<Hash>, LogError> {
    let mut result = Vec::with_capacity(hashes.len());
    for bytes in hashes {
        result.push(hash_from_bytes(bytes)?);
    }
    assert_eq!(result.len(), hashes.len());
    Ok(result)
}

/// Convert one hash received as a byte string.
pub fn hash_from_bytes(bytes: &[u8]) -> Result<Hash, LogError> {
    let hash: Hash = bytes.try_into().map_err(|_| {
        LogError::Invalid(format!(
            "hash is {} bytes, expected {HASH_BYTES}",
            bytes.len()
        ))
    })?;
    Ok(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_length_is_checked() {
        assert!(hash_from_bytes(&[0u8; HASH_BYTES]).is_ok());
        assert!(matches!(
            hash_from_bytes(&[0u8; HASH_BYTES - 1]),
            Err(LogError::Invalid(_))
        ));
        assert!(matches!(
            hashes_from_bytes(&[vec![1u8; HASH_BYTES], vec![2u8; HASH_BYTES + 1]]),
            Err(LogError::Invalid(_))
        ));
    }
}
