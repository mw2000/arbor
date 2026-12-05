//! A tile log as an Arbor [`LogBackend`].
//!
//! [`TileLog`] reads a C2SP tlog-tiles (or Static CT) log through a
//! [`Fetcher`]. It verifies every checkpoint, refuses checkpoints that roll
//! back or fork from the largest one it has seen, checks every entry against
//! its level 0 tile hash, checks every set of fetched tiles against the
//! checkpoint root, and builds inclusion and consistency proofs from tiles.
//! It reads no clock and uses no randomness.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use arbor_core::{hash_rfc6962_leaf, verify_consistency, verify_inclusion, CompactRange, Hash};
use arbor_log::{
    ConsistencyProof, Cosigner, InclusionProof, LogBackend, LogError, SignedRoot, COSIGNERS_MAX,
    LEAVES_PER_FETCH_MAX,
};

use crate::checkpoint::{CheckpointVerifier, VerifiedCheckpoint};
use crate::fetch::{FetchError, Fetcher};
use crate::tile::{
    parse_entry_bundle, parse_hash_tile, BundleId, EntryFormat, TileId, CHECKPOINT_BYTES_MAX,
    ENTRY_BUNDLE_BYTES_MAX, HASH_TILE_BYTES_MAX, TILE_WIDTH,
};
use crate::tree::{
    consistency_ranges, hash_ranges, inclusion_ranges, plan_tiles, range_nodes, LeafRange,
};

/// Most leaves one [`TileLog::sync`] call appends: one proof batch.
pub const SYNC_LEAVES_MAX: u64 = arbor_core::APPEND_BATCH_LEAVES_MAX;
/// Most bundles one [`LogBackend::leaves`] call reads.
const BUNDLES_PER_FETCH_MAX: u64 = LEAVES_PER_FETCH_MAX / TILE_WIDTH + 1;

/// The result of syncing a [`CompactRange`] forward.
#[derive(Debug, Clone)]
pub struct SyncOutcome {
    pub size_old: u64,
    pub root_old: Hash,
    pub frontier_old: Vec<Hash>,
    pub size_new: u64,
    pub root_new: Hash,
    /// The leaves appended, in order, as read from the log.
    pub leaves: Vec<Vec<u8>>,
    /// The checkpoint synced against. `size_new` may be below its size when
    /// the sync was capped.
    pub checkpoint: VerifiedCheckpoint,
}

impl SyncOutcome {
    /// The guest prover's private witness for this append (no policy).
    pub fn to_append_witness(&self) -> arbor_core::AppendWitness {
        arbor_core::AppendWitness {
            frontier_old: self.frontier_old.clone(),
            tree_size_old: self.size_old,
            // Plain: these leaves were read from the (public) tile log.
            entries_new: arbor_core::EntriesNew::Plain(self.leaves.clone()),
            policy: None,
        }
    }
}

/// A tile log reached through a [`Fetcher`].
pub struct TileLog<F> {
    fetcher: F,
    verifier: CheckpointVerifier,
    format: EntryFormat,
    /// The largest verified checkpoint seen. Bounds which tiles may be fetched.
    latest: Mutex<Option<VerifiedCheckpoint>>,
    /// Caller-supplied POSIX seconds for rejecting future cosignatures.
    now_s: Mutex<Option<u64>>,
}

impl<F: Fetcher> TileLog<F> {
    pub fn new(fetcher: F, verifier: CheckpointVerifier, format: EntryFormat) -> TileLog<F> {
        TileLog {
            fetcher,
            verifier,
            format,
            latest: Mutex::new(None),
            now_s: Mutex::new(None),
        }
    }

    /// The origin this client verifies checkpoints for.
    pub fn verifier_origin(&self) -> &str {
        self.verifier.origin()
    }

    pub fn fetcher(&self) -> &F {
        &self.fetcher
    }

    /// Set the current time used to reject cosignatures from the future.
    /// The client never reads a clock; without this, no time check runs.
    pub fn set_now(&self, now_s: u64) {
        *self.now_s.lock().expect("lock") = Some(now_s);
    }

    /// The largest verified checkpoint seen so far.
    pub fn latest_checkpoint(&self) -> Option<VerifiedCheckpoint> {
        self.latest.lock().expect("lock").clone()
    }

    /// Fetch and verify the current checkpoint. Fails if it is smaller than,
    /// or the same size with a different root as, the largest one seen.
    pub async fn checkpoint(&self) -> Result<VerifiedCheckpoint, LogError> {
        let bytes = self
            .fetcher
            .fetch("checkpoint", CHECKPOINT_BYTES_MAX)
            .await
            .map_err(fetch_error)?;
        let now_s = *self.now_s.lock().expect("lock");
        let verified = self
            .verifier
            .verify(&bytes, now_s)
            .map_err(|error| LogError::Invalid(format!("checkpoint: {error}")))?;
        let mut latest = self.latest.lock().expect("lock");
        if let Some(seen) = latest.as_ref() {
            if verified.size() < seen.size() {
                return Err(LogError::Invalid(format!(
                    "checkpoint size {} rolled back from {}",
                    verified.size(),
                    seen.size()
                )));
            }
            if verified.size() == seen.size() && verified.root_hash() != seen.root_hash() {
                return Err(LogError::Invalid(format!(
                    "two checkpoints of size {} with different roots",
                    verified.size()
                )));
            }
        }
        *latest = Some(verified.clone());
        Ok(verified)
    }

    /// A checkpoint of at least `size`, refreshing once if the cached one is smaller.
    async fn checkpoint_covering(&self, size: u64) -> Result<VerifiedCheckpoint, LogError> {
        if let Some(seen) = self.latest_checkpoint() {
            if seen.size() >= size {
                return Ok(seen);
            }
        }
        let fresh = self.checkpoint().await?;
        if fresh.size() < size {
            return Err(LogError::OutOfRange(format!(
                "size {size} is beyond the checkpoint size {}",
                fresh.size()
            )));
        }
        Ok(fresh)
    }

    /// A hash tile. When a partial tile is gone, the full tile replaces it:
    /// its first hashes are the same.
    async fn fetch_tile(&self, id: TileId) -> Result<Vec<Hash>, LogError> {
        match self.fetcher.fetch(&id.path(), HASH_TILE_BYTES_MAX).await {
            Ok(bytes) => parse_hash_tile(&bytes, id.width).map_err(invalid),
            Err(FetchError::NotFound(_)) if !id.is_full() => {
                let full = id.full();
                let bytes = self
                    .fetcher
                    .fetch(&full.path(), HASH_TILE_BYTES_MAX)
                    .await
                    .map_err(fetch_error)?;
                parse_hash_tile(&bytes, full.width).map_err(invalid)
            }
            Err(error) => Err(fetch_error(error)),
        }
    }

    /// Fetch every planned tile and check that they reproduce the checkpoint root.
    async fn fetch_tiles(
        &self,
        ranges: &[LeafRange],
        checkpoint: &VerifiedCheckpoint,
    ) -> Result<Vec<Hash>, LogError> {
        let size = checkpoint.size();
        assert!(size > 0);
        let mut all = ranges.to_vec();
        all.push((0, size));
        let plan: BTreeSet<TileId> = plan_tiles(&all, size);
        let mut tiles = BTreeMap::new();
        for id in plan {
            tiles.insert(id, self.fetch_tile(id).await?);
        }
        let mut hashes = hash_ranges(&all, &tiles);
        let root = hashes.pop().expect("checkpoint range");
        if root != *checkpoint.root_hash() {
            return Err(LogError::Invalid(format!(
                "tiles do not match the checkpoint root at size {size}"
            )));
        }
        assert_eq!(hashes.len(), ranges.len());
        Ok(hashes)
    }

    /// Leaf data in bundle `index` of a tree of `size`, checked against the
    /// level 0 tile.
    async fn fetch_bundle(&self, index: u64, size: u64) -> Result<Vec<Vec<u8>>, LogError> {
        let id = BundleId::for_tree_size(index, size).expect("bundle below the tree size");
        let entries = match self
            .fetcher
            .fetch(&id.path(self.format), ENTRY_BUNDLE_BYTES_MAX)
            .await
        {
            Ok(bytes) => parse_entry_bundle(&bytes, id.width, self.format).map_err(invalid)?,
            Err(FetchError::NotFound(_)) if !id.is_full() => {
                let full = id.full();
                let bytes = self
                    .fetcher
                    .fetch(&full.path(self.format), ENTRY_BUNDLE_BYTES_MAX)
                    .await
                    .map_err(fetch_error)?;
                let mut entries =
                    parse_entry_bundle(&bytes, full.width, self.format).map_err(invalid)?;
                entries.truncate(usize::from(id.width));
                entries
            }
            Err(error) => return Err(fetch_error(error)),
        };
        let tile = TileId::for_tree_size(0, index, size).expect("tile below the tree size");
        let hashes = self.fetch_tile(tile).await?;
        assert_eq!(entries.len(), usize::from(id.width));
        for (offset, entry) in entries.iter().enumerate() {
            if hash_rfc6962_leaf(entry) != hashes[offset] {
                return Err(LogError::Invalid(format!(
                    "entry {} does not match its level 0 tile hash",
                    index * TILE_WIDTH + offset as u64
                )));
            }
        }
        Ok(entries)
    }

    /// The compact range (frontier) of the tree of `size` leaves, read from
    /// tiles checked against a checkpoint. Lets a client start following a
    /// large log at any size without replaying its entries.
    pub async fn compact_range_at(&self, size: u64) -> Result<CompactRange, LogError> {
        if size == 0 {
            return Ok(CompactRange::new());
        }
        let checkpoint = self.checkpoint_covering(size).await?;
        let ranges: Vec<LeafRange> = range_nodes(0, size)
            .iter()
            .map(|node| {
                let lo = node.index << node.height;
                (lo, lo + (1u64 << node.height))
            })
            .collect();
        assert_eq!(ranges.len(), size.count_ones() as usize);
        let frontier = self.fetch_tiles(&ranges, &checkpoint).await?;
        let range = CompactRange::from_parts(frontier, size);
        if size == checkpoint.size() {
            assert_eq!(range.root(), *checkpoint.root_hash());
        }
        Ok(range)
    }

    /// Fetch the latest checkpoint and append up to `leaves_max` new leaves
    /// to `range`, checking the new root against the checkpoint (or, when
    /// capped short of it, against tiles that reproduce the checkpoint root).
    /// `range` changes only when everything verifies.
    pub async fn sync(
        &self,
        range: &mut CompactRange,
        leaves_max: u64,
    ) -> Result<SyncOutcome, LogError> {
        assert!(leaves_max >= 1);
        assert!(leaves_max <= SYNC_LEAVES_MAX);
        let checkpoint = self.checkpoint().await?;
        let size_old = range.size();
        if checkpoint.size() < size_old {
            return Err(LogError::Invalid(format!(
                "checkpoint size {} is below the local size {size_old}",
                checkpoint.size()
            )));
        }
        let size_new = checkpoint.size().min(size_old + leaves_max);
        let mut next = range.clone();
        let mut leaves = Vec::with_capacity((size_new - size_old) as usize);
        // Every call returns at least one leaf, so this ends within the bound.
        for _ in 0..(size_new - size_old) {
            if next.size() == size_new {
                break;
            }
            let count = (size_new - next.size()).min(LEAVES_PER_FETCH_MAX);
            for leaf in self.leaves(next.size(), count).await? {
                next.append(&leaf);
                leaves.push(leaf);
            }
        }
        assert_eq!(next.size(), size_new);
        let root_expected = if size_new == checkpoint.size() {
            *checkpoint.root_hash()
        } else if size_new == 0 {
            arbor_core::empty_tree_root()
        } else {
            self.fetch_tiles(&[(0, size_new)], &checkpoint).await?[0]
        };
        if next.root() != root_expected {
            return Err(LogError::Invalid(format!(
                "local root at size {size_new} does not match the log"
            )));
        }
        let outcome = SyncOutcome {
            size_old,
            root_old: range.root(),
            frontier_old: range.frontier().to_vec(),
            size_new,
            root_new: next.root(),
            leaves,
            checkpoint,
        };
        *range = next;
        Ok(outcome)
    }
}

impl<F: Fetcher> LogBackend for TileLog<F> {
    async fn latest_root(&self) -> Result<SignedRoot, LogError> {
        let checkpoint = self.checkpoint().await?;
        let timestamp_ns = checkpoint
            .log_timestamp_ms
            .map_or(0, |ms| ms.saturating_mul(1_000_000));
        let cosigners: Vec<Cosigner> = checkpoint
            .cosignatures
            .iter()
            .map(|c| Cosigner {
                name: c.name.clone(),
                key_id: c.key_id,
                timestamp_s: c.timestamp,
            })
            .collect();
        assert!(cosigners.len() <= COSIGNERS_MAX);
        Ok(SignedRoot {
            tree_size: checkpoint.size(),
            root_hash: *checkpoint.root_hash(),
            timestamp_ns,
            signed_bytes: checkpoint.note,
            cosigners,
        })
    }

    async fn leaves(&self, start: u64, count: u64) -> Result<Vec<Vec<u8>>, LogError> {
        assert!(count > 0);
        assert!(count <= LEAVES_PER_FETCH_MAX);
        let checkpoint = self.checkpoint_covering(start.saturating_add(1)).await?;
        let end = start.saturating_add(count).min(checkpoint.size());
        assert!(start < end);
        let mut leaves = Vec::with_capacity((end - start) as usize);
        let (first, last) = (start / TILE_WIDTH, (end - 1) / TILE_WIDTH);
        assert!(last - first < BUNDLES_PER_FETCH_MAX);
        for index in first..=last {
            let entries = self.fetch_bundle(index, checkpoint.size()).await?;
            let bundle_start = index * TILE_WIDTH;
            let from = (start.max(bundle_start) - bundle_start) as usize;
            let to = (end.min(bundle_start + TILE_WIDTH) - bundle_start) as usize;
            leaves.extend(entries.into_iter().take(to).skip(from));
        }
        assert_eq!(leaves.len() as u64, end - start);
        Ok(leaves)
    }

    async fn inclusion_proof(
        &self,
        leaf_index: u64,
        tree_size: u64,
    ) -> Result<InclusionProof, LogError> {
        if leaf_index >= tree_size {
            return Err(LogError::OutOfRange(format!(
                "leaf {leaf_index} is not in a tree of {tree_size}"
            )));
        }
        let checkpoint = self.checkpoint_covering(tree_size).await?;
        let mut ranges = inclusion_ranges(leaf_index, tree_size);
        let proof_len = ranges.len();
        ranges.push((leaf_index, leaf_index + 1));
        ranges.push((0, tree_size));
        let mut hashes = self.fetch_tiles(&ranges, &checkpoint).await?;
        let root = hashes.pop().expect("root");
        let leaf_hash = hashes.pop().expect("leaf");
        assert_eq!(hashes.len(), proof_len);
        assert!(verify_inclusion(
            leaf_index, tree_size, &leaf_hash, &hashes, &root
        ));
        Ok(InclusionProof {
            leaf_index,
            tree_size,
            hashes,
        })
    }

    async fn consistency_proof(
        &self,
        size_old: u64,
        size_new: u64,
    ) -> Result<ConsistencyProof, LogError> {
        if size_old > size_new {
            return Err(LogError::OutOfRange(format!(
                "consistency from {size_old} to smaller {size_new}"
            )));
        }
        let checkpoint = self.checkpoint_covering(size_new).await?;
        if size_old == 0 || size_old == size_new {
            return Ok(ConsistencyProof {
                old_size: size_old,
                new_size: size_new,
                hashes: vec![],
            });
        }
        let mut ranges = consistency_ranges(size_old, size_new);
        let proof_len = ranges.len();
        ranges.push((0, size_old));
        ranges.push((0, size_new));
        let mut hashes = self.fetch_tiles(&ranges, &checkpoint).await?;
        let root_new = hashes.pop().expect("new root");
        let root_old = hashes.pop().expect("old root");
        assert_eq!(hashes.len(), proof_len);
        assert!(verify_consistency(
            size_old, size_new, &root_old, &root_new, &hashes
        ));
        Ok(ConsistencyProof {
            old_size: size_old,
            new_size: size_new,
            hashes,
        })
    }
}

fn invalid(error: impl std::fmt::Display) -> LogError {
    LogError::Invalid(error.to_string())
}

fn fetch_error(error: FetchError) -> LogError {
    match error {
        // A resource a verified checkpoint requires may lag behind it (caching,
        // propagation), so a miss is worth retrying.
        FetchError::NotFound(_) | FetchError::Unavailable(_) => {
            LogError::Unavailable(error.to_string())
        }
        FetchError::TooLarge { .. } | FetchError::Invalid(_) => {
            LogError::Invalid(error.to_string())
        }
    }
}
