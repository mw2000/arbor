//! C2SP tiled transparency logs for Arbor.
//!
//! - [`note`]: signed notes and verifier keys (<https://c2sp.org/signed-note>).
//! - [`checkpoint`]: checkpoints and witness cosignature quorums
//!   (<https://c2sp.org/tlog-checkpoint>, <https://c2sp.org/tlog-cosignature>).
//! - [`tile`]: tile and entry bundle paths and parsing (<https://c2sp.org/tlog-tiles>,
//!   <https://c2sp.org/static-ct-api>).
//! - [`tree`]: sans-IO proof planning over tiles.
//! - [`fetch`]: the only I/O, behind the [`Fetcher`] trait.
//! - [`client`]: [`TileLog`], an [`arbor_log::LogBackend`] over a fetcher.
//!
//! Everything fetched is untrusted: sizes and counts are bounded before
//! allocation and malformed input is rejected. Nothing reads a clock or uses
//! randomness, so the deterministic simulator can drive the client through a
//! [`MemoryFetcher`].

pub mod checkpoint;
pub mod client;
pub mod fetch;
pub mod note;
pub mod testing;
pub mod tile;
pub mod tree;

pub use checkpoint::{
    Checkpoint, CheckpointError, CheckpointVerifier, Cosignature, PolicyError, VerifiedCheckpoint,
    WitnessPolicy,
};
pub use client::{SyncOutcome, TileLog, SYNC_LEAVES_MAX};
pub use fetch::{DirectoryFetcher, FetchError, Fetcher, MemoryFetcher};
pub use note::{KeyError, Note, NoteError, VerifierKey};
pub use tile::{BundleId, EntryFormat, TileId};

#[cfg(feature = "http")]
pub use fetch::HttpFetcher;
#[cfg(feature = "http")]
pub use writer::TesseraWriter;

#[cfg(feature = "http")]
mod writer {
    use arbor_log::{LogError, LogWriter, LEAF_BYTES_MAX, LEAVES_PER_QUEUE_MAX};

    use crate::fetch::{FetchError, HttpFetcher};

    /// Submits leaves to a Tessera log with `POST <prefix>/add`, the write
    /// API of Tessera's conformance personalities. There is no standard tile
    /// log write API; other logs (Rekor v2, Static CT) need their own writer.
    ///
    /// Tessera deduplicates only when its antispam option is on, so a retry
    /// after a crash may append a leaf twice.
    #[derive(Debug, Clone)]
    pub struct TesseraWriter {
        http: HttpFetcher,
    }

    impl TesseraWriter {
        pub fn new(prefix: &str) -> Result<TesseraWriter, LogError> {
            let http = HttpFetcher::new(prefix).map_err(|e| LogError::Invalid(e.to_string()))?;
            Ok(TesseraWriter { http })
        }

        /// Submit one entry and return the index the log assigned.
        pub async fn add(&self, entry: &[u8]) -> Result<u64, LogError> {
            assert!(entry.len() <= LEAF_BYTES_MAX);
            self.http.add(entry).await.map_err(|error| match error {
                FetchError::Unavailable(_) | FetchError::NotFound(_) => {
                    LogError::Unavailable(error.to_string())
                }
                FetchError::TooLarge { .. } | FetchError::Invalid(_) => {
                    LogError::Invalid(error.to_string())
                }
            })
        }
    }

    /// Most `POST /add` requests in flight at once.
    const ADDS_IN_FLIGHT_MAX: usize = 64;

    impl LogWriter for TesseraWriter {
        async fn queue_leaves(&self, leaves: &[Vec<u8>]) -> Result<(), LogError> {
            assert!(leaves.len() <= LEAVES_PER_QUEUE_MAX);
            // Tessera's /add returns once the entry is sequenced, which takes
            // about one batching interval, so submit a window concurrently.
            // Tessera may sequence entries of one window in any order.
            for window in leaves.chunks(ADDS_IN_FLIGHT_MAX) {
                let adds = window.iter().map(|leaf| self.add(leaf));
                let indexes = futures_util::future::try_join_all(adds).await?;
                assert_eq!(indexes.len(), window.len());
            }
            Ok(())
        }
    }
}
