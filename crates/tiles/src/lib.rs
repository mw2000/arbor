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
//! - [`exact`]: [`ExactWriter`], an [`arbor_log::LogWriter`] that lands each leaf once.
//!
//! Everything fetched is untrusted: sizes and counts are bounded before
//! allocation and malformed input is rejected. Nothing reads a clock or uses
//! randomness, so the deterministic simulator can drive the client through a
//! [`MemoryFetcher`].

pub mod checkpoint;
pub mod client;
pub mod exact;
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
pub use exact::{AddError, Adder, Clock, ExactWriter};
pub use fetch::{DirectoryFetcher, FetchError, Fetcher, MemoryFetcher};
pub use note::{KeyError, Note, NoteError, VerifierKey};
pub use tile::{BundleId, EntryFormat, TileId};

#[cfg(feature = "http")]
pub use fetch::HttpFetcher;
#[cfg(feature = "http")]
pub use writer::{SystemClock, TesseraWriter};

#[cfg(feature = "http")]
mod writer {
    use crate::exact::{AddError, Adder, Clock};
    use crate::fetch::HttpFetcher;
    use arbor_log::{LogError, LEAF_BYTES_MAX};

    /// One `POST <prefix>/add` per call, the write API of Tessera's
    /// conformance personalities. There is no standard tile log write API;
    /// other logs (Rekor v2, Static CT) need their own writer.
    ///
    /// Not a `LogWriter`: a retry after an ambiguous failure can land a second
    /// copy (Tessera's dedup is best effort). Wrap it in
    /// [`crate::ExactWriter`], which resends only after proving absence.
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
            self.try_add(entry).await.map_err(|error| match error {
                AddError::NotSent(why) | AddError::Ambiguous(why) => LogError::Unavailable(why),
            })
        }

        /// Like [`TesseraWriter::add`], saying whether a failure may have landed.
        pub async fn try_add(&self, entry: &[u8]) -> Result<u64, AddError> {
            assert!(entry.len() <= LEAF_BYTES_MAX);
            self.http.add(entry).await
        }
    }

    impl Adder for TesseraWriter {
        async fn add(&self, entry: &[u8]) -> Result<u64, AddError> {
            self.try_add(entry).await
        }
    }

    /// The wall clock, for binaries. Libraries and the simulator pass their own.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct SystemClock;

    impl Clock for SystemClock {
        fn now_ms(&self) -> u64 {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64)
        }
    }
}
