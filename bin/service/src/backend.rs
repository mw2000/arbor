//! The log and prover the service runs on, chosen at startup.
//!
//! [`Node`](arbor_server::node::Node) is generic over one log type, so these enums dispatch to
//! Trillian or a C2SP tile log at runtime. This module is the only place the service hands the
//! tile client the wall clock (`set_now` and the writer's `SystemClock`).

use std::sync::Arc;

use arbor_core::{AppendProof, AppendWitness};
use arbor_log::{ConsistencyProof, InclusionProof, LogBackend, LogError, LogWriter, SignedRoot};
use arbor_prover::RemoteProver;
use arbor_server::node::Prover;
use arbor_server::{now_ms, JoltProver};
use arbor_tiles::{ExactWriter, HttpFetcher, SystemClock, TesseraWriter, TileLog};
use arbor_trillian::TrillianBackend;

/// The read path: where the engine syncs leaves and proofs from.
pub enum Backend {
    Trillian(TrillianBackend),
    Tiles(Arc<TileLog<HttpFetcher>>),
}

/// The write path: where `submit` sends leaves.
pub enum Writer {
    Trillian(TrillianBackend),
    /// Tessera's `POST /add`, resending only after proving an ambiguous write absent.
    Tessera(ExactWriter<TesseraWriter, HttpFetcher, SystemClock>),
    /// A log Arbor audits but cannot write to, such as a public CT or Rekor v2 log.
    ReadOnly,
}

impl LogBackend for Backend {
    async fn latest_root(&self) -> Result<SignedRoot, LogError> {
        match self {
            Backend::Trillian(log) => log.latest_root().await,
            Backend::Tiles(log) => {
                // Lets the client reject cosignatures timestamped in the future.
                log.set_now(now_ms() / 1000);
                log.latest_root().await
            }
        }
    }

    async fn leaves(&self, start: u64, count: u64) -> Result<Vec<Vec<u8>>, LogError> {
        match self {
            Backend::Trillian(log) => log.leaves(start, count).await,
            Backend::Tiles(log) => log.leaves(start, count).await,
        }
    }

    async fn inclusion_proof(
        &self,
        leaf_index: u64,
        tree_size: u64,
    ) -> Result<InclusionProof, LogError> {
        match self {
            Backend::Trillian(log) => log.inclusion_proof(leaf_index, tree_size).await,
            Backend::Tiles(log) => log.inclusion_proof(leaf_index, tree_size).await,
        }
    }

    async fn consistency_proof(
        &self,
        size_old: u64,
        size_new: u64,
    ) -> Result<ConsistencyProof, LogError> {
        match self {
            Backend::Trillian(log) => log.consistency_proof(size_old, size_new).await,
            Backend::Tiles(log) => log.consistency_proof(size_old, size_new).await,
        }
    }
}

impl LogWriter for Writer {
    async fn queue_leaves(&self, leaves: &[Vec<u8>]) -> Result<(), LogError> {
        match self {
            Writer::Trillian(log) => log.queue_leaves(leaves).await,
            Writer::Tessera(log) => log.queue_leaves(leaves).await,
            Writer::ReadOnly => Err(LogError::Invalid(
                "this log is read-only here: start the service with --tiles-add-url to write"
                    .into(),
            )),
        }
    }
}

/// The prover the engine's prove loops share: Jolt in this process, or a pool of remote
/// `arbor-prover` workers (`--prover-worker`).
pub enum ServiceProver {
    Local(JoltProver),
    Remote(RemoteProver),
}

impl Prover for ServiceProver {
    fn prove(&self, witness: &AppendWitness) -> Result<AppendProof, String> {
        match self {
            Self::Local(prover) => prover.prove(witness),
            Self::Remote(prover) => prover.prove(witness),
        }
    }
}
