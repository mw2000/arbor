// google.rpc types must be at crate root so generated trillian code
// can reference them via `super::google::rpc::Status`.
pub mod google {
    pub mod rpc {
        tonic::include_proto!("google.rpc");
    }
}

// Generated code; Rust 1.99 clippy flags tonic's async_trait output.
#[allow(clippy::double_must_use)]
pub mod proto {
    tonic::include_proto!("trillian");
}

mod backend;
mod log_root;
mod syncer;

pub use arbor_core::proof::{ConsistencyProof, InclusionProof};
pub use backend::TrillianBackend;
pub use log_root::{LogRootV1, ParseLogRootError};
pub use syncer::{SyncResult, SyncerError, TrillianSyncer};
