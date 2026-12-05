//! Trillian implementation of [`arbor_log::LogBackend`].

use arbor_log::{
    hash_from_bytes, hashes_from_bytes, ConsistencyProof, InclusionProof, LogBackend, LogError,
    LogWriter, SignedRoot, LEAF_BYTES_MAX, LEAVES_PER_FETCH_MAX, LEAVES_PER_QUEUE_MAX,
};
use tonic::transport::Channel;
use tonic::Code;
use tracing::{info, instrument};

use crate::log_root::LogRootV1;
use crate::proto::trillian_admin_client::TrillianAdminClient;
use crate::proto::trillian_log_client::TrillianLogClient;
use crate::proto::{
    CreateTreeRequest, GetConsistencyProofRequest, GetInclusionProofRequest,
    GetLatestSignedLogRootRequest, GetLeavesByRangeRequest, InitLogRequest, LogLeaf,
    QueueLeafRequest, Tree, TreeState, TreeType,
};

/// A Trillian log tree reached over gRPC.
#[derive(Clone)]
pub struct TrillianBackend {
    client: TrillianLogClient<Channel>,
    log_id: i64,
}

impl TrillianBackend {
    /// Connect to an existing log tree.
    pub async fn connect(endpoint: &str, log_id: i64) -> Result<Self, LogError> {
        assert!(log_id != 0, "Trillian log IDs are nonzero");
        let channel = connect_channel(endpoint).await?;
        Ok(Self {
            client: TrillianLogClient::new(channel),
            log_id,
        })
    }

    /// Create and initialize a new log tree, then connect to it.
    pub async fn create_tree(endpoint: &str) -> Result<Self, LogError> {
        let channel = connect_channel(endpoint).await?;
        let mut admin = TrillianAdminClient::new(channel.clone());
        let tree = Tree {
            tree_state: TreeState::Active.into(),
            tree_type: TreeType::Log.into(),
            max_root_duration: Some(prost_types::Duration {
                seconds: 1,
                nanos: 0,
            }),
            ..Default::default()
        };
        let created = admin
            .create_tree(CreateTreeRequest { tree: Some(tree) })
            .await
            .map_err(status_to_error)?
            .into_inner();
        let log_id = created.tree_id;
        assert!(log_id != 0);

        let mut client = TrillianLogClient::new(channel);
        client
            .init_log(InitLogRequest {
                log_id,
                ..Default::default()
            })
            .await
            .map_err(status_to_error)?;
        info!(log_id, "created and initialized Trillian log tree");
        Ok(Self { client, log_id })
    }

    pub fn log_id(&self) -> i64 {
        self.log_id
    }
}

impl LogBackend for TrillianBackend {
    #[instrument(skip_all, fields(log_id = self.log_id))]
    async fn latest_root(&self) -> Result<SignedRoot, LogError> {
        let response = self
            .client
            .clone()
            .get_latest_signed_log_root(GetLatestSignedLogRootRequest {
                log_id: self.log_id,
                ..Default::default()
            })
            .await
            .map_err(status_to_error)?
            .into_inner();
        let signed = response
            .signed_log_root
            .ok_or_else(|| LogError::Invalid("missing signed log root".into()))?;
        let root = LogRootV1::parse(&signed.log_root)
            .map_err(|error| LogError::Invalid(error.to_string()))?;
        Ok(SignedRoot {
            tree_size: root.tree_size,
            root_hash: hash_from_bytes(&root.root_hash)?,
            timestamp_ns: root.timestamp_nanos,
            signed_bytes: signed.log_root,
            cosigners: Vec::new(),
        })
    }

    #[instrument(skip_all, fields(log_id = self.log_id, start, count))]
    async fn leaves(&self, start: u64, count: u64) -> Result<Vec<Vec<u8>>, LogError> {
        assert!(count > 0);
        assert!(count <= LEAVES_PER_FETCH_MAX);
        let response = self
            .client
            .clone()
            .get_leaves_by_range(GetLeavesByRangeRequest {
                log_id: self.log_id,
                start_index: to_i64(start)?,
                count: to_i64(count)?,
                ..Default::default()
            })
            .await
            .map_err(status_to_error)?
            .into_inner();
        if response.leaves.len() as u64 > count {
            return Err(LogError::Invalid(format!(
                "asked for {count} leaves, got {}",
                response.leaves.len()
            )));
        }
        let mut values = Vec::with_capacity(response.leaves.len());
        for (offset, leaf) in response.leaves.into_iter().enumerate() {
            let index_expected = start + offset as u64;
            if leaf.leaf_index != to_i64(index_expected)? {
                return Err(LogError::Invalid(format!(
                    "leaf at offset {offset} has index {}, expected {index_expected}",
                    leaf.leaf_index
                )));
            }
            values.push(leaf.leaf_value);
        }
        Ok(values)
    }

    #[instrument(skip_all, fields(log_id = self.log_id, leaf_index, tree_size))]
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
        let response = self
            .client
            .clone()
            .get_inclusion_proof(GetInclusionProofRequest {
                log_id: self.log_id,
                leaf_index: to_i64(leaf_index)?,
                tree_size: to_i64(tree_size)?,
                ..Default::default()
            })
            .await
            .map_err(status_to_error)?
            .into_inner();
        let proof = response
            .proof
            .ok_or_else(|| LogError::Invalid("missing inclusion proof".into()))?;
        Ok(InclusionProof {
            leaf_index,
            tree_size,
            hashes: hashes_from_bytes(&proof.hashes)?,
        })
    }

    #[instrument(skip_all, fields(log_id = self.log_id, size_old, size_new))]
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
        let response = self
            .client
            .clone()
            .get_consistency_proof(GetConsistencyProofRequest {
                log_id: self.log_id,
                first_tree_size: to_i64(size_old)?,
                second_tree_size: to_i64(size_new)?,
                ..Default::default()
            })
            .await
            .map_err(status_to_error)?
            .into_inner();
        // Trillian omits the proof for equal sizes; an empty proof is correct then.
        let hashes = match response.proof {
            Some(proof) => hashes_from_bytes(&proof.hashes)?,
            None if size_old == size_new || size_old == 0 => Vec::new(),
            None => return Err(LogError::Invalid("missing consistency proof".into())),
        };
        Ok(ConsistencyProof {
            old_size: size_old,
            new_size: size_new,
            hashes,
        })
    }
}

impl LogWriter for TrillianBackend {
    #[instrument(skip_all, fields(log_id = self.log_id, leaves = leaves.len()))]
    async fn queue_leaves(&self, leaves: &[Vec<u8>]) -> Result<(), LogError> {
        assert!(leaves.len() <= LEAVES_PER_QUEUE_MAX);
        for leaf in leaves {
            assert!(leaf.len() <= LEAF_BYTES_MAX);
        }
        // Trillian has no batch queue RPC. It deduplicates leaves by identity hash, so retrying
        // after a partial failure is idempotent.
        let mut client = self.client.clone();
        for value in leaves {
            let request = QueueLeafRequest {
                log_id: self.log_id,
                leaf: Some(LogLeaf {
                    leaf_value: value.clone(),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let response = client
                .queue_leaf(request)
                .await
                .map_err(status_to_error)?
                .into_inner();
            if response.queued_leaf.is_none() {
                return Err(LogError::Invalid("queue_leaf returned no leaf".into()));
            }
        }
        Ok(())
    }
}

async fn connect_channel(endpoint: &str) -> Result<Channel, LogError> {
    Channel::from_shared(endpoint.to_string())
        .map_err(|error| LogError::Invalid(format!("bad endpoint {endpoint}: {error}")))?
        .connect()
        .await
        .map_err(|error| LogError::Unavailable(format!("connect {endpoint}: {error}")))
}

fn status_to_error(status: tonic::Status) -> LogError {
    match status.code() {
        Code::Unavailable
        | Code::DeadlineExceeded
        | Code::ResourceExhausted
        | Code::Aborted
        | Code::Cancelled
        | Code::Internal
        | Code::Unknown => LogError::Unavailable(status.to_string()),
        Code::OutOfRange | Code::NotFound | Code::FailedPrecondition => {
            LogError::OutOfRange(status.to_string())
        }
        _ => LogError::Invalid(status.to_string()),
    }
}

fn to_i64(value: u64) -> Result<i64, LogError> {
    i64::try_from(value).map_err(|_| LogError::OutOfRange(format!("{value} exceeds i64")))
}
