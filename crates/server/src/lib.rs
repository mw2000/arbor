//! Arbor gRPC server: a transparency log with zero-knowledge append proofs.
//!
//! [`node::Node`] is the engine (sync, prove, settle), generic over any [`LogBackend`].
//! [`ArborService`] exposes it over gRPC, and [`run_worker`] drives its steps in the
//! background. [`metrics`] and [`Health`] feed the service's `/metrics` and `/healthz`.

// Force linker to include jolt-inlines-sha2 inventory registrations.
extern crate arbor_verify;

pub mod metrics;
pub mod node;

use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arbor_core::proof::{ConsistencyProof, InclusionProof};
use arbor_core::{AppendProof, AppendStatement, AppendWitness, Nonce, HASH_BYTES};
use arbor_log::{LogBackend, LogError, LogWriter};
use arbor_store::{Store, StoreError, SubmissionState};
use arbor_verify::Verifier;
use jolt_sdk::{PrivateInput, RV64IMACProof};
use node::{Node, NodeError, OpenManifest, ProveOutcome, Prover, SyncOutcome};
use tonic::{Request, Response, Status};
use tracing::{error, info, info_span, warn, Instrument};
use uuid::Uuid;

pub use arbor_auth::JobOwner;

// Generated code; Rust 1.99 clippy flags tonic's async_trait output.
#[allow(clippy::double_must_use)]
pub mod proto {
    tonic::include_proto!("arbor");
}

use proto::arbor_server::Arbor;
use proto::*;

/// How often a waiting RPC (`QueueLeaves`, `ProveAppend`) rechecks its job.
pub const WAIT_POLL_MS: u64 = 100;
/// Most rechecks before a waiting RPC gives up (5 minutes); the job itself continues.
pub const WAIT_POLLS_MAX: u64 = 3000;
/// Most sync steps per worker tick, so proving and settling are not starved by a backlog.
pub const SYNC_STEPS_PER_TICK_MAX: u64 = 16;
/// `/healthz` fails when the last successful sync is older than this.
pub const HEALTH_SYNC_AGE_MS_MAX: u64 = 60 * 1000;

/// The Jolt prover closure: the private witness in, the public statement and proof out.
pub type ProverFn = dyn Fn(PrivateInput<AppendWitness>) -> (AppendStatement, RV64IMACProof, jolt_sdk::JoltDevice)
    + Send
    + Sync;

/// Create an `AppendProof` (format v2) from the output of a Jolt prove call.
///
/// The bundle holds only the public statement and the proof; the witness stays with the prover.
pub fn create_append_proof(
    statement: AppendStatement,
    jolt_proof: &RV64IMACProof,
) -> Result<AppendProof, String> {
    let proof_bytes = jolt_sdk::serialize_verifier_object(jolt_proof)
        .map_err(|e| format!("failed to serialize Jolt proof: {e}"))?;
    Ok(AppendProof::new(statement, proof_bytes))
}

/// [`Prover`] backed by the Jolt guest.
pub struct JoltProver {
    prove: Box<ProverFn>,
}

impl JoltProver {
    pub fn new(prove: Box<ProverFn>) -> Self {
        Self { prove }
    }
}

impl Prover for JoltProver {
    fn prove(&self, witness: &AppendWitness) -> Result<AppendProof, String> {
        // A guest panic (for example a witness the guest rejects) fails this job instead of
        // unwinding the worker, which would leave the job pending and retry it forever.
        let input = PrivateInput::new(witness.clone());
        let result = std::panic::catch_unwind(AssertUnwindSafe(|| (self.prove)(input)));
        let (statement, proof, _device) = result.map_err(|panic| {
            let message = panic
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| panic.downcast_ref::<&str>().copied())
                .unwrap_or("unknown panic");
            format!("prover panicked: {message}")
        })?;
        create_append_proof(statement, &proof)
    }
}

/// Milliseconds since the Unix epoch. The service's only clock; the engine takes time as input.
pub fn now_ms() -> u64 {
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970");
    since_epoch.as_millis() as u64
}

/// What `/healthz` reports, updated by the worker.
#[derive(Default)]
pub struct Health {
    /// Fail when a signed manifest stays open longer than this: its signer likely died mid-batch
    /// and the head will never be fully signed. `None` never fails on it.
    manifest_open_max_ms: Option<u64>,
    manifest_age_ms: AtomicU64,
    last_sync_ok_ms: AtomicU64,
    log_misbehaved: AtomicBool,
    /// Why a policed log halted, if it did.
    incident: std::sync::Mutex<Option<String>>,
    /// Policed logs: open-manifest entries at the checkpoint, plus one (0 when unpoliced).
    entries_pending_plus_one: AtomicU64,
}

impl Health {
    pub fn new(manifest_open_max_ms: Option<u64>) -> Self {
        assert!(manifest_open_max_ms.is_none_or(|max_ms| max_ms > 0));
        Self {
            manifest_open_max_ms,
            ..Self::default()
        }
    }

    /// Record the checkpoint's open manifest (policed logs) and return how long its oldest
    /// entry has been pending. The open time is durable (stored with the checkpoint), so the
    /// age survives restarts.
    pub fn observe_manifest(&self, manifest: Option<OpenManifest>, now_ms: u64) -> u64 {
        let age_ms = manifest
            .and_then(|manifest| manifest.opened_ms)
            .map_or(0, |opened_ms| now_ms.saturating_sub(opened_ms));
        if let Some(manifest) = manifest {
            self.entries_pending_plus_one
                .store(u64::from(manifest.entries_pending) + 1, Ordering::Relaxed);
        }
        self.manifest_age_ms.store(age_ms, Ordering::Relaxed);
        age_ms
    }
}

impl Health {
    /// `Ok` when the last sync succeeded recently and the log never contradicted itself.
    pub fn check(&self, now_ms: u64) -> Result<(), String> {
        if let Some(incident) = self.incident.lock().expect("health lock").as_ref() {
            return Err(format!(
                "policed log halted: {incident}; see incidents_total"
            ));
        }
        let age_ms = self.manifest_age_ms.load(Ordering::Relaxed);
        if let Some(max_ms) = self.manifest_open_max_ms.filter(|max_ms| age_ms > *max_ms) {
            return Err(format!(
                "degraded: a signed manifest has been open {} s (limit {} s); its signer may have \
                 died mid-batch, and the head is not fully signed until it closes",
                age_ms / 1000,
                max_ms / 1000
            ));
        }
        if self.log_misbehaved.load(Ordering::Relaxed) {
            return Err("log contradicted verified history; see root_mismatches_total".into());
        }
        let last_ms = self.last_sync_ok_ms.load(Ordering::Relaxed);
        if last_ms == 0 {
            return Err("no successful sync yet".into());
        }
        let age_ms = now_ms.saturating_sub(last_ms);
        if age_ms > HEALTH_SYNC_AGE_MS_MAX {
            return Err(format!("last successful sync {age_ms} ms ago"));
        }
        Ok(())
    }

    /// Facts `/healthz` prints after its verdict, one `name value` per line.
    pub fn details(&self) -> String {
        let mut details = format!(
            "sync_lag_leaves {}\n",
            metrics::SYNC_LAG_LEAVES.get().max(0)
        );
        let pending = self.entries_pending_plus_one.load(Ordering::Relaxed);
        if pending > 0 {
            // A policed head counts as fully signed only at 0.
            details.push_str(&format!("policy_entries_pending {}\n", pending - 1));
            details.push_str(&format!(
                "policy_pending_oldest_seconds {}\n",
                self.manifest_age_ms.load(Ordering::Relaxed) / 1000
            ));
        }
        details
    }
}

/// Most concurrent prove loops (one per remote prover).
pub const PROVE_LOOPS_MAX: u64 = 256;

/// Run the engine steps forever: sync, settle, and requeue every `poll`, with `prove_loops`
/// prove loops alongside. Each prove loop leases its own job ([`Node::prove_step`]), so loops
/// prove different jobs in parallel; a loop that dies leaves its lease to expire.
pub async fn run_worker<L, W, S, P>(
    node: Arc<Node<L, W, S, P>>,
    health: Arc<Health>,
    poll: Duration,
    prove_loops: u64,
) where
    L: LogBackend + 'static,
    W: LogWriter + 'static,
    S: Store + 'static,
    P: Prover + 'static,
{
    assert!(prove_loops >= 1);
    assert!(prove_loops <= PROVE_LOOPS_MAX);
    info!(?poll, prove_loops, "engine worker started");
    for holder in 0..prove_loops {
        let node = Arc::clone(&node);
        tokio::task::spawn_blocking(move || prove_loop(&node, holder, poll));
    }
    loop {
        worker_tick(&node, &health)
            .instrument(info_span!("worker_tick"))
            .await;
        tokio::time::sleep(poll).await;
    }
}

async fn worker_tick<L, W, S, P>(node: &Arc<Node<L, W, S, P>>, health: &Health)
where
    L: LogBackend + 'static,
    W: LogWriter + 'static,
    S: Store + 'static,
    P: Prover + 'static,
{
    for _ in 0..SYNC_STEPS_PER_TICK_MAX {
        let salt = match os_random() {
            Ok(salt) => salt,
            Err(status) => {
                error!(%status, "no OS randomness for the policy salt; skipping sync");
                break;
            }
        };
        match node.sync_step(salt).await {
            Ok(SyncOutcome::Advanced { .. }) => {
                health.last_sync_ok_ms.store(now_ms(), Ordering::Relaxed);
                continue;
            }
            Ok(SyncOutcome::Mismatch(_)) => health.log_misbehaved.store(true, Ordering::Relaxed),
            Ok(SyncOutcome::Halted(incident)) => {
                *health.incident.lock().expect("health lock") = Some(format!("{incident:?}"));
            }
            Ok(_) => health.last_sync_ok_ms.store(now_ms(), Ordering::Relaxed),
            Err(error) => step_failed("sync", &error),
        }
        break;
    }
    match node.open_manifest() {
        Ok(manifest) => {
            let age_ms = health.observe_manifest(manifest, now_ms());
            if let Some(manifest) = manifest {
                metrics::POLICY_ENTRIES_PENDING.set(i64::from(manifest.entries_pending));
                metrics::POLICY_PENDING_OLDEST_SECONDS.set((age_ms / 1000) as i64);
            }
        }
        Err(error) => step_failed("open_manifest", &NodeError::Store(error)),
    }
    match node.store().proof_queue_leaves() {
        Ok(leaves) => metrics::PROOF_QUEUE_DEPTH.set(leaves as i64),
        Err(error) => step_failed("queue_depth", &NodeError::Store(error)),
    }
    if let Err(error) = node.settle_step(now_ms()) {
        step_failed("settle", &error);
    }
    if let Err(error) = node.requeue_step(now_ms()).await {
        step_failed("requeue", &error);
    }
}

/// One prove loop, on its own blocking thread: prove jobs back to back, and sleep `poll`
/// when none is free. A panicking prover fails nothing: the loop restarts the step and the
/// lease it held is taken again by the same holder.
fn prove_loop<L, W, S, P>(node: &Node<L, W, S, P>, holder: u64, poll: Duration)
where
    L: LogBackend,
    W: LogWriter,
    S: Store,
    P: Prover,
{
    let span = info_span!("prove_loop", holder);
    let _enter = span.enter();
    loop {
        let step = std::panic::catch_unwind(AssertUnwindSafe(|| node.prove_step(holder, now_ms)));
        match step {
            Ok(Ok(ProveOutcome::Idle)) => std::thread::sleep(poll),
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                step_failed("prove", &error);
                std::thread::sleep(poll);
            }
            Err(_) => {
                error!(holder, "prove step panicked");
                std::thread::sleep(poll);
            }
        }
    }
}

fn step_failed(step: &str, error: &NodeError) {
    metrics::STEP_ERRORS.with_label_values(&[step]).inc();
    warn!(step, %error, "engine step failed; retrying next tick");
}

/// The gRPC service.
pub struct ArborService<L, W, S, P> {
    node: Arc<Node<L, W, S, P>>,
    verifier: Arc<Verifier>,
}

impl<L, W, S, P> ArborService<L, W, S, P> {
    pub fn new(node: Arc<Node<L, W, S, P>>, verifier: Arc<Verifier>) -> Self {
        Self { node, verifier }
    }
}

impl<L: LogBackend, W: LogWriter, S: Store, P: Prover> ArborService<L, W, S, P> {
    /// Submit leaves as a new job. With an owner (set by the auth layer, `arbor_auth`)
    /// the job ID is `{owner}~{uuid}`, which is how job access is authorized; the
    /// server alone chooses IDs, so a client can never pick another owner's.
    async fn submit(
        &self,
        owner: Option<JobOwner>,
        leaves: Vec<Vec<u8>>,
    ) -> Result<String, Status> {
        let uuid = Uuid::new_v4().to_string();
        let id = match owner {
            Some(owner) => owner.job_id(&uuid),
            None => uuid,
        };
        let nonces = os_nonces(leaves.len())?;
        self.node
            .submit(&id, leaves, nonces, now_ms())
            .await
            .map_err(node_status)?;
        Ok(id)
    }

    /// Poll the job until `done` accepts it, at most [`WAIT_POLLS_MAX`] times.
    async fn wait_for(
        &self,
        id: &str,
        done: impl Fn(&arbor_store::Submission) -> bool,
    ) -> Result<arbor_store::Submission, Status> {
        for _ in 0..WAIT_POLLS_MAX {
            let submission = self
                .node
                .store()
                .submission(id)
                .map_err(store_status)?
                .ok_or_else(|| Status::internal(format!("job {id} vanished")))?;
            if let SubmissionState::Failed { error } = &submission.state {
                return Err(Status::aborted(format!("job {id} failed: {error}")));
            }
            if done(&submission) {
                return Ok(submission);
            }
            tokio::time::sleep(Duration::from_millis(WAIT_POLL_MS)).await;
        }
        Err(Status::deadline_exceeded(format!(
            "job {id} still running; poll GetJobStatus"
        )))
    }

    fn proof_for(&self, size_old: u64, size_new: u64) -> Result<AppendProof, Status> {
        self.node
            .store()
            .proof(size_old, size_new)
            .map_err(store_status)?
            .ok_or_else(|| Status::internal(format!("proof {size_old}..{size_new} missing")))
    }
}

/// Time an RPC, record its outcome, and run it in a span.
async fn rpc<T>(
    method: &'static str,
    body: impl Future<Output = Result<T, Status>>,
) -> Result<Response<T>, Status> {
    let started = Instant::now();
    let result = body.instrument(info_span!("rpc", method)).await;
    let code = match &result {
        Ok(_) => "ok".to_string(),
        Err(status) => format!("{:?}", status.code()),
    };
    metrics::RPC_SECONDS
        .with_label_values(&[method, &code])
        .observe(started.elapsed().as_secs_f64());
    result.map(Response::new)
}

/// 32 fresh bytes from the OS CSPRNG: an entry nonce or a policy-state salt. Never derived
/// or reused: each hides an entry or a state.
fn os_random() -> Result<[u8; 32], Status> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| Status::internal(format!("OS randomness unavailable: {e}")))?;
    Ok(bytes)
}

fn os_nonces(count: usize) -> Result<Vec<Nonce>, Status> {
    (0..count).map(|_| os_random()).collect()
}

fn node_status(error: NodeError) -> Status {
    match error {
        NodeError::Invalid(message) => Status::invalid_argument(message),
        NodeError::NotReady(message) => Status::failed_precondition(message),
        NodeError::PolicyRejected(message) => {
            Status::invalid_argument(format!("policy rejects the submission: {message}"))
        }
        NodeError::Halted(message) => Status::unavailable(format!("log halted: {message}")),
        NodeError::Log(error) => log_status(error),
        NodeError::Store(error) => store_status(error),
    }
}

fn store_status(error: StoreError) -> Status {
    match error {
        StoreError::Conflict(message) => Status::resource_exhausted(message),
        StoreError::JobNotFound(id) => Status::not_found(format!("job {id} not found")),
        error => Status::internal(format!("store: {error}")),
    }
}

fn log_status(error: LogError) -> Status {
    match error {
        LogError::Unavailable(message) => Status::unavailable(message),
        LogError::OutOfRange(message) => Status::out_of_range(message),
        LogError::Invalid(message) => Status::internal(format!("log: {message}")),
    }
}

fn proof_json(proof: &AppendProof) -> Result<Vec<u8>, Status> {
    serde_json::to_vec(proof)
        .map_err(|e| Status::internal(format!("proof serialization failed: {e}")))
}

/// Convert a `[u8; 32]` hash from proto bytes, returning a gRPC error on bad length.
fn hash_from_proto(bytes: &[u8], field_name: &str) -> Result<arbor_core::Hash, Status> {
    bytes.try_into().map_err(|_| {
        Status::invalid_argument(format!(
            "{field_name}: expected {HASH_BYTES} bytes, got {}",
            bytes.len()
        ))
    })
}

/// Convert proto `repeated bytes` to `Vec<Hash>`.
fn hashes_from_proto(proto_hashes: &[Vec<u8>]) -> Result<Vec<arbor_core::Hash>, Status> {
    proto_hashes
        .iter()
        .enumerate()
        .map(|(i, h)| hash_from_proto(h, &format!("hashes[{i}]")))
        .collect()
}

#[tonic::async_trait]
impl<L, W, S, P> Arbor for ArborService<L, W, S, P>
where
    L: LogBackend + 'static,
    W: LogWriter + 'static,
    S: Store + 'static,
    P: Prover + 'static,
{
    async fn queue_leaves(
        &self,
        request: Request<QueueLeavesRequest>,
    ) -> Result<Response<QueueLeavesResponse>, Status> {
        rpc("QueueLeaves", async {
            let id = self
                .submit(
                    request.extensions().get::<JobOwner>().cloned(),
                    request.into_inner().leaves,
                )
                .await?;
            let submission = self.wait_for(&id, |s| s.is_sequenced()).await?;
            let checkpoint = self.node.checkpoint().map_err(store_status)?;
            let last_index = submission.log_indexes.iter().flatten().max().copied();
            assert!(last_index.is_some_and(|index| index < checkpoint.tree_size));
            Ok(QueueLeavesResponse {
                root: checkpoint.root.to_vec(),
                tree_size: checkpoint.tree_size,
            })
        })
        .await
    }

    async fn prove_append(
        &self,
        request: Request<ProveAppendRequest>,
    ) -> Result<Response<ProveAppendResponse>, Status> {
        rpc("ProveAppend", async {
            let id = self
                .submit(
                    request.extensions().get::<JobOwner>().cloned(),
                    request.into_inner().leaves,
                )
                .await?;
            let submission = self.wait_for(&id, |s| s.state.is_terminal()).await?;
            let SubmissionState::Completed {
                proof_size_old,
                proof_size_new,
            } = submission.state
            else {
                unreachable!("wait_for returns failed jobs as errors");
            };
            let proof = self.proof_for(proof_size_old, proof_size_new)?;
            Ok(ProveAppendResponse {
                append_proof: proof_json(&proof)?,
                old_root: proof.statement.root_old.to_vec(),
                new_root: proof.statement.root_new.to_vec(),
                old_size: proof.statement.tree_size_old,
                new_size: proof.statement.tree_size_new,
            })
        })
        .await
    }

    async fn submit_append(
        &self,
        request: Request<SubmitAppendRequest>,
    ) -> Result<Response<SubmitAppendResponse>, Status> {
        rpc("SubmitAppend", async {
            let job_id = self
                .submit(
                    request.extensions().get::<JobOwner>().cloned(),
                    request.into_inner().leaves,
                )
                .await?;
            info!(job_id, "SubmitAppend accepted");
            Ok(SubmitAppendResponse { job_id })
        })
        .await
    }

    async fn get_job_status(
        &self,
        request: Request<GetJobStatusRequest>,
    ) -> Result<Response<GetJobStatusResponse>, Status> {
        rpc("GetJobStatus", async {
            let job_id = request.into_inner().job_id;
            let submission = self
                .node
                .store()
                .submission(&job_id)
                .map_err(store_status)?
                .ok_or_else(|| Status::not_found(format!("job {job_id} not found")))?;
            let mut response = GetJobStatusResponse {
                job_id,
                ..Default::default()
            };
            match submission.state {
                SubmissionState::Pending if submission.is_sequenced() => {
                    response.status = "in_progress".into();
                }
                SubmissionState::Pending => response.status = "pending".into(),
                SubmissionState::Failed { error } => {
                    response.status = "failed".into();
                    response.error = error;
                }
                SubmissionState::Completed {
                    proof_size_old,
                    proof_size_new,
                } => {
                    let proof = self.proof_for(proof_size_old, proof_size_new)?;
                    let covering = self
                        .node
                        .covering_proofs(&submission)
                        .map_err(node_status)?;
                    // The scalars name the last batch, which the covering list ends with.
                    let last = covering.last().expect("a completed job covers its entries");
                    assert_eq!(
                        (last.size_old, last.size_new),
                        (proof_size_old, proof_size_new)
                    );
                    response.status = "completed".into();
                    response.old_size = proof_size_old;
                    response.new_size = proof_size_new;
                    response.append_proof = proof_json(&proof)?;
                    response.proofs = covering
                        .into_iter()
                        .map(|proof| proto::CoveringProof {
                            old_size: proof.size_old,
                            new_size: proof.size_new,
                            leaf_indexes: proof.leaf_indexes,
                        })
                        .collect();
                }
            }
            Ok(response)
        })
        .await
    }

    async fn verify_append_proof(
        &self,
        request: Request<VerifyAppendProofRequest>,
    ) -> Result<Response<VerifyAppendProofResponse>, Status> {
        rpc("VerifyAppendProof", async {
            let req = request.into_inner();
            let append_proof: AppendProof = serde_json::from_slice(&req.append_proof)
                .map_err(|e| Status::invalid_argument(format!("invalid append_proof: {e}")))?;
            let statement = append_proof.statement;
            let verifier = Arc::clone(&self.verifier);
            let valid = tokio::task::spawn_blocking(move || verifier.verify_append(&append_proof))
                .await
                .map_err(|e| Status::internal(format!("verifier task panicked: {e}")))?
                .map_err(|e| Status::internal(format!("verification failed: {e}")))?;
            info!(
                valid,
                statement.tree_size_old, statement.tree_size_new, "verified"
            );
            Ok(VerifyAppendProofResponse {
                valid,
                old_root: statement.root_old.to_vec(),
                new_root: statement.root_new.to_vec(),
                old_size: statement.tree_size_old,
                new_size: statement.tree_size_new,
            })
        })
        .await
    }

    async fn get_inclusion_proof(
        &self,
        request: Request<GetInclusionProofRequest>,
    ) -> Result<Response<GetInclusionProofResponse>, Status> {
        rpc("GetInclusionProof", async {
            let req = request.into_inner();
            let proof = self
                .node
                .log()
                .inclusion_proof(req.leaf_index, req.tree_size)
                .await
                .map_err(log_status)?;
            Ok(GetInclusionProofResponse {
                leaf_index: proof.leaf_index,
                tree_size: proof.tree_size,
                hashes: proof.hashes.iter().map(|h| h.to_vec()).collect(),
            })
        })
        .await
    }

    async fn verify_inclusion_proof(
        &self,
        request: Request<VerifyInclusionProofRequest>,
    ) -> Result<Response<VerifyInclusionProofResponse>, Status> {
        rpc("VerifyInclusionProof", async {
            let req = request.into_inner();
            let leaf_hash = hash_from_proto(&req.leaf_hash, "leaf_hash")?;
            let expected_root = hash_from_proto(&req.expected_root, "expected_root")?;
            let proof = InclusionProof {
                leaf_index: req.leaf_index,
                tree_size: req.tree_size,
                hashes: hashes_from_proto(&req.hashes)?,
            };
            let valid = Verifier::verify_inclusion(&proof, &leaf_hash, &expected_root);
            Ok(VerifyInclusionProofResponse { valid })
        })
        .await
    }

    async fn get_consistency_proof(
        &self,
        request: Request<GetConsistencyProofRequest>,
    ) -> Result<Response<GetConsistencyProofResponse>, Status> {
        rpc("GetConsistencyProof", async {
            let req = request.into_inner();
            let proof = self
                .node
                .log()
                .consistency_proof(req.first_tree_size, req.second_tree_size)
                .await
                .map_err(log_status)?;
            Ok(GetConsistencyProofResponse {
                old_size: proof.old_size,
                new_size: proof.new_size,
                hashes: proof.hashes.iter().map(|h| h.to_vec()).collect(),
            })
        })
        .await
    }

    async fn verify_consistency_proof(
        &self,
        request: Request<VerifyConsistencyProofRequest>,
    ) -> Result<Response<VerifyConsistencyProofResponse>, Status> {
        rpc("VerifyConsistencyProof", async {
            let req = request.into_inner();
            let old_root = hash_from_proto(&req.old_root, "old_root")?;
            let new_root = hash_from_proto(&req.new_root, "new_root")?;
            let proof = ConsistencyProof {
                old_size: req.old_size,
                new_size: req.new_size,
                hashes: hashes_from_proto(&req.hashes)?,
            };
            let valid = Verifier::verify_consistency(&proof, &old_root, &new_root);
            Ok(VerifyConsistencyProofResponse { valid })
        })
        .await
    }

    async fn get_tree_state(
        &self,
        _request: Request<GetTreeStateRequest>,
    ) -> Result<Response<GetTreeStateResponse>, Status> {
        rpc("GetTreeState", async {
            let checkpoint = self.node.checkpoint().map_err(store_status)?;
            Ok(GetTreeStateResponse {
                root: checkpoint.root.to_vec(),
                tree_size: checkpoint.tree_size,
            })
        })
        .await
    }

    async fn get_stored_proof(
        &self,
        request: Request<GetStoredProofRequest>,
    ) -> Result<Response<GetStoredProofResponse>, Status> {
        rpc("GetStoredProof", async {
            let req = request.into_inner();
            let proof = self
                .node
                .store()
                .proof(req.old_size, req.new_size)
                .map_err(store_status)?
                .ok_or_else(|| {
                    Status::not_found(format!("no proof for {}..{}", req.old_size, req.new_size))
                })?;
            Ok(GetStoredProofResponse {
                append_proof: proof_json(&proof)?,
                old_root: proof.statement.root_old.to_vec(),
                new_root: proof.statement.root_new.to_vec(),
                old_size: proof.statement.tree_size_old,
                new_size: proof.statement.tree_size_new,
            })
        })
        .await
    }

    async fn get_receipt(
        &self,
        request: Request<GetReceiptRequest>,
    ) -> Result<Response<GetReceiptResponse>, Status> {
        rpc("GetReceipt", async {
            let req = request.into_inner();
            let receipt = self
                .node
                .receipt(&req.job_id, req.index)
                .map_err(node_status)?;
            Ok(GetReceiptResponse {
                leaf_index: receipt.inclusion.leaf_index,
                receipt: serde_json::to_vec(&receipt)
                    .map_err(|e| Status::internal(format!("receipt serialization: {e}")))?,
            })
        })
        .await
    }

    async fn list_stored_proofs(
        &self,
        _request: Request<ListStoredProofsRequest>,
    ) -> Result<Response<ListStoredProofsResponse>, Status> {
        rpc("ListStoredProofs", async {
            let listings = self.node.store().proofs().map_err(store_status)?;
            let proofs = listings
                .into_iter()
                .enumerate()
                .map(|(position, listing)| StoredProofSummary {
                    id: position as i64,
                    old_size: listing.size_old,
                    new_size: listing.size_new,
                    old_root: listing.root_old.to_vec(),
                    new_root: listing.root_new.to_vec(),
                    proof_bytes_len: listing.proof_bytes_len as u64,
                    created_at: 0,
                })
                .collect();
            Ok(ListStoredProofsResponse { proofs })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(entries_pending: u32, opened_ms: Option<u64>) -> Option<OpenManifest> {
        Some(OpenManifest {
            entries_pending,
            opened_ms,
        })
    }

    #[test]
    fn a_manifest_open_past_the_limit_degrades_health() {
        let health = Health::new(Some(60_000));
        assert_eq!(health.observe_manifest(open(2, Some(1)), 50_001), 50_000);
        health.last_sync_ok_ms.store(50_001, Ordering::Relaxed);
        assert!(health.check(50_001).is_ok());
        // A fresh process (as after a crash) sees the same durable open time.
        let health = Health::new(Some(60_000));
        assert_eq!(health.observe_manifest(open(5, Some(1)), 60_002), 60_001);
        health.last_sync_ok_ms.store(60_002, Ordering::Relaxed);
        let error = health.check(60_002).unwrap_err();
        assert!(
            error.starts_with("degraded: a signed manifest has been open 60 s"),
            "{error}"
        );
        assert!(health
            .details()
            .contains("policy_pending_oldest_seconds 60\n"));
        // Fully signed: nothing pending, no age.
        assert_eq!(health.observe_manifest(open(0, None), 200_000), 0);
        health.last_sync_ok_ms.store(200_000, Ordering::Relaxed);
        assert!(health.check(200_000).is_ok());

        // Without the flag, age never fails the check.
        let health = Health::new(None);
        health.observe_manifest(open(1, Some(0)), 10_000_000);
        health.last_sync_ok_ms.store(10_000_000, Ordering::Relaxed);
        assert!(health.check(10_000_000).is_ok());
    }
}
