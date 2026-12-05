//! The Arbor engine: sync a log, queue proof jobs, prove them, and settle client submissions.
//!
//! [`Node`] is generic over the log ([`LogBackend`] and [`LogWriter`]), durable state
//! ([`Store`]), and the prover ([`Prover`]). It holds no clock, randomness, threads, or state
//! of its own between steps: callers pass the time and job IDs in, and everything else lives in
//! the store. That makes it crash-safe (restart is "construct a new node over the same store")
//! and lets `arbor-sim` drive it deterministically.
//!
//! The service runs these steps in a loop:
//!
//! - [`Node::sync_step`]: fetch new leaves, verify them against the log's signed root, and
//!   atomically commit the new checkpoint, a proof job for the range, and which submitted
//!   leaves appeared.
//! - [`Node::prove_step`]: prove the oldest pending job and store the proof.
//! - [`Node::settle_step`]: move submissions to completed or failed.
//! - [`Node::requeue_step`]: resubmit leaves the log has not sequenced yet.
//!
//! Proofs cover what the log contains, read back from it, never what a client submitted:
//! other writers may append concurrently.

use std::collections::BTreeMap;
use std::sync::Mutex;

use arbor_core::{hash_rfc6962_leaf, AppendProof, AppendWitness, CompactRange, Hash};
use arbor_log::{LogBackend, LogError, LogWriter, LEAF_BYTES_MAX, LEAVES_PER_FETCH_MAX};
use arbor_store::engine::SUBMISSION_LEAVES_MAX;
use arbor_store::{
    Checkpoint, LeafMatch, ProofJob, ProofJobState, Store, StoreError, Submission, SubmissionState,
    SyncCommit,
};
use tracing::{debug, error, info, instrument, warn};

use crate::metrics;

/// Most leaves one sync step reads, and so the most one proof job covers.
pub const PROOF_JOB_LEAVES_MAX: u64 = 256;
/// Most fetch calls one sync step makes (each returns at least one leaf or ends the step).
pub const SYNC_FETCH_CALLS_MAX: u64 = PROOF_JOB_LEAVES_MAX;
/// A submission whose leaves are not all in the log by this age fails.
pub const SUBMISSION_DEADLINE_MS: u64 = 10 * 60 * 1000;
/// How long to wait before resubmitting leaves the log has not sequenced.
pub const REQUEUE_INTERVAL_MS: u64 = 30 * 1000;
/// Longest client-chosen job ID, in bytes.
pub const JOB_ID_BYTES_MAX: usize = 64;

const _: () = assert!(PROOF_JOB_LEAVES_MAX <= arbor_core::APPEND_BATCH_LEAVES_MAX);
const _: () = assert!(SUBMISSION_LEAVES_MAX <= arbor_log::LEAVES_PER_QUEUE_MAX);

/// Generates the append proof for a witness.
pub trait Prover: Send + Sync {
    fn prove(&self, witness: &AppendWitness) -> Result<AppendProof, String>;
}

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("log: {0}")]
    Log(#[from] LogError),
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("invalid request: {0}")]
    Invalid(String),
}

/// How the log misbehaved. Each is a signed statement that contradicts verified history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mismatch {
    /// The signed root has the checkpoint's size but a different hash: the log forked.
    Equivocation { tree_size: u64 },
    /// The leaves the log served do not hash to the root it signed.
    RootDiffers { tree_size: u64 },
    /// The log's consistency proof does not connect the leaves it served to its signed root.
    InconsistentProof { size_old: u64, size_new: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncOutcome {
    UpToDate {
        tree_size: u64,
    },
    Advanced {
        size_old: u64,
        size_new: u64,
    },
    /// The signed root is older than the checkpoint (a lagging replica). Nothing changed.
    StaleRoot {
        signed_size: u64,
        local_size: u64,
    },
    /// The log returned no leaves where it should have some. Nothing changed.
    NoProgress,
    /// The log contradicted itself. Nothing changed; the checkpoint stays at verified history.
    Mismatch(Mismatch),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProveOutcome {
    Idle,
    Completed { job_id: u64 },
    Failed { job_id: u64, error: String },
}

pub struct Node<L, W, S, P> {
    log: L,
    writer: W,
    store: S,
    prover: P,
    /// When each open submission was last sent to the log. Lost on restart, which makes the
    /// first requeue step resend everything unsequenced: at-least-once delivery.
    queued_ms: Mutex<BTreeMap<String, u64>>,
}

impl<L: LogBackend, W: LogWriter, S: Store, P: Prover> Node<L, W, S, P> {
    pub fn new(log: L, writer: W, store: S, prover: P) -> Self {
        Self {
            log,
            writer,
            store,
            prover,
            queued_ms: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn log(&self) -> &L {
        &self.log
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    /// The last verified checkpoint (the empty tree before the first sync).
    pub fn checkpoint(&self) -> Result<Checkpoint, StoreError> {
        Ok(self.store.checkpoint()?.unwrap_or_else(Checkpoint::empty))
    }

    /// Durably record a submission, then send its leaves to the log. A failed send is not an
    /// error: the job is recorded and [`Node::requeue_step`] retries.
    #[instrument(skip_all, fields(job_id = id, leaves = leaves.len()))]
    pub async fn submit(
        &self,
        id: &str,
        leaves: Vec<Vec<u8>>,
        now_ms: u64,
    ) -> Result<(), NodeError> {
        validate_submission(id, &leaves)?;
        let leaf_hashes = leaves.iter().map(|leaf| hash_rfc6962_leaf(leaf)).collect();
        let submission = Submission {
            index: 0,
            id: id.to_string(),
            leaves,
            leaf_hashes,
            log_indexes: Vec::new(),
            created_ms: now_ms,
            state: SubmissionState::Pending,
        };
        self.store.submission_create(&submission)?;
        metrics::JOBS_SUBMITTED.inc();
        self.send(id, &submission.leaves, now_ms).await;
        Ok(())
    }

    async fn send(&self, id: &str, leaves: &[Vec<u8>], now_ms: u64) {
        assert!(!leaves.is_empty());
        match self.writer.queue_leaves(leaves).await {
            Ok(()) => {
                let mut queued = self.queued_ms.lock().expect("queued lock");
                queued.insert(id.to_string(), now_ms);
            }
            Err(error) => {
                metrics::LOG_ERRORS
                    .with_label_values(&["queue_leaves"])
                    .inc();
                warn!(job_id = id, %error, "queueing leaves failed; will retry");
            }
        }
    }

    /// Fetch, verify, and commit at most [`PROOF_JOB_LEAVES_MAX`] new leaves.
    #[instrument(skip_all)]
    pub async fn sync_step(&self) -> Result<SyncOutcome, NodeError> {
        let checkpoint = self.checkpoint()?;
        let signed = self.log.latest_root().await?;
        let local_size = checkpoint.tree_size;
        metrics::LOG_TREE_SIZE.set(signed.tree_size as i64);
        metrics::LOCAL_TREE_SIZE.set(local_size as i64);

        if signed.tree_size < local_size {
            metrics::STALE_ROOTS.inc();
            debug!(
                signed_size = signed.tree_size,
                local_size, "stale signed root"
            );
            return Ok(SyncOutcome::StaleRoot {
                signed_size: signed.tree_size,
                local_size,
            });
        }
        if signed.tree_size == local_size {
            if signed.root_hash != checkpoint.root {
                return Ok(self.mismatch(Mismatch::Equivocation {
                    tree_size: local_size,
                }));
            }
            return Ok(SyncOutcome::UpToDate {
                tree_size: local_size,
            });
        }

        let count_max = (signed.tree_size - local_size).min(PROOF_JOB_LEAVES_MAX);
        let leaves = self.fetch(local_size, count_max).await?;
        if leaves.is_empty() {
            return Ok(SyncOutcome::NoProgress);
        }
        let size_new = local_size + leaves.len() as u64;
        assert!(size_new <= signed.tree_size);

        let mut compact = CompactRange::from_parts(checkpoint.frontier.clone(), local_size);
        assert_eq!(
            compact.root(),
            checkpoint.root,
            "stored frontier matches stored root"
        );
        for leaf in &leaves {
            compact.append(leaf);
        }
        let root_new = compact.root();
        if size_new == signed.tree_size {
            if root_new != signed.root_hash {
                return Ok(self.mismatch(Mismatch::RootDiffers {
                    tree_size: size_new,
                }));
            }
        } else {
            let proof = self
                .log
                .consistency_proof(size_new, signed.tree_size)
                .await?;
            if !proof.verify(&root_new, &signed.root_hash) {
                return Ok(self.mismatch(Mismatch::InconsistentProof {
                    size_old: size_new,
                    size_new: signed.tree_size,
                }));
            }
        }

        let leaf_matches = self.match_leaves(local_size, &leaves)?;
        let commit = SyncCommit {
            checkpoint_size_old: local_size,
            checkpoint: Checkpoint {
                tree_size: size_new,
                root: root_new,
                frontier: compact.frontier().to_vec(),
                policy: None,
            },
            proof_job: ProofJob {
                id: 0,
                size_old: local_size,
                size_new,
                root_old: checkpoint.root,
                root_new,
                witness: AppendWitness {
                    frontier_old: checkpoint.frontier,
                    tree_size_old: local_size,
                    // Leaves read back from the log; the commitment flow
                    // (submission_entries) will prove openings instead.
                    entries_new: arbor_core::EntriesNew::Plain(leaves),
                    policy: None,
                },
                state: ProofJobState::Pending,
                error: None,
            },
            leaf_matches,
        };
        self.store.commit_sync(&commit)?;
        metrics::LOCAL_TREE_SIZE.set(size_new as i64);
        info!(size_old = local_size, size_new, "synced and verified");
        Ok(SyncOutcome::Advanced {
            size_old: local_size,
            size_new,
        })
    }

    fn mismatch(&self, mismatch: Mismatch) -> SyncOutcome {
        metrics::ROOT_MISMATCHES.inc();
        error!(
            ?mismatch,
            "log contradicts verified history; checkpoint not advanced"
        );
        SyncOutcome::Mismatch(mismatch)
    }

    /// Read up to `count_max` leaves from `start`, stopping early at an empty read.
    async fn fetch(&self, start: u64, count_max: u64) -> Result<Vec<Vec<u8>>, NodeError> {
        assert!(count_max > 0);
        assert!(count_max <= PROOF_JOB_LEAVES_MAX);
        let mut leaves: Vec<Vec<u8>> = Vec::with_capacity(count_max as usize);
        for _ in 0..SYNC_FETCH_CALLS_MAX {
            let fetched = leaves.len() as u64;
            if fetched == count_max {
                break;
            }
            let count = (count_max - fetched).min(LEAVES_PER_FETCH_MAX);
            let batch = self.log.leaves(start + fetched, count).await?;
            if batch.len() as u64 > count {
                return Err(LogError::Invalid(format!(
                    "asked for {count} leaves, got {}",
                    batch.len()
                ))
                .into());
            }
            if batch.is_empty() {
                break;
            }
            for leaf in &batch {
                if leaf.len() > LEAF_BYTES_MAX {
                    return Err(LogError::Invalid(format!("leaf of {} bytes", leaf.len())).into());
                }
            }
            leaves.extend(batch);
        }
        assert!(leaves.len() as u64 <= count_max);
        Ok(leaves)
    }

    /// Match fetched leaves to open submissions, earliest submission first.
    fn match_leaves(&self, start: u64, leaves: &[Vec<u8>]) -> Result<Vec<LeafMatch>, NodeError> {
        let mut waiting: BTreeMap<Hash, Vec<(u64, u32)>> = BTreeMap::new();
        for submission in self.store.submissions_open()? {
            for (ordinal, hash) in submission.leaf_hashes.iter().enumerate() {
                if submission.log_indexes[ordinal].is_none() {
                    let slot = (submission.index, ordinal as u32);
                    waiting.entry(*hash).or_default().push(slot);
                }
            }
        }
        let mut matches = Vec::new();
        for (offset, leaf) in leaves.iter().enumerate() {
            let Some(slots) = waiting.get_mut(&hash_rfc6962_leaf(leaf)) else {
                continue;
            };
            if slots.is_empty() {
                continue;
            }
            let (submission_index, ordinal) = slots.remove(0);
            matches.push(LeafMatch {
                submission_index,
                ordinal,
                log_index: start + offset as u64,
            });
        }
        assert!(matches.len() <= leaves.len());
        Ok(matches)
    }

    /// Prove the oldest pending job. Blocking and CPU-heavy with a real prover.
    #[instrument(skip_all)]
    pub fn prove_step(&self) -> Result<ProveOutcome, NodeError> {
        let Some(job) = self.store.proof_job_next_pending()? else {
            return Ok(ProveOutcome::Idle);
        };
        assert_eq!(job.state, ProofJobState::Pending);
        let span = tracing::info_span!("prove", job_id = job.id, job.size_old, job.size_new);
        let _enter = span.enter();
        let timer = metrics::PROOF_SECONDS.start_timer();
        let result = self.prover.prove(&job.witness);
        timer.observe_duration();
        let proof = match result.and_then(|proof| check_proof_matches_job(&job, proof)) {
            Ok(proof) => proof,
            Err(error) => {
                self.store.proof_job_fail(job.id, &error)?;
                metrics::PROOF_JOBS.with_label_values(&["failed"]).inc();
                error!(job_id = job.id, %error, "proof job failed");
                return Ok(ProveOutcome::Failed {
                    job_id: job.id,
                    error,
                });
            }
        };
        self.store.proof_job_complete(job.id, &proof)?;
        metrics::PROOF_JOBS.with_label_values(&["completed"]).inc();
        info!(job_id = job.id, "proof job completed");
        Ok(ProveOutcome::Completed { job_id: job.id })
    }

    /// Move open submissions whose outcome is known to completed or failed. Returns how many.
    #[instrument(skip_all)]
    pub fn settle_step(&self, now_ms: u64) -> Result<u64, NodeError> {
        let open = self.store.submissions_open()?;
        metrics::JOBS_OPEN.set(open.len() as i64);
        let mut settled_count = 0;
        for submission in open {
            let Some(state) = self.settlement(&submission, now_ms)? else {
                continue;
            };
            self.store.submission_settle(&submission.id, &state)?;
            let outcome = match state {
                SubmissionState::Completed { .. } => "completed",
                _ => "failed",
            };
            metrics::JOB_OUTCOMES.with_label_values(&[outcome]).inc();
            self.queued_ms
                .lock()
                .expect("queued lock")
                .remove(&submission.id);
            debug!(job_id = submission.id, outcome, "job settled");
            settled_count += 1;
        }
        Ok(settled_count)
    }

    fn settlement(
        &self,
        submission: &Submission,
        now_ms: u64,
    ) -> Result<Option<SubmissionState>, NodeError> {
        assert!(!submission.state.is_terminal());
        if !submission.is_sequenced() {
            let age_ms = now_ms.saturating_sub(submission.created_ms);
            if age_ms < SUBMISSION_DEADLINE_MS {
                return Ok(None);
            }
            return Ok(Some(SubmissionState::Failed {
                error: format!("leaves not in the log after {age_ms} ms"),
            }));
        }
        let mut last: Option<ProofJob> = None;
        for log_index in submission.log_indexes.iter().flatten() {
            let job = self
                .store
                .proof_job_covering(*log_index)?
                .expect("sync records a match only with the job covering it");
            match job.state {
                ProofJobState::Pending => return Ok(None),
                ProofJobState::Failed => {
                    return Ok(Some(SubmissionState::Failed {
                        error: format!(
                            "proof of {}..{} failed: {}",
                            job.size_old,
                            job.size_new,
                            job.error.unwrap_or_default()
                        ),
                    }))
                }
                ProofJobState::Completed => {}
            }
            if last
                .as_ref()
                .is_none_or(|last| job.size_new > last.size_new)
            {
                last = Some(job);
            }
        }
        let last = last.expect("a submission has at least one leaf");
        Ok(Some(SubmissionState::Completed {
            proof_size_old: last.size_old,
            proof_size_new: last.size_new,
        }))
    }

    /// Resend unsequenced leaves of submissions last sent at least [`REQUEUE_INTERVAL_MS`] ago
    /// (or never, since this process started).
    #[instrument(skip_all)]
    pub async fn requeue_step(&self, now_ms: u64) -> Result<u64, NodeError> {
        let mut sent_count = 0;
        for submission in self.store.submissions_open()? {
            let last_ms = self
                .queued_ms
                .lock()
                .expect("queued lock")
                .get(&submission.id)
                .copied();
            if last_ms.is_some_and(|last_ms| now_ms.saturating_sub(last_ms) < REQUEUE_INTERVAL_MS) {
                continue;
            }
            let unsequenced: Vec<Vec<u8>> = submission
                .leaves
                .iter()
                .zip(&submission.log_indexes)
                .filter(|(_, log_index)| log_index.is_none())
                .map(|(leaf, _)| leaf.clone())
                .collect();
            if unsequenced.is_empty() {
                continue;
            }
            self.send(&submission.id, &unsequenced, now_ms).await;
            sent_count += 1;
        }
        Ok(sent_count)
    }
}

fn validate_submission(id: &str, leaves: &[Vec<u8>]) -> Result<(), NodeError> {
    if id.is_empty() || id.len() > JOB_ID_BYTES_MAX {
        return Err(NodeError::Invalid(format!(
            "job ID must be 1..={JOB_ID_BYTES_MAX} bytes"
        )));
    }
    if leaves.is_empty() || leaves.len() > SUBMISSION_LEAVES_MAX {
        return Err(NodeError::Invalid(format!(
            "a job holds 1..={SUBMISSION_LEAVES_MAX} leaves, got {}",
            leaves.len()
        )));
    }
    if let Some(leaf) = leaves.iter().find(|leaf| leaf.len() > LEAF_BYTES_MAX) {
        return Err(NodeError::Invalid(format!(
            "leaf of {} bytes exceeds {LEAF_BYTES_MAX}",
            leaf.len()
        )));
    }
    Ok(())
}

/// A proof is stored only if its statement is exactly the job's verified log transition.
fn check_proof_matches_job(job: &ProofJob, proof: AppendProof) -> Result<AppendProof, String> {
    let statement = &proof.statement;
    if statement.tree_size_old != job.size_old
        || statement.tree_size_new != job.size_new
        || statement.root_old != job.root_old
        || statement.root_new != job.root_new
    {
        return Err(format!(
            "prover statement {}..{} does not match verified log transition {}..{}",
            statement.tree_size_old, statement.tree_size_new, job.size_old, job.size_new
        ));
    }
    Ok(proof)
}
