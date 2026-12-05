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
//! - [`Node::prove_step`]: lease the oldest pending job, prove it, and store the proof. Several
//!   prove loops (one per remote prover) run it concurrently; leases keep them on different
//!   jobs, and the first valid proof of a job wins.
//! - [`Node::settle_step`]: move submissions to completed or failed.
//! - [`Node::requeue_step`]: resubmit leaves the log has not sequenced yet.
//!
//! Proofs cover what the log contains, read back from it, never what a client submitted:
//! other writers may append concurrently.
//!
//! A policed log (configured with a policy) is exclusive and admission-controlled. The node is
//! its only writer and its sequencer: [`Node::submit`] checks the full policy natively against
//! the speculative state (the checkpoint's state plus every admitted, not-yet-synced entry, in
//! admission order) and durably admits or rejects the whole submission before anything reaches
//! the log. [`Node::requeue_step`] then sends admitted submissions one at a time, each only
//! after everything admitted before it is in the log, so log order is admission order. Sync
//! treats any other leaf, any reordering, and any policy rejection as an [`Incident`]: it halts
//! without committing, so a policed log never has an unproven gap.
//!
//! Entries stay private. [`Node::submit`] stores each entry with a caller-supplied random nonce
//! and sends only `commit_entry(nonce, entry)` to the log. A proof job never mixes our entries
//! with other writers' leaves: a run of our commitments is proved in committed mode (the
//! witness holds the openings), a run of foreign leaves in plain mode.

use std::collections::BTreeMap;
use std::sync::Mutex;

use arbor_chain::{plan_chunks, PlanError, PolicyCarry};
use arbor_core::{
    hash_rfc6962_leaf, AppendProof, AppendWitness, BatchTree, CommittedEntry, CompactRange,
    EntriesNew, EntryReceipt, Hash, LeafMode, Nonce, PolicyWitness,
};
use arbor_log::{LogBackend, LogError, LogWriter, LEAF_BYTES_MAX, LEAVES_PER_FETCH_MAX};
use arbor_policy::{Checker, Policy, Salt, State, Window};
use arbor_store::engine::SUBMISSION_LEAVES_MAX;
use arbor_store::{
    Checkpoint, LeafMatch, ManifestOpen, PolicyCursor, ProofJob, ProofJobState, Store, StoreError,
    Submission, SubmissionState, SyncCommit,
};
use tracing::{debug, debug_span, error, info, instrument, warn, Instrument};

use crate::metrics;

/// Hard bound on leaves in one proof job, whatever the configuration says.
pub const PROOF_JOB_LEAVES_MAX: u64 = 4096;
/// Default leaves per proof job. A 2^24-cycle proof holds about 1,120 committed 128-byte
/// entries, or about 35 policy-signed ones; the service sets this per deployment.
pub const PROOF_JOB_LEAVES_DEFAULT: u64 = 256;
/// Default leaves per proof job under a policy: 35 P-256-signed committed entries fit a
/// 2^24-cycle proof; 36 need 2^25.
pub const POLICY_PROOF_JOB_LEAVES_DEFAULT: u64 = 35;
/// Default witness size bound per proof job: the guest's 1 MiB private input, less slack.
pub const PROOF_JOB_WITNESS_BYTES_DEFAULT: u64 = (1 << 20) - WITNESS_OVERHEAD_BYTES;
/// Smallest witness budget: one maximal leaf with its framing.
pub const PROOF_JOB_WITNESS_BYTES_MIN: u64 =
    WITNESS_OVERHEAD_BYTES + LEAF_BYTES_MAX as u64 + WITNESS_LEAF_OVERHEAD_BYTES;
/// Estimated witness bytes besides the entries: frontier (64 hashes) and encoding framing.
const WITNESS_OVERHEAD_BYTES: u64 = 4096;
/// Estimated witness bytes per leaf besides its data: nonce and length framing.
const WITNESS_LEAF_OVERHEAD_BYTES: u64 = 48;
/// Most fetch calls one sync step makes (each returns at least one leaf or ends the step).
pub const SYNC_FETCH_CALLS_MAX: u64 = PROOF_JOB_LEAVES_MAX;
/// A submission whose leaves are not all in the log by this age fails.
pub const SUBMISSION_DEADLINE_MS: u64 = 10 * 60 * 1000;
/// How long to wait before resubmitting leaves the log has not sequenced.
pub const REQUEUE_INTERVAL_MS: u64 = 30 * 1000;
/// Consecutive syncs that see a signed root smaller than the checkpoint before the node
/// reports a rollback instead of waiting for a lagging replica (16 s at the service's default
/// 250 ms poll, which syncs once per tick when stale).
pub const STALE_SYNCS_ROLLBACK_MAX: u64 = 64;
/// Default proof lease: a 2^24-cycle Jolt proof takes about two minutes on one machine, so a
/// lease this long expires only for a prover that died or hung.
pub const PROOF_LEASE_MS_DEFAULT: u64 = 30 * 60 * 1000;
/// Longest client-chosen job ID, in bytes.
pub const JOB_ID_BYTES_MAX: usize = 64;

const _: () = assert!(PROOF_JOB_LEAVES_MAX <= arbor_core::APPEND_BATCH_LEAVES_MAX);
const _: () = assert!(SUBMISSION_LEAVES_MAX <= arbor_log::LEAVES_PER_QUEUE_MAX);

/// The policy every entry this node submits must follow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyConfig {
    /// Canonical policy encoding (`arbor_policy::Policy::encode`).
    pub policy_bytes: Vec<u8>,
    /// Timestamp window every entry is checked against; public in each statement.
    pub window: Window,
}

/// Per-deployment limits and policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeConfig {
    /// Most leaves one proof job covers, at most [`PROOF_JOB_LEAVES_MAX`].
    pub proof_job_leaves_max: u64,
    /// Most estimated witness bytes one proof job holds. Must fit one maximal leaf.
    pub proof_job_witness_bytes_max: u64,
    /// When set, every job of this node's own entries proves this policy, and the private
    /// policy state chains from job to job through the checkpoint.
    pub policy: Option<PolicyConfig>,
    /// How long one prove loop may hold a job before another may take it over.
    pub proof_lease_ms: u64,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            proof_job_leaves_max: PROOF_JOB_LEAVES_DEFAULT,
            proof_job_witness_bytes_max: PROOF_JOB_WITNESS_BYTES_DEFAULT,
            policy: None,
            proof_lease_ms: PROOF_LEASE_MS_DEFAULT,
        }
    }
}

impl NodeConfig {
    fn check(&self) {
        assert!(self.proof_job_leaves_max > 0);
        assert!(self.proof_job_leaves_max <= PROOF_JOB_LEAVES_MAX);
        assert!(self.proof_job_witness_bytes_max >= PROOF_JOB_WITNESS_BYTES_MIN);
        assert!(self.proof_lease_ms > 0);
        if let Some(policy) = &self.policy {
            // The service validates operator input; here a bad policy is a programming error.
            assert!(
                Policy::decode(&policy.policy_bytes).is_ok(),
                "canonical policy"
            );
            assert!(policy.window.not_before <= policy.window.not_after);
        }
    }
}

/// What [`Node::policy_step`] decided for one job.
struct PolicyStep {
    witness: Option<PolicyWitness>,
    cursor_after: Option<PolicyCursor>,
    /// Set when the policy rejects the job's entries: an incident, since admission checked them.
    rejection: Option<String>,
}

/// The manifest a policed checkpoint ends inside: its covered entries so far are the last
/// `entries_pending` leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenManifest {
    pub entries_pending: u32,
    /// When the manifest's first entry was admitted; `None` when nothing is pending.
    pub opened_ms: Option<u64>,
}

/// Generates the append proof for a witness.
/// One proof job covering part of a submission: the batch `size_old..size_new` and the log
/// indexes of the submission's entries in it, ascending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoveringProof {
    pub size_old: u64,
    pub size_new: u64,
    pub leaf_indexes: Vec<u64>,
}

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
    #[error("not ready: {0}")]
    NotReady(String),
    /// The policy rejects the submission; nothing was stored or sent.
    #[error("policy rejects the submission: {0}")]
    PolicyRejected(String),
    /// The log is halted after an incident; no submission is admitted until an operator acts.
    #[error("log halted: {0}")]
    Halted(String),
}

/// A policed log broke the node's exclusive, ordered ownership. The node halts that log: it
/// commits nothing past the last verified checkpoint, so no proof chain ever has a gap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Incident {
    /// A leaf the node did not admit, from another writer.
    ForeignLeaf { log_index: u64 },
    /// One of our leaves, but not the one admitted next.
    OutOfOrder { log_index: u64 },
    /// The policy rejects admitted entries at sync time. Admission makes this impossible unless
    /// the policy engine's admission and proving verdicts diverge, or the configuration changed.
    PolicyRejected { size_old: u64, reason: String },
    /// Stored admitted entries no longer pass the policy on restart (configuration changed).
    AdmissionDiverged { reason: String },
}

impl Incident {
    pub fn kind(&self) -> &'static str {
        match self {
            Incident::ForeignLeaf { .. } => "foreign_leaf",
            Incident::OutOfOrder { .. } => "out_of_order",
            Incident::PolicyRejected { .. } => "policy_rejected",
            Incident::AdmissionDiverged { .. } => "admission_diverged",
        }
    }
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
    /// The log has signed only roots smaller than the verified checkpoint for
    /// [`STALE_SYNCS_ROLLBACK_MAX`] syncs in a row: it lost or reset history it once signed
    /// (for example a recreated tree behind a store that persisted).
    Rollback { signed_size: u64, local_size: u64 },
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
    /// A policed log broke exclusivity, order, or policy. Nothing changed, and the node halts.
    Halted(Incident),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProveOutcome {
    Idle,
    Completed {
        job_id: u64,
    },
    Failed {
        job_id: u64,
        error: String,
    },
    /// The prover finished after the job was completed by another prover, or failed after
    /// losing its lease. Nothing changed.
    Superseded {
        job_id: u64,
    },
}

pub struct Node<L, W, S, P> {
    log: L,
    writer: W,
    store: S,
    prover: P,
    config: NodeConfig,
    /// When each open submission was last sent to the log. Lost on restart, which makes the
    /// first requeue step resend everything unsequenced: at-least-once delivery.
    queued_ms: Mutex<BTreeMap<String, u64>>,
    /// Policed logs: the speculative policy state. `None` until loaded from the store, and
    /// again after a failed admission write, whose effect is then unknown. Sync holds this lock
    /// while it commits, so a reload sees the checkpoint and submissions consistently.
    speculative: Mutex<Option<State>>,
    /// Policed logs: the incident that halted the log. In memory only; the next sync after a
    /// restart detects it again from the log's contents.
    halted: Mutex<Option<Incident>>,
    /// Consecutive syncs that saw a signed root smaller than the checkpoint.
    stale_syncs: std::sync::atomic::AtomicU64,
}

impl<L: LogBackend, W: LogWriter, S: Store, P: Prover> Node<L, W, S, P> {
    pub fn new(log: L, writer: W, store: S, prover: P, config: NodeConfig) -> Self {
        config.check();
        Self {
            log,
            writer,
            store,
            prover,
            config,
            queued_ms: Mutex::new(BTreeMap::new()),
            speculative: Mutex::new(None),
            stale_syncs: std::sync::atomic::AtomicU64::new(0),
            halted: Mutex::new(None),
        }
    }

    /// The incident that halted this log, if any.
    pub fn incident(&self) -> Option<Incident> {
        self.halted.lock().expect("halted lock").clone()
    }

    /// Policed logs: the policy state after every admitted entry (loading it if needed).
    pub fn speculative_state(&self) -> Result<Option<State>, NodeError> {
        let Some(config) = &self.config.policy else {
            return Ok(None);
        };
        let mut speculative = self.speculative.lock().expect("speculative lock");
        if speculative.is_none() {
            *speculative = Some(self.speculative_rebuild(config)?);
        }
        Ok(speculative.clone())
    }

    pub fn log(&self) -> &L {
        &self.log
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    /// Policed logs: the signed manifest still open at the checkpoint. A head is fully signed
    /// only when `entries_pending` is 0 (`PolicyStatement::entries_pending`).
    pub fn open_manifest(&self) -> Result<Option<OpenManifest>, StoreError> {
        let checkpoint = self.checkpoint()?;
        let Some(entries_pending) = entries_pending(&checkpoint) else {
            return Ok(None);
        };
        assert!(u64::from(entries_pending) <= checkpoint.tree_size);
        let opened = checkpoint.policy.as_ref().and_then(|c| c.manifest_open);
        // An open time is recorded only while entries are pending.
        assert!(opened.is_none() || entries_pending > 0);
        Ok(Some(OpenManifest {
            entries_pending,
            opened_ms: opened.map(|open| open.opened_ms),
        }))
    }

    /// The last verified checkpoint (the empty tree before the first sync).
    pub fn checkpoint(&self) -> Result<Checkpoint, StoreError> {
        Ok(self.store.checkpoint()?.unwrap_or_else(Checkpoint::empty))
    }

    /// Durably record a submission, then send its commitments to the log. `nonces` must be
    /// fresh uniform randomness, one per entry (the service reads the OS CSPRNG; the simulator
    /// a seeded PRNG). A failed send is not an error: [`Node::requeue_step`] retries.
    ///
    /// On a policed log the submission is first checked against the speculative state and
    /// rejected whole with [`NodeError::PolicyRejected`], or admitted; it is not sent here but
    /// by [`Node::requeue_step`], in admission order.
    #[instrument(skip_all, fields(job_id = id, entries = entries.len()))]
    pub async fn submit(
        &self,
        id: &str,
        entries: Vec<Vec<u8>>,
        nonces: Vec<Nonce>,
        now_ms: u64,
    ) -> Result<(), NodeError> {
        validate_submission(id, &entries, &nonces)?;
        let entries: Vec<CommittedEntry> = entries
            .into_iter()
            .zip(nonces)
            .map(|(entry, nonce)| CommittedEntry { nonce, entry })
            .collect();
        let leaves: Vec<Vec<u8>> = entries.iter().map(|entry| entry.leaf().to_vec()).collect();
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
        if let Some(config) = &self.config.policy {
            self.admit(config, &submission, &entries)?;
            metrics::JOBS_SUBMITTED.inc();
            return Ok(());
        }
        self.store.submission_create(&submission, &entries)?;
        metrics::JOBS_SUBMITTED.inc();
        self.send(id, &submission.leaves, now_ms).await;
        Ok(())
    }

    /// Check a submission against the speculative state and durably admit it, under the
    /// admission lock so admission order is total.
    fn admit(
        &self,
        config: &PolicyConfig,
        submission: &Submission,
        entries: &[CommittedEntry],
    ) -> Result<(), NodeError> {
        if let Some(incident) = self.incident() {
            return Err(NodeError::Halted(format!("{incident:?}")));
        }
        let mut speculative = self.speculative.lock().expect("speculative lock");
        if speculative.is_none() {
            *speculative = Some(self.speculative_rebuild(config)?);
        }
        let state = speculative.clone().expect("loaded above");
        let state_after = match policy_apply(config, state, entries) {
            Ok(state_after) => state_after,
            Err(reason) => {
                metrics::ADMISSION_REJECTIONS.inc();
                return Err(NodeError::PolicyRejected(reason));
            }
        };
        match self.store.submission_create(submission, entries) {
            Ok(()) => {
                *speculative = Some(state_after);
                Ok(())
            }
            Err(error) => {
                // The write may have applied before failing: reload from the store next time.
                *speculative = None;
                Err(error.into())
            }
        }
    }

    /// The checkpoint's policy state plus every admitted entry not yet synced, in admission
    /// order. Callers hold the speculative lock, which sync also holds while committing.
    fn speculative_rebuild(&self, config: &PolicyConfig) -> Result<State, NodeError> {
        let checkpoint = self.checkpoint()?;
        let mut state = match &checkpoint.policy {
            Some(cursor) => State::decode(&cursor.state).expect("stored state decodes"),
            None => State::default(),
        };
        for submission in self.store.submissions_open()? {
            let stored = self.store.submission_entries(submission.index)?;
            let unsynced: Vec<CommittedEntry> = stored
                .into_iter()
                .zip(&submission.log_indexes)
                .filter(|(_, log_index)| log_index.is_none())
                .map(|(entry, _)| entry)
                .collect();
            if unsynced.is_empty() {
                continue;
            }
            state = policy_apply(config, state, &unsynced).map_err(|reason| {
                let incident = Incident::AdmissionDiverged {
                    reason: format!("job {}: {reason}", submission.id),
                };
                self.halt(incident.clone());
                NodeError::Halted(format!("{incident:?}"))
            })?;
        }
        Ok(state)
    }

    fn halt(&self, incident: Incident) {
        metrics::INCIDENTS
            .with_label_values(&[incident.kind()])
            .inc();
        error!(?incident, "policed log halted");
        *self.halted.lock().expect("halted lock") = Some(incident);
    }

    async fn send(&self, id: &str, leaves: &[Vec<u8>], now_ms: u64) {
        assert!(!leaves.is_empty());
        // Recorded before the await, so a concurrent requeue does not resend while this send
        // is in flight; cleared on failure, so the next requeue retries at once.
        let queued = |sent: bool| {
            let mut queued = self.queued_ms.lock().expect("queued lock");
            if sent {
                queued.insert(id.to_string(), now_ms);
            } else {
                queued.remove(id);
            }
        };
        queued(true);
        match log_call("queue_leaves", self.writer.queue_leaves(leaves)).await {
            Ok(()) => {}
            Err(error) => {
                queued(false);
                warn!(job_id = id, %error, "queueing leaves failed; will retry");
            }
        }
    }

    /// Fetch, verify, and commit at most one proof job of new leaves. `salt_after` must be
    /// fresh uniform randomness; it hides the policy state after the job when one is checked.
    #[instrument(skip_all)]
    pub async fn sync_step(&self, salt_after: Salt) -> Result<SyncOutcome, NodeError> {
        let checkpoint = self.checkpoint()?;
        let signed = log_call("latest_root", self.log.latest_root()).await?;
        let local_size = checkpoint.tree_size;
        metrics::LOG_TREE_SIZE.set(signed.tree_size as i64);
        metrics::LOCAL_TREE_SIZE.set(local_size as i64);
        metrics::SYNC_LAG_LEAVES.set(signed.tree_size.saturating_sub(local_size) as i64);

        if signed.tree_size < local_size {
            return self.stale(&checkpoint, &signed).await;
        }
        self.stale_syncs
            .store(0, std::sync::atomic::Ordering::Relaxed);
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

        let count_max = (signed.tree_size - local_size).min(self.config.proof_job_leaves_max);
        let mut leaves = self.fetch(local_size, count_max).await?;
        if leaves.is_empty() {
            return Ok(SyncOutcome::NoProgress);
        }
        let mut owners = self.leaf_owners(&leaves)?;
        let job_leaves = self.job_prefix(&leaves, &owners)?;
        leaves.truncate(job_leaves);
        owners.truncate(job_leaves);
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
            let proof = log_call(
                "consistency_proof",
                self.log.consistency_proof(size_new, signed.tree_size),
            )
            .await?;
            if !proof.verify(&root_new, &signed.root_hash) {
                return Ok(self.mismatch(Mismatch::InconsistentProof {
                    size_old: size_new,
                    size_new: signed.tree_size,
                }));
            }
        }

        // Judge ownership and order only on leaves the signed root vouches for: a corrupted
        // read must be a mismatch (transient), never an incident (which halts the log).
        if self.config.policy.is_some() {
            if let Some(incident) = self.check_admission_order(local_size, &owners)? {
                self.halt(incident.clone());
                return Ok(SyncOutcome::Halted(incident));
            }
        }
        let leaf_matches: Vec<LeafMatch> = owners
            .iter()
            .enumerate()
            .filter_map(|(offset, owner)| {
                owner.map(|(submission_index, ordinal)| LeafMatch {
                    submission_index,
                    ordinal,
                    log_index: local_size + offset as u64,
                })
            })
            .collect();
        let entries_new = self.entries_new(leaves, &owners)?;
        let policy_step = self.policy_step(&checkpoint, &entries_new, salt_after);
        if let Some(reason) = policy_step.rejection {
            let incident = Incident::PolicyRejected {
                size_old: local_size,
                reason,
            };
            self.halt(incident.clone());
            return Ok(SyncOutcome::Halted(incident));
        }
        let mut cursor_after = policy_step.cursor_after;
        if let Some(cursor) = cursor_after.as_mut() {
            cursor.manifest_open = self.manifest_open(&checkpoint, cursor, size_new, &owners)?;
        }
        let commit = SyncCommit {
            checkpoint_size_old: local_size,
            checkpoint: Checkpoint {
                tree_size: size_new,
                root: root_new,
                frontier: compact.frontier().to_vec(),
                policy: cursor_after,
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
                    entries_new,
                    policy: policy_step.witness,
                },
                state: ProofJobState::Pending,
                error: None,
                lease: None,
            },
            leaf_matches,
        };
        {
            let _admission = self.speculative.lock().expect("speculative lock");
            self.store.commit_sync(&commit)?;
        }
        metrics::LOCAL_TREE_SIZE.set(size_new as i64);
        metrics::SYNC_LAG_LEAVES.set((signed.tree_size - size_new) as i64);
        if let Some(pending) = entries_pending(&commit.checkpoint) {
            metrics::POLICY_ENTRIES_PENDING.set(i64::from(pending));
        }
        info!(size_old = local_size, size_new, "synced and verified");
        Ok(SyncOutcome::Advanced {
            size_old: local_size,
            size_new,
        })
    }

    /// The policy witness for a job and the cursor after it. On a policed log every job is our
    /// own committed entries (sync halts on anything else).
    fn policy_step(
        &self,
        checkpoint: &Checkpoint,
        entries_new: &EntriesNew,
        salt_after: Salt,
    ) -> PolicyStep {
        let unchanged = PolicyStep {
            witness: None,
            cursor_after: checkpoint.policy.clone(),
            rejection: None,
        };
        let Some(config) = &self.config.policy else {
            return unchanged;
        };
        assert_eq!(
            entries_new.leaf_mode(),
            LeafMode::Committed,
            "policed jobs are ours"
        );
        let carry = match &checkpoint.policy {
            Some(cursor) => PolicyCarry {
                policy_bytes: config.policy_bytes.clone(),
                state: State::decode(&cursor.state).expect("stored state decodes"),
                salt: cursor.salt,
                window: config.window,
            },
            // The chain starts at the empty state under the all-zero salt, which any verifier
            // recomputes as `State::genesis_commitment()`.
            None => PolicyCarry {
                policy_bytes: config.policy_bytes.clone(),
                state: State::default(),
                salt: [0; 32],
                window: config.window,
            },
        };
        let tree = CompactRange::from_parts(checkpoint.frontier.clone(), checkpoint.tree_size);
        let mut salts = std::iter::once(salt_after);
        let salt_fresh = || salts.next().expect("one chunk takes one salt");
        match plan_chunks(
            &tree,
            Some(carry),
            entries_new,
            entries_new.len(),
            salt_fresh,
        ) {
            Ok(mut plan) => {
                assert_eq!(plan.witnesses.len(), 1, "a job is one chunk");
                let witness = plan.witnesses.pop().expect("one witness").policy;
                let after = plan.policy_after.expect("planned with a policy");
                assert_eq!(after.salt, salt_after);
                PolicyStep {
                    witness: Some(witness.expect("planned with a policy")),
                    cursor_after: Some(PolicyCursor {
                        commitment: after.state.commit(&after.salt).0,
                        state: after.state.encode(),
                        salt: after.salt,
                        // Set by `Node::manifest_open` once the job's leaves are known.
                        manifest_open: None,
                    }),
                    rejection: None,
                }
            }
            Err(PlanError::Policy { index, rejection }) => PolicyStep {
                rejection: Some(format!(
                    "policy rejects entry {index} of the job: {rejection:?}"
                )),
                ..unchanged
            },
            Err(PlanError::ChunkSize) => unreachable!("a job has 1..=PROOF_JOB_LEAVES_MAX leaves"),
        }
    }

    /// The manifest `cursor_after`'s state ends inside: the same one as at the checkpoint (keep
    /// its open time), or one whose first pending entry is among this job's leaves (`owners`,
    /// from `checkpoint.tree_size`), opened when that entry's submission was admitted.
    fn manifest_open(
        &self,
        checkpoint: &Checkpoint,
        cursor_after: &PolicyCursor,
        size_new: u64,
        owners: &[Option<(u64, u32)>],
    ) -> Result<Option<ManifestOpen>, NodeError> {
        let pending = State::decode(&cursor_after.state)
            .expect("planned state decodes")
            .entries_pending();
        if pending == 0 {
            return Ok(None);
        }
        assert!(u64::from(pending) <= size_new);
        let first_log_index = size_new - u64::from(pending);
        let before = checkpoint.policy.as_ref().and_then(|c| c.manifest_open);
        if let Some(open) = before.filter(|open| open.first_log_index == first_log_index) {
            return Ok(Some(open));
        }
        // A store written before open times were recorded: count from this job's first leaf.
        let offset = first_log_index.saturating_sub(checkpoint.tree_size) as usize;
        let (submission_index, _) = owners[offset].expect("a policed job is all ours");
        let opened_ms = self
            .store
            .submissions_open()?
            .iter()
            .find(|submission| submission.index == submission_index)
            .expect("a leaf matched this step belongs to an open submission")
            .created_ms;
        Ok(Some(ManifestOpen {
            first_log_index,
            opened_ms,
        }))
    }

    /// A signed root smaller than the checkpoint: a lagging replica, which catches up, or a log
    /// that lost history, which never does. A smaller root that does not extend to our verified
    /// root is a contradiction at once; one that stays smaller is a rollback after
    /// [`STALE_SYNCS_ROLLBACK_MAX`] syncs. Never a silent wait forever.
    async fn stale(
        &self,
        checkpoint: &Checkpoint,
        signed: &arbor_log::SignedRoot,
    ) -> Result<SyncOutcome, NodeError> {
        let local_size = checkpoint.tree_size;
        let signed_size = signed.tree_size;
        assert!(signed_size < local_size);
        metrics::STALE_ROOTS.inc();
        debug!(signed_size, local_size, "stale signed root");
        if signed_size > 0 {
            // A replica that lags still holds our checkpoint's tree; a log that lost it cannot
            // prove consistency and errors, which only the rollback count settles.
            let proof = log_call(
                "consistency_proof",
                self.log.consistency_proof(signed_size, local_size),
            )
            .await;
            if let Ok(proof) = proof {
                if !proof.verify(&signed.root_hash, &checkpoint.root) {
                    self.stale_syncs
                        .store(0, std::sync::atomic::Ordering::Relaxed);
                    return Ok(self.mismatch(Mismatch::InconsistentProof {
                        size_old: signed_size,
                        size_new: local_size,
                    }));
                }
            }
        }
        let stale_syncs = self
            .stale_syncs
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        if stale_syncs >= STALE_SYNCS_ROLLBACK_MAX {
            return Ok(self.mismatch(Mismatch::Rollback {
                signed_size,
                local_size,
            }));
        }
        Ok(SyncOutcome::StaleRoot {
            signed_size,
            local_size,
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
            let batch = log_call("leaves", self.log.leaves(start + fetched, count)).await?;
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

    /// For each fetched leaf, the open submission leaf it is (submission index, ordinal), or
    /// `None` for a leaf another writer appended or a duplicate of one already matched.
    fn leaf_owners(&self, leaves: &[Vec<u8>]) -> Result<Vec<Option<(u64, u32)>>, NodeError> {
        let mut waiting: BTreeMap<Hash, (u64, u32)> = BTreeMap::new();
        for submission in self.store.submissions_open()? {
            for (ordinal, hash) in submission.leaf_hashes.iter().enumerate() {
                if submission.log_indexes[ordinal].is_none() {
                    // Commitments are unique (fresh nonces), so each hash has one owner.
                    waiting.insert(*hash, (submission.index, ordinal as u32));
                }
            }
        }
        let owners: Vec<Option<(u64, u32)>> = leaves
            .iter()
            .map(|leaf| waiting.remove(&hash_rfc6962_leaf(leaf)))
            .collect();
        assert_eq!(owners.len(), leaves.len());
        Ok(owners)
    }

    /// How many leading leaves form the next proof job: one ownership mode (all ours or all
    /// foreign), within the witness byte budget, and at least one leaf.
    fn job_prefix(
        &self,
        leaves: &[Vec<u8>],
        owners: &[Option<(u64, u32)>],
    ) -> Result<usize, NodeError> {
        assert!(!leaves.is_empty());
        assert_eq!(leaves.len(), owners.len());
        let ours = owners[0].is_some();
        let mut witness_bytes = WITNESS_OVERHEAD_BYTES;
        let mut entry_bytes: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
        for (count, (leaf, owner)) in leaves.iter().zip(owners).enumerate() {
            if owner.is_some() != ours {
                return Ok(count);
            }
            let data_bytes = match owner {
                Some((submission_index, ordinal)) => {
                    if !entry_bytes.contains_key(submission_index) {
                        let sizes = self
                            .store
                            .submission_entries(*submission_index)?
                            .iter()
                            .map(|entry| entry.entry.len())
                            .collect();
                        entry_bytes.insert(*submission_index, sizes);
                    }
                    entry_bytes[submission_index][*ordinal as usize]
                }
                None => leaf.len(),
            };
            witness_bytes += data_bytes as u64 + WITNESS_LEAF_OVERHEAD_BYTES;
            if witness_bytes > self.config.proof_job_witness_bytes_max && count > 0 {
                return Ok(count);
            }
        }
        Ok(leaves.len())
    }

    /// The witness entries for one job's leaves: openings if they are ours, else the leaves.
    fn entries_new(
        &self,
        leaves: Vec<Vec<u8>>,
        owners: &[Option<(u64, u32)>],
    ) -> Result<EntriesNew, NodeError> {
        assert_eq!(leaves.len(), owners.len());
        if owners.iter().all(Option::is_none) {
            return Ok(EntriesNew::Plain(leaves));
        }
        assert!(
            owners.iter().all(Option::is_some),
            "a job has one ownership mode"
        );
        let mut openings: BTreeMap<u64, Vec<CommittedEntry>> = BTreeMap::new();
        let mut entries = Vec::with_capacity(leaves.len());
        for (leaf, owner) in leaves.iter().zip(owners) {
            let (submission_index, ordinal) = owner.expect("checked above");
            let loaded = match openings.entry(submission_index) {
                std::collections::btree_map::Entry::Occupied(slot) => slot.into_mut(),
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(self.store.submission_entries(submission_index)?)
                }
            };
            let entry = loaded[ordinal as usize].clone();
            assert_eq!(
                entry.leaf().as_slice(),
                leaf.as_slice(),
                "opening matches the log"
            );
            entries.push(entry);
        }
        Ok(EntriesNew::Committed(entries))
    }

    /// Every proof job covering a sequenced submission's entries, in log order. One submission
    /// can be sequenced into several jobs, for example across sync batches.
    pub fn covering_proofs(
        &self,
        submission: &Submission,
    ) -> Result<Vec<CoveringProof>, NodeError> {
        assert!(submission.is_sequenced());
        assert!(submission.log_indexes.len() <= SUBMISSION_LEAVES_MAX);
        let mut indexes: Vec<u64> = submission.log_indexes.iter().flatten().copied().collect();
        indexes.sort_unstable();
        let mut covering: Vec<CoveringProof> = Vec::with_capacity(indexes.len());
        for index in indexes {
            if let Some(last) = covering.last_mut() {
                assert!(index >= last.size_old);
                if index < last.size_new {
                    last.leaf_indexes.push(index);
                    continue;
                }
            }
            let job = self
                .store
                .proof_job_covering(index)?
                .expect("sync records a match only with the job covering it");
            assert!(job.size_old <= index);
            assert!(index < job.size_new);
            covering.push(CoveringProof {
                size_old: job.size_old,
                size_new: job.size_new,
                leaf_indexes: vec![index],
            });
        }
        let leaves: usize = covering.iter().map(|proof| proof.leaf_indexes.len()).sum();
        assert_eq!(leaves, submission.log_indexes.len());
        assert!(covering
            .windows(2)
            .all(|pair| pair[0].size_new <= pair[1].size_old));
        Ok(covering)
    }

    /// The owner's receipt for entry `ordinal` of job `id`: the inclusion proof against the
    /// proved statement, with the nonce that opens the commitment.
    pub fn receipt(&self, id: &str, ordinal: u32) -> Result<EntryReceipt, NodeError> {
        let submission = self
            .store
            .submission(id)?
            .ok_or_else(|| NodeError::Invalid(format!("job {id} not found")))?;
        let log_index = submission
            .log_indexes
            .get(ordinal as usize)
            .ok_or_else(|| NodeError::Invalid(format!("job {id} has no entry {ordinal}")))?
            .ok_or_else(|| NodeError::NotReady(format!("entry {ordinal} not in the log yet")))?;
        let job = self
            .store
            .proof_job_covering(log_index)?
            .expect("sync records a match only with the job covering it");
        if job.state != ProofJobState::Completed {
            return Err(NodeError::NotReady(format!(
                "proof of {}..{} is {:?}",
                job.size_old, job.size_new, job.state
            )));
        }
        let proof = self
            .store
            .proof(job.size_old, job.size_new)?
            .expect("a completed job has its proof");
        assert_eq!(proof.statement.leaf_mode, LeafMode::Committed);
        let receipt = BatchTree::new(&job.witness)
            .receipt(&proof.statement, log_index)
            .expect("the job covers the entry");
        assert!(receipt.nonce.is_some());
        Ok(receipt)
    }

    /// Lease the oldest pending job `holder` may take, until `now_ms + proof_lease_ms`.
    pub fn proof_lease(&self, holder: u64, now_ms: u64) -> Result<Option<ProofJob>, NodeError> {
        let job = self
            .store
            .proof_job_lease(holder, now_ms, self.config.proof_lease_ms)?;
        if let Some(job) = &job {
            assert!(job.leased_by(holder, now_ms));
            debug!(job_id = job.id, holder, "proof job leased");
        }
        Ok(job)
    }

    /// Record what `holder`'s prover returned for a job it leased. A valid proof completes the
    /// job unless another proof already did (first proof wins); an error fails the job only if
    /// `holder` still holds the lease at `now_ms`, so a prover that lost its lease never fails a
    /// job another prover is working on.
    pub fn proof_finish(
        &self,
        job: &ProofJob,
        holder: u64,
        now_ms: u64,
        result: Result<AppendProof, String>,
    ) -> Result<ProveOutcome, NodeError> {
        assert_eq!(job.lease.map(|lease| lease.holder), Some(holder));
        let proof = match result.and_then(|proof| check_proof_matches_job(job, proof)) {
            Ok(proof) => proof,
            Err(error) => {
                if !self.store.proof_job_fail(job.id, holder, now_ms, &error)? {
                    metrics::PROOF_JOBS.with_label_values(&["superseded"]).inc();
                    warn!(job_id = job.id, holder, %error, "proof failed after losing its lease");
                    return Ok(ProveOutcome::Superseded { job_id: job.id });
                }
                metrics::PROOF_JOBS.with_label_values(&["failed"]).inc();
                error!(job_id = job.id, holder, %error, "proof job failed");
                return Ok(ProveOutcome::Failed {
                    job_id: job.id,
                    error,
                });
            }
        };
        if !self.store.proof_job_complete(job.id, &proof)? {
            metrics::PROOF_JOBS.with_label_values(&["superseded"]).inc();
            info!(
                job_id = job.id,
                holder, "proof arrived after the job finished; dropped"
            );
            return Ok(ProveOutcome::Superseded { job_id: job.id });
        }
        metrics::PROOF_JOBS.with_label_values(&["completed"]).inc();
        info!(job_id = job.id, holder, "proof job completed");
        Ok(ProveOutcome::Completed { job_id: job.id })
    }

    /// Lease, prove, and finish one job as prove loop `holder`. Blocking and CPU-heavy with a
    /// real prover; `now_ms` is read when leasing and again when finishing.
    pub fn prove_step(
        &self,
        holder: u64,
        now_ms: impl Fn() -> u64,
    ) -> Result<ProveOutcome, NodeError> {
        let Some(job) = self.proof_lease(holder, now_ms())? else {
            return Ok(ProveOutcome::Idle);
        };
        let span =
            tracing::info_span!("prove", job_id = job.id, holder, job.size_old, job.size_new);
        let _enter = span.enter();
        let timer = metrics::PROOF_SECONDS.start_timer();
        let result = self.prover.prove(&job.witness);
        timer.observe_duration();
        self.proof_finish(&job, holder, now_ms(), result)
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
            if self.config.policy.is_some() {
                // Later admissions were checked against this one's entries, so it cannot be
                // dropped: the sequencer keeps resending it until it is in the log.
                return Ok(None);
            }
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

    /// Send leaves the log has not sequenced. Unpoliced logs: resend each submission last sent
    /// at least [`REQUEUE_INTERVAL_MS`] ago (or never, since this process started). Policed
    /// logs: see [`Node::sequence_step`].
    #[instrument(skip_all)]
    pub async fn requeue_step(&self, now_ms: u64) -> Result<u64, NodeError> {
        if self.config.policy.is_some() {
            return self.sequence_step(now_ms).await;
        }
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

    /// Policed logs: check that fetched leaves are exactly the next admitted leaves, in
    /// admission order. `owners` comes from [`Node::leaf_owners`].
    fn check_admission_order(
        &self,
        start: u64,
        owners: &[Option<(u64, u32)>],
    ) -> Result<Option<Incident>, NodeError> {
        let mut expected: Vec<(u64, u32)> = Vec::with_capacity(owners.len());
        for submission in self.store.submissions_open()? {
            for (ordinal, log_index) in submission.log_indexes.iter().enumerate() {
                if expected.len() == owners.len() {
                    break;
                }
                if log_index.is_none() {
                    expected.push((submission.index, ordinal as u32));
                }
            }
        }
        for (offset, owner) in owners.iter().enumerate() {
            let log_index = start + offset as u64;
            let Some(owner) = owner else {
                return Ok(Some(Incident::ForeignLeaf { log_index }));
            };
            if expected.get(offset) != Some(owner) {
                return Ok(Some(Incident::OutOfOrder { log_index }));
            }
        }
        Ok(None)
    }

    /// Policed logs: send the next admitted submission once everything admitted before it is
    /// in the log, and resend it every [`REQUEUE_INTERVAL_MS`] until it is. Sending one
    /// submission at a time makes log order equal admission order with any writer that keeps
    /// one call's leaves in order (see `arbor_log::LogWriter`). Returns 1 if it sent.
    pub async fn sequence_step(&self, now_ms: u64) -> Result<u64, NodeError> {
        assert!(self.config.policy.is_some());
        if self.incident().is_some() {
            return Ok(0);
        }
        let checkpoint = self.checkpoint()?;
        let signed = log_call("latest_root", self.log.latest_root()).await?;
        if signed.tree_size < checkpoint.tree_size {
            return Ok(0);
        }
        // Leaves past the checkpoint are, in order, the earliest admitted unsynced leaves; sync
        // halts if they are not.
        let mut in_log = signed.tree_size - checkpoint.tree_size;
        for submission in self.store.submissions_open()? {
            let unsynced: Vec<Vec<u8>> = submission
                .leaves
                .iter()
                .zip(&submission.log_indexes)
                .filter(|(_, log_index)| log_index.is_none())
                .map(|(leaf, _)| leaf.clone())
                .collect();
            let count = unsynced.len() as u64;
            if count <= in_log {
                in_log -= count;
                continue;
            }
            let last_ms = self
                .queued_ms
                .lock()
                .expect("queued lock")
                .get(&submission.id)
                .copied();
            if last_ms.is_some_and(|last_ms| now_ms.saturating_sub(last_ms) < REQUEUE_INTERVAL_MS) {
                return Ok(0);
            }
            let remaining = &unsynced[in_log as usize..];
            assert!(!remaining.is_empty());
            self.send(&submission.id, remaining, now_ms).await;
            return Ok(1);
        }
        Ok(0)
    }
}

fn validate_submission(id: &str, entries: &[Vec<u8>], nonces: &[Nonce]) -> Result<(), NodeError> {
    if id.is_empty() || id.len() > JOB_ID_BYTES_MAX {
        return Err(NodeError::Invalid(format!(
            "job ID must be 1..={JOB_ID_BYTES_MAX} bytes"
        )));
    }
    if entries.is_empty() || entries.len() > SUBMISSION_LEAVES_MAX {
        return Err(NodeError::Invalid(format!(
            "a job holds 1..={SUBMISSION_LEAVES_MAX} entries, got {}",
            entries.len()
        )));
    }
    if let Some(entry) = entries.iter().find(|entry| entry.len() > LEAF_BYTES_MAX) {
        return Err(NodeError::Invalid(format!(
            "entry of {} bytes exceeds {LEAF_BYTES_MAX}",
            entry.len()
        )));
    }
    // A programming error, not bad input: the caller draws the nonces.
    assert_eq!(entries.len(), nonces.len(), "one nonce per entry");
    Ok(())
}

/// Apply a whole submission to the policy state, or explain the first violation. Checking
/// submissions one by one from the carried state gives the same verdicts and final state as
/// proving them in one batch at any split (`arbor_policy::check_batch` documents this).
fn policy_apply(
    config: &PolicyConfig,
    mut state: State,
    entries: &[CommittedEntry],
) -> Result<State, String> {
    let mut checker =
        Checker::new(&config.policy_bytes, config.window).expect("config checked at startup");
    match checker.apply_all(&mut state, entries) {
        Ok(()) => Ok(state),
        Err((index, violation)) => Err(format!("entry {index}: {violation:?}")),
    }
}

fn entries_pending(checkpoint: &Checkpoint) -> Option<u32> {
    let cursor = checkpoint.policy.as_ref()?;
    Some(
        State::decode(&cursor.state)
            .expect("stored state decodes")
            .entries_pending(),
    )
}

/// One call to the log, in a span, timed in `log_seconds` and counted in `log_errors_total`.
async fn log_call<T>(
    operation: &'static str,
    call: impl std::future::Future<Output = Result<T, LogError>>,
) -> Result<T, LogError> {
    let timer = metrics::LOG_SECONDS
        .with_label_values(&[operation])
        .start_timer();
    let result = call.instrument(debug_span!("log", operation)).await;
    timer.observe_duration();
    if result.is_err() {
        metrics::LOG_ERRORS.with_label_values(&[operation]).inc();
    }
    result
}

/// A proof is stored only if its statement is exactly the job's verified log transition.
fn check_proof_matches_job(job: &ProofJob, proof: AppendProof) -> Result<AppendProof, String> {
    let statement = &proof.statement;
    if statement.tree_size_old != job.size_old
        || statement.tree_size_new != job.size_new
        || statement.root_old != job.root_old
        || statement.root_new != job.root_new
        || statement.leaf_mode != job.witness.entries_new.leaf_mode()
    {
        return Err(format!(
            "prover statement {}..{} does not match verified log transition {}..{}",
            statement.tree_size_old, statement.tree_size_new, job.size_old, job.size_new
        ));
    }
    Ok(proof)
}
