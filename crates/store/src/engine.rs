//! Durable state of the Arbor engine (`arbor_server::node`).
//!
//! The engine keeps no state in memory between steps: everything it knows is here, so a crash
//! at any point loses nothing that was acknowledged. Every method is atomic: it either applies
//! completely or not at all. A method may also apply and then report an error (a lost
//! acknowledgement); callers must tolerate that by rereading state, never by assuming.
//!
//! The store is operator-private: it holds every submitted entry and the nonce that opens its
//! commitment in the log (in `submission_entries` and in proof job witnesses). Only commitments
//! leave it, except as prover input and in receipts for an entry's owner.
//!
//! [`MemoryStore`] is the reference implementation, used by tests and the simulator;
//! [`crate::SqliteStore`] is the production one. Both must pass the same contract tests.

use std::collections::BTreeMap;
use std::sync::Mutex;

use arbor_core::{empty_tree_root, AppendProof, AppendWitness, CommittedEntry, Hash};

use crate::StoreError;

/// Most leaves one submission may carry.
pub const SUBMISSION_LEAVES_MAX: usize = 256;
/// Most submissions open (not yet completed or failed) at once. Submitting past this fails, so
/// the engine's per-step work stays bounded.
pub const SUBMISSIONS_OPEN_MAX: usize = 1024;
/// Most proof summaries one list call returns.
pub const PROOFS_LIST_MAX: usize = 1024;

/// The last log state the engine verified against a signed root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub tree_size: u64,
    pub root: Hash,
    /// Compact range of the tree: subtree roots, largest first.
    pub frontier: Vec<Hash>,
    /// Policy state after the last leaf, when the engine runs a policy.
    pub policy: Option<PolicyCursor>,
}

impl Checkpoint {
    /// The empty log, before the first sync.
    pub fn empty() -> Self {
        Self {
            tree_size: 0,
            root: empty_tree_root(),
            frontier: Vec::new(),
            policy: None,
        }
    }
}

/// Private policy state at a checkpoint, with the salt its public commitment uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyCursor {
    /// `arbor_policy::State::encode` of the state.
    pub state: Vec<u8>,
    pub salt: Hash,
    /// Public salted commitment to `state`.
    pub commitment: Hash,
    /// The signed manifest `state` ends inside, if any; `None` when the head is fully signed.
    pub manifest_open: Option<ManifestOpen>,
}

/// When the open manifest's first entry was admitted. Stored with the checkpoint, so its age
/// survives restarts: a crash-looping service cannot hide a signer that died mid-batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ManifestOpen {
    /// Log index of the manifest's first pending entry; identifies the manifest.
    pub first_log_index: u64,
    /// Admission time of the submission holding that entry.
    pub opened_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofJobState {
    Pending,
    Completed,
    Failed,
}

/// A request to prove the log transition `size_old..size_new`. Created by sync together with
/// the checkpoint it ends at, so proof jobs tile the log with no gaps or overlaps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofJob {
    /// Position in creation order, from 0.
    pub id: u64,
    pub size_old: u64,
    pub size_new: u64,
    pub root_old: Hash,
    pub root_new: Hash,
    pub witness: AppendWitness,
    pub state: ProofJobState,
    pub error: Option<String>,
    /// The prover working on this job, while it is pending.
    pub lease: Option<ProofLease>,
}

/// A prover's claim on a pending job. Leases decide who proves a job and who may fail it; any
/// valid proof completes it, since the job's statement is fixed when sync creates it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofLease {
    pub holder: u64,
    pub expires_ms: u64,
}

impl ProofJob {
    /// Whether `holder` may lease this job at `now_ms`: pending, and unleased, already leased
    /// to `holder` (a prove loop that restarted), or leased until no later than `now_ms`.
    pub fn leasable(&self, holder: u64, now_ms: u64) -> bool {
        self.state == ProofJobState::Pending
            && self
                .lease
                .is_none_or(|lease| lease.holder == holder || lease.expires_ms <= now_ms)
    }

    /// Whether `holder` holds this pending job's lease at `now_ms`.
    pub fn leased_by(&self, holder: u64, now_ms: u64) -> bool {
        self.state == ProofJobState::Pending
            && self
                .lease
                .is_some_and(|lease| lease.holder == holder && now_ms < lease.expires_ms)
    }
}

/// One submitted leaf observed in the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafMatch {
    pub submission_index: u64,
    pub ordinal: u32,
    pub log_index: u64,
}

/// Everything one sync step commits, atomically.
#[derive(Clone, Debug)]
pub struct SyncCommit {
    /// The checkpoint size the step started from; the commit fails with
    /// [`StoreError::Conflict`] if the stored checkpoint moved since.
    pub checkpoint_size_old: u64,
    pub checkpoint: Checkpoint,
    /// The proof job for `checkpoint_size_old..checkpoint.tree_size`, `Pending`; its `id` is
    /// assigned by the store.
    pub proof_job: ProofJob,
    pub leaf_matches: Vec<LeafMatch>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmissionState {
    /// Waiting for its leaves to appear in the log and be proven.
    Pending,
    /// Every leaf is in the log, covered by completed proofs. `proof_size_old..proof_size_new`
    /// is the proof covering its last leaf.
    Completed {
        proof_size_old: u64,
        proof_size_new: u64,
    },
    Failed {
        error: String,
    },
}

impl SubmissionState {
    pub fn is_terminal(&self) -> bool {
        !matches!(self, SubmissionState::Pending)
    }
}

/// Entries a client asked the engine to append. The log receives only their commitments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submission {
    /// Store-assigned creation order, from 0. Earlier submissions match duplicate leaves first.
    pub index: u64,
    /// Client-visible ID, unique.
    pub id: String,
    /// The log leaf for each entry: its 32-byte commitment `commit_entry(nonce, entry)`. The
    /// entries and nonces are stored separately; see [`Store::submission_entries`].
    pub leaves: Vec<Vec<u8>>,
    /// RFC 6962 leaf hash of each leaf.
    pub leaf_hashes: Vec<Hash>,
    /// Log index of each leaf once sync has seen it.
    pub log_indexes: Vec<Option<u64>>,
    pub created_ms: u64,
    pub state: SubmissionState,
}

impl Submission {
    pub fn is_sequenced(&self) -> bool {
        self.log_indexes.iter().all(Option::is_some)
    }
}

/// Summary of a stored proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofListing {
    pub size_old: u64,
    pub size_new: u64,
    pub root_old: Hash,
    pub root_new: Hash,
    pub proof_bytes_len: usize,
}

/// Durable engine state. See the module docs for the atomicity contract.
pub trait Store: Send + Sync {
    /// The stored checkpoint, or `None` before the first sync.
    fn checkpoint(&self) -> Result<Option<Checkpoint>, StoreError>;

    /// Advance the checkpoint, create the proof job for the new range, and record leaf matches.
    fn commit_sync(&self, commit: &SyncCommit) -> Result<(), StoreError>;

    /// Lease the pending job with the lowest ID that `holder` may take
    /// ([`ProofJob::leasable`]) to `holder` until `now_ms + lease_ms`, in one transaction.
    fn proof_job_lease(
        &self,
        holder: u64,
        now_ms: u64,
        lease_ms: u64,
    ) -> Result<Option<ProofJob>, StoreError>;

    /// Leaves covered by pending proof jobs (the proof queue depth).
    fn proof_queue_leaves(&self) -> Result<u64, StoreError>;

    /// The proof job whose range contains `log_index`.
    fn proof_job_covering(&self, log_index: u64) -> Result<Option<ProofJob>, StoreError>;

    /// Store the job's proof and mark it completed, whoever holds its lease. Returns false,
    /// changing nothing, when the job is already terminal: the first proof wins, once.
    fn proof_job_complete(&self, id: u64, proof: &AppendProof) -> Result<bool, StoreError>;

    /// Mark the job failed if `holder` holds its lease at `now_ms` ([`ProofJob::leased_by`]).
    /// Returns whether it did; a prover that lost its lease cannot fail the job.
    fn proof_job_fail(
        &self,
        id: u64,
        holder: u64,
        now_ms: u64,
        error: &str,
    ) -> Result<bool, StoreError>;

    /// Create a pending submission with the private openings of its leaves; `index`,
    /// `log_indexes`, and `state` are assigned by the store. Fails with
    /// [`StoreError::Conflict`] when the ID exists or too many are open.
    fn submission_create(
        &self,
        submission: &Submission,
        entries: &[CommittedEntry],
    ) -> Result<(), StoreError>;

    /// The private entries and nonces of a submission, in leaf order.
    fn submission_entries(&self, submission_index: u64) -> Result<Vec<CommittedEntry>, StoreError>;

    /// Open submissions in creation order, at most [`SUBMISSIONS_OPEN_MAX`].
    fn submissions_open(&self) -> Result<Vec<Submission>, StoreError>;

    fn submission(&self, id: &str) -> Result<Option<Submission>, StoreError>;

    /// Move a pending submission to a terminal state. Settling a terminal submission is a no-op.
    fn submission_settle(&self, id: &str, state: &SubmissionState) -> Result<(), StoreError>;

    fn proof(&self, size_old: u64, size_new: u64) -> Result<Option<AppendProof>, StoreError>;

    /// Stored proofs ordered by `size_new`, at most [`PROOFS_LIST_MAX`].
    fn proofs(&self) -> Result<Vec<ProofListing>, StoreError>;
}

/// When a lease taken at `now_ms` for `lease_ms` expires; stores keep it as a SQLite integer.
pub fn lease_expires_ms(now_ms: u64, lease_ms: u64) -> u64 {
    assert!(lease_ms > 0);
    now_ms.saturating_add(lease_ms).min(i64::MAX as u64)
}

/// Check a sync commit against the stored checkpoint. Shared by the implementations so they
/// enforce the same rules.
pub fn check_sync_commit(stored: &Checkpoint, commit: &SyncCommit) -> Result<(), StoreError> {
    if stored.tree_size != commit.checkpoint_size_old {
        return Err(StoreError::Conflict(format!(
            "checkpoint is at {}, commit expected {}",
            stored.tree_size, commit.checkpoint_size_old
        )));
    }
    let job = &commit.proof_job;
    assert!(
        commit.checkpoint.tree_size > stored.tree_size,
        "sync must advance"
    );
    assert_eq!(job.size_old, stored.tree_size);
    assert_eq!(job.size_new, commit.checkpoint.tree_size);
    assert_eq!(job.root_old, stored.root);
    assert_eq!(job.root_new, commit.checkpoint.root);
    assert_eq!(
        job.state,
        ProofJobState::Pending,
        "sync creates pending jobs"
    );
    assert!(job.error.is_none());
    assert!(job.lease.is_none(), "sync creates unleased jobs");
    for leaf_match in &commit.leaf_matches {
        assert!(leaf_match.log_index >= job.size_old);
        assert!(leaf_match.log_index < job.size_new);
    }
    Ok(())
}

/// Check that a new submission's leaves are exactly the commitments of its entries.
pub fn check_submission(submission: &Submission, entries: &[CommittedEntry]) {
    assert!(!submission.leaves.is_empty());
    assert!(submission.leaves.len() <= SUBMISSION_LEAVES_MAX);
    assert_eq!(submission.leaves.len(), submission.leaf_hashes.len());
    assert_eq!(submission.leaves.len(), entries.len());
    for (leaf, entry) in submission.leaves.iter().zip(entries) {
        assert_eq!(
            leaf.as_slice(),
            entry.leaf().as_slice(),
            "leaf is the entry's commitment"
        );
    }
}

/// In-memory [`Store`]. Atomic because every method holds one lock for its whole body.
#[derive(Default)]
pub struct MemoryStore {
    state: Mutex<MemoryState>,
}

#[derive(Clone, Default)]
struct MemoryState {
    checkpoint: Option<Checkpoint>,
    proof_jobs: Vec<ProofJob>,
    proofs: BTreeMap<(u64, u64), AppendProof>,
    submissions: Vec<Submission>,
    submission_entries: BTreeMap<u64, Vec<CommittedEntry>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// A deep copy, for simulators that model a disk snapshot.
    pub fn snapshot(&self) -> MemoryStore {
        let state = self.state.lock().expect("store lock").clone();
        MemoryStore {
            state: Mutex::new(state),
        }
    }

    /// Every proof job, in ID order (for invariant checks).
    pub fn proof_jobs(&self) -> Vec<ProofJob> {
        self.state.lock().expect("store lock").proof_jobs.clone()
    }

    /// Every submission, in creation order (for invariant checks).
    pub fn submissions(&self) -> Vec<Submission> {
        self.state.lock().expect("store lock").submissions.clone()
    }
}

impl Store for MemoryStore {
    fn checkpoint(&self) -> Result<Option<Checkpoint>, StoreError> {
        Ok(self.state.lock().expect("store lock").checkpoint.clone())
    }

    fn commit_sync(&self, commit: &SyncCommit) -> Result<(), StoreError> {
        let mut state = self.state.lock().expect("store lock");
        let stored = state.checkpoint.clone().unwrap_or_else(Checkpoint::empty);
        check_sync_commit(&stored, commit)?;
        for leaf_match in &commit.leaf_matches {
            let submission = state
                .submissions
                .iter_mut()
                .find(|s| s.index == leaf_match.submission_index)
                .expect("leaf match names an existing submission");
            let slot = &mut submission.log_indexes[leaf_match.ordinal as usize];
            assert!(slot.is_none(), "a submitted leaf matches once");
            *slot = Some(leaf_match.log_index);
        }
        let mut job = commit.proof_job.clone();
        job.id = state.proof_jobs.len() as u64;
        state.proof_jobs.push(job);
        state.checkpoint = Some(commit.checkpoint.clone());
        Ok(())
    }

    fn proof_job_lease(
        &self,
        holder: u64,
        now_ms: u64,
        lease_ms: u64,
    ) -> Result<Option<ProofJob>, StoreError> {
        assert!(lease_ms > 0);
        let mut state = self.state.lock().expect("store lock");
        let Some(job) = state
            .proof_jobs
            .iter_mut()
            .find(|job| job.leasable(holder, now_ms))
        else {
            return Ok(None);
        };
        job.lease = Some(ProofLease {
            holder,
            expires_ms: lease_expires_ms(now_ms, lease_ms),
        });
        assert!(job.leased_by(holder, now_ms));
        Ok(Some(job.clone()))
    }

    fn proof_queue_leaves(&self) -> Result<u64, StoreError> {
        let state = self.state.lock().expect("store lock");
        Ok(state
            .proof_jobs
            .iter()
            .filter(|job| job.state == ProofJobState::Pending)
            .map(|job| job.size_new - job.size_old)
            .sum())
    }

    fn proof_job_covering(&self, log_index: u64) -> Result<Option<ProofJob>, StoreError> {
        let state = self.state.lock().expect("store lock");
        Ok(state
            .proof_jobs
            .iter()
            .find(|job| job.size_old <= log_index && log_index < job.size_new)
            .cloned())
    }

    fn proof_job_complete(&self, id: u64, proof: &AppendProof) -> Result<bool, StoreError> {
        let mut state = self.state.lock().expect("store lock");
        let job = state
            .proof_jobs
            .get_mut(id as usize)
            .ok_or_else(|| StoreError::JobNotFound(id.to_string()))?;
        if job.state != ProofJobState::Pending {
            return Ok(false);
        }
        assert_eq!(proof.statement.tree_size_old, job.size_old);
        assert_eq!(proof.statement.tree_size_new, job.size_new);
        job.state = ProofJobState::Completed;
        let key = (job.size_old, job.size_new);
        let replaced = state.proofs.insert(key, proof.clone());
        assert!(replaced.is_none(), "a job's proof is stored once");
        Ok(true)
    }

    fn proof_job_fail(
        &self,
        id: u64,
        holder: u64,
        now_ms: u64,
        error: &str,
    ) -> Result<bool, StoreError> {
        let mut state = self.state.lock().expect("store lock");
        let job = state
            .proof_jobs
            .get_mut(id as usize)
            .ok_or_else(|| StoreError::JobNotFound(id.to_string()))?;
        if !job.leased_by(holder, now_ms) {
            return Ok(false);
        }
        job.state = ProofJobState::Failed;
        job.error = Some(error.to_string());
        Ok(true)
    }

    fn submission_create(
        &self,
        submission: &Submission,
        entries: &[CommittedEntry],
    ) -> Result<(), StoreError> {
        check_submission(submission, entries);
        let mut state = self.state.lock().expect("store lock");
        if state.submissions.iter().any(|s| s.id == submission.id) {
            return Err(StoreError::Conflict(format!(
                "job {} exists",
                submission.id
            )));
        }
        let open = state
            .submissions
            .iter()
            .filter(|s| !s.state.is_terminal())
            .count();
        if open >= SUBMISSIONS_OPEN_MAX {
            return Err(StoreError::Conflict("too many open jobs".into()));
        }
        let mut created = submission.clone();
        created.index = state.submissions.len() as u64;
        created.log_indexes = vec![None; created.leaves.len()];
        created.state = SubmissionState::Pending;
        state
            .submission_entries
            .insert(created.index, entries.to_vec());
        state.submissions.push(created);
        Ok(())
    }

    fn submission_entries(&self, submission_index: u64) -> Result<Vec<CommittedEntry>, StoreError> {
        let state = self.state.lock().expect("store lock");
        state
            .submission_entries
            .get(&submission_index)
            .cloned()
            .ok_or_else(|| StoreError::JobNotFound(submission_index.to_string()))
    }

    fn submissions_open(&self) -> Result<Vec<Submission>, StoreError> {
        let state = self.state.lock().expect("store lock");
        let open: Vec<Submission> = state
            .submissions
            .iter()
            .filter(|s| !s.state.is_terminal())
            .take(SUBMISSIONS_OPEN_MAX)
            .cloned()
            .collect();
        Ok(open)
    }

    fn submission(&self, id: &str) -> Result<Option<Submission>, StoreError> {
        let state = self.state.lock().expect("store lock");
        Ok(state.submissions.iter().find(|s| s.id == id).cloned())
    }

    fn submission_settle(&self, id: &str, settled: &SubmissionState) -> Result<(), StoreError> {
        assert!(settled.is_terminal());
        let mut state = self.state.lock().expect("store lock");
        let submission = state
            .submissions
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| StoreError::JobNotFound(id.to_string()))?;
        if !submission.state.is_terminal() {
            submission.state = settled.clone();
        }
        Ok(())
    }

    fn proof(&self, size_old: u64, size_new: u64) -> Result<Option<AppendProof>, StoreError> {
        let state = self.state.lock().expect("store lock");
        Ok(state.proofs.get(&(size_old, size_new)).cloned())
    }

    fn proofs(&self) -> Result<Vec<ProofListing>, StoreError> {
        let state = self.state.lock().expect("store lock");
        let mut listings: Vec<ProofListing> = state
            .proofs
            .values()
            .map(|proof| ProofListing {
                size_old: proof.statement.tree_size_old,
                size_new: proof.statement.tree_size_new,
                root_old: proof.statement.root_old,
                root_new: proof.statement.root_new,
                proof_bytes_len: proof.proof_bytes.len(),
            })
            .collect();
        listings.sort_by_key(|listing| (listing.size_new, listing.size_old));
        listings.truncate(PROOFS_LIST_MAX);
        Ok(listings)
    }
}
