//! A [`MemoryStore`] behind a fault injector. Each call may fail before it applies (the write
//! is lost) or, for writes, after (the write is durable but the caller sees an error), which is
//! what a crash between the commit and the reply looks like.

use std::sync::{Arc, Mutex};

use arbor_core::{AppendProof, CommittedEntry};
use arbor_store::{
    Checkpoint, MemoryStore, ProofJob, ProofListing, Store, StoreError, Submission,
    SubmissionState, SyncCommit,
};

use crate::prng::Prng;

/// What the injector did on one call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreFault {
    /// The call failed and changed nothing.
    Before,
    /// The write applied, then the call failed.
    After,
}

pub struct FaultState {
    pub prng: Prng,
    /// Chance per call of a fault, per mille. Zero heals the store.
    pub rate_per_mille: u32,
    /// Faults injected since the simulator last looked; it may crash the node on one.
    pub fired: Vec<StoreFault>,
}

#[derive(Clone)]
pub struct FaultyStore {
    pub inner: Arc<MemoryStore>,
    pub faults: Arc<Mutex<FaultState>>,
}

impl FaultyStore {
    fn draw(&self, write: bool) -> Option<StoreFault> {
        let mut faults = self.faults.lock().expect("fault lock");
        let rate = faults.rate_per_mille;
        if !faults.prng.chance(rate) {
            return None;
        }
        let fault = if write && faults.prng.chance(500) {
            StoreFault::After
        } else {
            StoreFault::Before
        };
        faults.fired.push(fault);
        Some(fault)
    }

    fn read<T>(
        &self,
        call: impl FnOnce(&MemoryStore) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        match self.draw(false) {
            None => call(&self.inner),
            Some(_) => Err(StoreError::Io("injected read fault".into())),
        }
    }

    fn write<T>(
        &self,
        call: impl FnOnce(&MemoryStore) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        match self.draw(true) {
            None => call(&self.inner),
            Some(StoreFault::Before) => Err(StoreError::Io("injected write fault".into())),
            Some(StoreFault::After) => {
                call(&self.inner)?;
                Err(StoreError::Io(
                    "injected fault after a durable write".into(),
                ))
            }
        }
    }
}

impl Store for FaultyStore {
    fn checkpoint(&self) -> Result<Option<Checkpoint>, StoreError> {
        self.read(|s| s.checkpoint())
    }

    fn commit_sync(&self, commit: &SyncCommit) -> Result<(), StoreError> {
        self.write(|s| s.commit_sync(commit))
    }

    fn proof_job_lease(
        &self,
        holder: u64,
        now_ms: u64,
        lease_ms: u64,
    ) -> Result<Option<ProofJob>, StoreError> {
        self.write(|s| s.proof_job_lease(holder, now_ms, lease_ms))
    }

    fn proof_queue_leaves(&self) -> Result<u64, StoreError> {
        self.read(|s| s.proof_queue_leaves())
    }

    fn proof_job_covering(&self, log_index: u64) -> Result<Option<ProofJob>, StoreError> {
        self.read(|s| s.proof_job_covering(log_index))
    }

    fn proof_job_complete(&self, id: u64, proof: &AppendProof) -> Result<bool, StoreError> {
        self.write(|s| s.proof_job_complete(id, proof))
    }

    fn proof_job_fail(
        &self,
        id: u64,
        holder: u64,
        now_ms: u64,
        error: &str,
    ) -> Result<bool, StoreError> {
        self.write(|s| s.proof_job_fail(id, holder, now_ms, error))
    }

    fn submission_create(
        &self,
        submission: &Submission,
        entries: &[CommittedEntry],
    ) -> Result<(), StoreError> {
        self.write(|s| s.submission_create(submission, entries))
    }

    fn submission_entries(&self, submission_index: u64) -> Result<Vec<CommittedEntry>, StoreError> {
        self.read(|s| s.submission_entries(submission_index))
    }

    fn submissions_open(&self) -> Result<Vec<Submission>, StoreError> {
        self.read(|s| s.submissions_open())
    }

    fn submission(&self, id: &str) -> Result<Option<Submission>, StoreError> {
        self.read(|s| s.submission(id))
    }

    fn submission_settle(&self, id: &str, state: &SubmissionState) -> Result<(), StoreError> {
        self.write(|s| s.submission_settle(id, state))
    }

    fn proof(&self, size_old: u64, size_new: u64) -> Result<Option<AppendProof>, StoreError> {
        self.read(|s| s.proof(size_old, size_new))
    }

    fn proofs(&self) -> Result<Vec<ProofListing>, StoreError> {
        self.read(|s| s.proofs())
    }
}
