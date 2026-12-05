//! Engine behavior against an in-memory log. `arbor-sim` covers faults; this checks the
//! happy path and the misbehavior the engine must catch.

use std::sync::Mutex;

use arbor_core::{apply_append, AppendProof, AppendWitness, CompactRange};
use arbor_log::{ConsistencyProof, InclusionProof, LogBackend, LogError, LogWriter, SignedRoot};
use arbor_server::node::{Mismatch, Node, ProveOutcome, Prover, SyncOutcome};
use arbor_store::{MemoryStore, SqliteStore, Store, SubmissionState};

/// A log that sequences queued leaves on `integrate` and can be told to lie about its root.
#[derive(Default)]
struct MemLog {
    leaves: Mutex<Vec<Vec<u8>>>,
    queued: Mutex<Vec<Vec<u8>>>,
    forged_root: Mutex<Option<arbor_core::Hash>>,
}

impl MemLog {
    fn integrate(&self) {
        let queued: Vec<_> = self.queued.lock().unwrap().drain(..).collect();
        self.leaves.lock().unwrap().extend(queued);
    }

    fn append_foreign(&self, leaf: &[u8]) {
        self.leaves.lock().unwrap().push(leaf.to_vec());
    }
}

impl LogWriter for &MemLog {
    async fn queue_leaves(&self, leaves: &[Vec<u8>]) -> Result<(), LogError> {
        self.queued.lock().unwrap().extend_from_slice(leaves);
        Ok(())
    }
}

impl LogBackend for &MemLog {
    async fn latest_root(&self) -> Result<SignedRoot, LogError> {
        let leaves = self.leaves.lock().unwrap();
        let mut compact = CompactRange::new();
        for leaf in leaves.iter() {
            compact.append(leaf);
        }
        let root_hash = self.forged_root.lock().unwrap().unwrap_or(compact.root());
        Ok(SignedRoot {
            tree_size: compact.size(),
            root_hash,
            ..Default::default()
        })
    }

    async fn leaves(&self, start: u64, count: u64) -> Result<Vec<Vec<u8>>, LogError> {
        let leaves = self.leaves.lock().unwrap();
        let end = (start + count).min(leaves.len() as u64);
        Ok(leaves[start.min(end) as usize..end as usize].to_vec())
    }

    async fn inclusion_proof(&self, _: u64, _: u64) -> Result<InclusionProof, LogError> {
        Err(LogError::Unavailable("not needed".into()))
    }

    async fn consistency_proof(&self, _: u64, _: u64) -> Result<ConsistencyProof, LogError> {
        Err(LogError::Unavailable("not needed".into()))
    }
}

struct StubProver;

impl Prover for StubProver {
    fn prove(&self, witness: &AppendWitness) -> Result<AppendProof, String> {
        let statement = apply_append(witness).map_err(|e| format!("{e:?}"))?;
        Ok(AppendProof::new(statement, vec![0xAB]))
    }
}

async fn submit_sync_prove_settle<S: Store>(store: S) {
    let log = MemLog::default();
    let node = Node::new(&log, &log, store, StubProver);

    node.submit("job-a", vec![b"a0".to_vec(), b"a1".to_vec()], 0)
        .await
        .unwrap();
    // Another writer appends first: the proof must cover it, and job-a's leaves land at 1 and 2.
    log.append_foreign(b"foreign");
    log.integrate();

    assert_eq!(
        node.sync_step().await.unwrap(),
        SyncOutcome::Advanced {
            size_old: 0,
            size_new: 3
        }
    );
    assert_eq!(node.settle_step(1).unwrap(), 0, "not proven yet");
    assert_eq!(
        node.prove_step().unwrap(),
        ProveOutcome::Completed { job_id: 0 }
    );
    assert_eq!(node.prove_step().unwrap(), ProveOutcome::Idle);
    assert_eq!(node.settle_step(2).unwrap(), 1);

    let submission = node.store().submission("job-a").unwrap().unwrap();
    assert_eq!(submission.log_indexes, vec![Some(1), Some(2)]);
    assert_eq!(
        submission.state,
        SubmissionState::Completed {
            proof_size_old: 0,
            proof_size_new: 3
        }
    );
    let proof = node.store().proof(0, 3).unwrap().unwrap();
    assert_eq!(proof.statement.root_new, node.checkpoint().unwrap().root);
    assert_eq!(
        node.sync_step().await.unwrap(),
        SyncOutcome::UpToDate { tree_size: 3 }
    );
}

#[tokio::test]
async fn memory_store_end_to_end() {
    submit_sync_prove_settle(MemoryStore::new()).await;
}

#[tokio::test]
async fn sqlite_store_end_to_end() {
    submit_sync_prove_settle(SqliteStore::in_memory().unwrap()).await;
}

#[tokio::test]
async fn forged_root_is_detected_and_not_committed() {
    let log = MemLog::default();
    let node = Node::new(&log, &log, MemoryStore::new(), StubProver);
    log.append_foreign(b"x");
    *log.forged_root.lock().unwrap() = Some([7; 32]);

    assert_eq!(
        node.sync_step().await.unwrap(),
        SyncOutcome::Mismatch(Mismatch::RootDiffers { tree_size: 1 })
    );
    assert_eq!(node.checkpoint().unwrap().tree_size, 0);
    assert_eq!(node.prove_step().unwrap(), ProveOutcome::Idle);

    // Honest again: the same leaf syncs. Then a fork at the same size is equivocation.
    *log.forged_root.lock().unwrap() = None;
    assert!(matches!(
        node.sync_step().await.unwrap(),
        SyncOutcome::Advanced { .. }
    ));
    *log.forged_root.lock().unwrap() = Some([9; 32]);
    assert_eq!(
        node.sync_step().await.unwrap(),
        SyncOutcome::Mismatch(Mismatch::Equivocation { tree_size: 1 })
    );
}

#[tokio::test]
async fn unsequenced_job_fails_at_deadline_and_requeues_before() {
    let log = MemLog::default();
    let node = Node::new(&log, &log, MemoryStore::new(), StubProver);
    node.submit("job-b", vec![b"b".to_vec()], 0).await.unwrap();
    log.queued.lock().unwrap().clear(); // the log lost it

    let interval = arbor_server::node::REQUEUE_INTERVAL_MS;
    assert_eq!(node.requeue_step(interval - 1).await.unwrap(), 0);
    assert_eq!(node.requeue_step(interval).await.unwrap(), 1);
    assert_eq!(log.queued.lock().unwrap().len(), 1);

    log.queued.lock().unwrap().clear();
    let deadline = arbor_server::node::SUBMISSION_DEADLINE_MS;
    assert_eq!(node.settle_step(deadline - 1).unwrap(), 0);
    assert_eq!(node.settle_step(deadline).unwrap(), 1);
    let state = node.store().submission("job-b").unwrap().unwrap().state;
    assert!(matches!(state, SubmissionState::Failed { .. }), "{state:?}");
}
