//! Engine behavior against an in-memory log. `arbor-sim` covers faults; this checks the
//! happy path, privacy of entries, chunking, receipts, and the misbehavior the engine catches.

use std::sync::Mutex;

use arbor_core::{
    apply_append, hash_node, hash_rfc6962_leaf, verify_receipt, AppendProof, AppendWitness,
    CompactRange, Hash, LeafMode, Nonce,
};
use arbor_log::{ConsistencyProof, InclusionProof, LogBackend, LogError, LogWriter, SignedRoot};
use arbor_server::node::{Mismatch, Node, NodeConfig, ProveOutcome, Prover, SyncOutcome};
use arbor_store::{MemoryStore, SqliteStore, Store, SubmissionState};

/// A log that sequences queued leaves on `integrate` and can be told to lie about its root.
#[derive(Default)]
struct MemLog {
    leaves: Mutex<Vec<Vec<u8>>>,
    queued: Mutex<Vec<Vec<u8>>>,
    /// Everything the node ever sent through `LogWriter`.
    written: Mutex<Vec<Vec<u8>>>,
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

    /// Fail if the node ever wrote anything but 32-byte commitments, or an entry in plaintext.
    fn assert_no_plaintext(&self, entries: &[&[u8]]) {
        let written = self.written.lock().unwrap();
        assert!(!written.is_empty());
        for leaf in written.iter() {
            assert_eq!(leaf.len(), 32, "only 32-byte commitments are written");
            for entry in entries {
                assert_ne!(leaf.as_slice(), *entry, "plaintext entry reached the log");
            }
        }
    }
}

impl LogWriter for &MemLog {
    async fn queue_leaves(&self, leaves: &[Vec<u8>]) -> Result<(), LogError> {
        self.queued.lock().unwrap().extend_from_slice(leaves);
        self.written.lock().unwrap().extend_from_slice(leaves);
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

    async fn consistency_proof(
        &self,
        size_old: u64,
        size_new: u64,
    ) -> Result<ConsistencyProof, LogError> {
        let leaves = self.leaves.lock().unwrap();
        let hashes: Vec<Hash> = leaves[..size_new as usize]
            .iter()
            .map(|leaf| hash_rfc6962_leaf(leaf))
            .collect();
        let mut proof = Vec::new();
        subproof(size_old as usize, &hashes, true, &mut proof);
        Ok(ConsistencyProof {
            old_size: size_old,
            new_size: size_new,
            hashes: proof,
        })
    }
}

/// RFC 6962 section 2.1.2 SUBPROOF(m, D[n], b). Test scaffolding: depth is the tree height.
fn subproof(m: usize, hashes: &[Hash], complete: bool, proof: &mut Vec<Hash>) {
    let n = hashes.len();
    if m == n {
        if !complete {
            proof.push(root(hashes));
        }
        return;
    }
    let k = n.next_power_of_two() / 2;
    if m <= k {
        subproof(m, &hashes[..k], complete, proof);
        proof.push(root(&hashes[k..]));
    } else {
        subproof(m - k, &hashes[k..], false, proof);
        proof.push(root(&hashes[..k]));
    }
}

fn root(hashes: &[Hash]) -> Hash {
    if hashes.len() == 1 {
        return hashes[0];
    }
    let k = hashes.len().next_power_of_two() / 2;
    hash_node(&root(&hashes[..k]), &root(&hashes[k..]))
}

struct StubProver;

impl Prover for StubProver {
    fn prove(&self, witness: &AppendWitness) -> Result<AppendProof, String> {
        let statement = apply_append(witness).map_err(|e| format!("{e:?}"))?;
        Ok(AppendProof::new(statement, vec![0xAB]))
    }
}

/// Distinct nonces per test call; the service uses the OS CSPRNG.
fn nonces(seed: u8, count: usize) -> Vec<Nonce> {
    (0..count)
        .map(|i| {
            let mut nonce = [seed; 32];
            nonce[0] = i as u8;
            nonce
        })
        .collect()
}

async fn submit_sync_prove_settle<S: Store>(store: S) {
    let log = MemLog::default();
    let node = Node::new(&log, &log, store, StubProver, NodeConfig::default());

    let entries = vec![b"a0".to_vec(), b"a1".to_vec()];
    node.submit("job-a", entries, nonces(1, 2), 0)
        .await
        .unwrap();
    // Another writer appends first: its leaf gets its own plain-mode job, ours land at 1 and 2.
    log.append_foreign(b"foreign");
    log.assert_no_plaintext(&[b"a0", b"a1"]);
    log.integrate();

    assert_eq!(
        node.sync_step().await.unwrap(),
        SyncOutcome::Advanced {
            size_old: 0,
            size_new: 1
        }
    );
    assert_eq!(
        node.sync_step().await.unwrap(),
        SyncOutcome::Advanced {
            size_old: 1,
            size_new: 3
        }
    );
    assert_eq!(node.settle_step(1).unwrap(), 0, "not proven yet");
    assert_eq!(
        node.prove_step().unwrap(),
        ProveOutcome::Completed { job_id: 0 }
    );
    assert_eq!(
        node.prove_step().unwrap(),
        ProveOutcome::Completed { job_id: 1 }
    );
    assert_eq!(node.prove_step().unwrap(), ProveOutcome::Idle);
    assert_eq!(node.settle_step(2).unwrap(), 1);

    let submission = node.store().submission("job-a").unwrap().unwrap();
    assert_eq!(submission.log_indexes, vec![Some(1), Some(2)]);
    assert_eq!(
        submission.state,
        SubmissionState::Completed {
            proof_size_old: 1,
            proof_size_new: 3
        }
    );
    let foreign = node.store().proof(0, 1).unwrap().unwrap();
    assert_eq!(foreign.statement.leaf_mode, LeafMode::Plain);
    let ours = node.store().proof(1, 3).unwrap().unwrap();
    assert_eq!(ours.statement.leaf_mode, LeafMode::Committed);
    assert_eq!(
        ours.statement.root_old, foreign.statement.root_new,
        "proofs chain"
    );
    assert_eq!(ours.statement.root_new, node.checkpoint().unwrap().root);

    // The owner's receipt opens exactly their entry against the proved root.
    let receipt = node.receipt("job-a", 1).unwrap();
    assert_eq!(receipt.inclusion.leaf_index, 2);
    assert!(verify_receipt(&receipt, b"a1"));
    assert!(!verify_receipt(&receipt, b"a0"));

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
async fn large_jobs_split_into_chained_proofs() {
    let log = MemLog::default();
    let config = NodeConfig {
        proof_job_leaves_max: 2,
        ..NodeConfig::default()
    };
    let node = Node::new(
        &log,
        &log,
        SqliteStore::in_memory().unwrap(),
        StubProver,
        config,
    );
    let entries: Vec<Vec<u8>> = (0..5u8).map(|i| vec![i; 4]).collect();
    node.submit("job-c", entries, nonces(5, 5), 0)
        .await
        .unwrap();
    log.integrate();

    let mut ranges = Vec::new();
    for _ in 0..3 {
        match node.sync_step().await.unwrap() {
            SyncOutcome::Advanced { size_old, size_new } => ranges.push((size_old, size_new)),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(ranges, vec![(0, 2), (2, 4), (4, 5)]);
    for _ in 0..3 {
        assert!(matches!(
            node.prove_step().unwrap(),
            ProveOutcome::Completed { .. }
        ));
    }
    assert_eq!(node.settle_step(1).unwrap(), 1);
    let state = node.store().submission("job-c").unwrap().unwrap().state;
    assert_eq!(
        state,
        SubmissionState::Completed {
            proof_size_old: 4,
            proof_size_new: 5
        }
    );
    // A receipt from the middle chunk is against that chunk's statement.
    let receipt = node.receipt("job-c", 3).unwrap();
    let sizes = (
        receipt.statement.tree_size_old,
        receipt.statement.tree_size_new,
    );
    assert_eq!(sizes, (2, 4));
    assert!(verify_receipt(&receipt, &[3u8; 4]));
}

#[tokio::test]
async fn receipt_waits_for_the_proof() {
    let log = MemLog::default();
    let node = Node::new(
        &log,
        &log,
        MemoryStore::new(),
        StubProver,
        NodeConfig::default(),
    );
    node.submit("job-d", vec![b"d".to_vec()], nonces(7, 1), 0)
        .await
        .unwrap();
    assert!(node.receipt("job-d", 0).is_err(), "not in the log yet");
    log.integrate();
    node.sync_step().await.unwrap();
    assert!(node.receipt("job-d", 0).is_err(), "not proven yet");
    node.prove_step().unwrap();
    assert!(verify_receipt(&node.receipt("job-d", 0).unwrap(), b"d"));
    assert!(node.receipt("job-d", 1).is_err(), "no such entry");
}

#[tokio::test]
async fn forged_root_is_detected_and_not_committed() {
    let log = MemLog::default();
    let node = Node::new(
        &log,
        &log,
        MemoryStore::new(),
        StubProver,
        NodeConfig::default(),
    );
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
    let node = Node::new(
        &log,
        &log,
        MemoryStore::new(),
        StubProver,
        NodeConfig::default(),
    );
    node.submit("job-b", vec![b"b".to_vec()], nonces(3, 1), 0)
        .await
        .unwrap();
    log.queued.lock().unwrap().clear(); // the log lost it

    let interval = arbor_server::node::REQUEUE_INTERVAL_MS;
    assert_eq!(node.requeue_step(interval - 1).await.unwrap(), 0);
    assert_eq!(node.requeue_step(interval).await.unwrap(), 1);
    assert_eq!(log.queued.lock().unwrap().len(), 1);
    log.assert_no_plaintext(&[b"b"]);

    log.queued.lock().unwrap().clear();
    let deadline = arbor_server::node::SUBMISSION_DEADLINE_MS;
    assert_eq!(node.settle_step(deadline - 1).unwrap(), 0);
    assert_eq!(node.settle_step(deadline).unwrap(), 1);
    let state = node.store().submission("job-b").unwrap().unwrap().state;
    assert!(matches!(state, SubmissionState::Failed { .. }), "{state:?}");
}
