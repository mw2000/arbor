//! Engine behavior against an in-memory log. `arbor-sim` covers faults; this checks the
//! happy path, privacy of entries, chunking, receipts, and the misbehavior the engine catches.

use std::sync::Mutex;

use arbor_core::{
    hash_node, hash_rfc6962_leaf, verify_receipt, AppendProof, AppendWitness, CompactRange, Hash,
    LeafMode, Nonce,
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
        // Like Trillian, drop leaves identical to one already queued or sequenced.
        let sequenced = self.leaves.lock().unwrap().clone();
        let mut queued = self.queued.lock().unwrap();
        for leaf in leaves {
            if !sequenced.contains(leaf) && !queued.contains(leaf) {
                queued.push(leaf.clone());
            }
        }
        drop(queued);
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
        if size_new as usize > leaves.len() {
            return Err(LogError::OutOfRange(format!("{size_old}..{size_new}")));
        }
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

const SALT: [u8; 32] = [0x5a; 32];

struct StubProver;

impl Prover for StubProver {
    fn prove(&self, witness: &AppendWitness) -> Result<AppendProof, String> {
        // The exact computation the guest proves, policy check included.
        let statement = guest::append_checked(witness).map_err(|e| format!("{e:?}"))?;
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
        node.sync_step(SALT).await.unwrap(),
        SyncOutcome::Advanced {
            size_old: 0,
            size_new: 1
        }
    );
    assert_eq!(
        node.sync_step(SALT).await.unwrap(),
        SyncOutcome::Advanced {
            size_old: 1,
            size_new: 3
        }
    );
    assert_eq!(node.settle_step(1).unwrap(), 0, "not proven yet");
    assert_eq!(
        node.prove_step(0, || 0).unwrap(),
        ProveOutcome::Completed { job_id: 0 }
    );
    assert_eq!(
        node.prove_step(0, || 0).unwrap(),
        ProveOutcome::Completed { job_id: 1 }
    );
    assert_eq!(node.prove_step(0, || 0).unwrap(), ProveOutcome::Idle);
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
        node.sync_step(SALT).await.unwrap(),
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

/// A log that loses history (a recreated tree behind a persisted store) is reported as a
/// rollback within a bounded number of syncs, never waited on forever as a stale replica.
#[tokio::test]
async fn shrunk_or_reset_log_is_a_rollback_not_a_stall() {
    use arbor_server::node::STALE_SYNCS_ROLLBACK_MAX;
    for kept in [1usize, 0] {
        let log = MemLog::default();
        let node = Node::new(
            &log,
            &log,
            MemoryStore::new(),
            StubProver,
            NodeConfig::default(),
        );
        for leaf in [b"x0", b"x1", b"x2"] {
            log.append_foreign(leaf);
        }
        assert!(matches!(
            node.sync_step(SALT).await.unwrap(),
            SyncOutcome::Advanced { size_new: 3, .. }
        ));
        log.leaves.lock().unwrap().truncate(kept);
        for _ in 1..STALE_SYNCS_ROLLBACK_MAX {
            assert!(matches!(
                node.sync_step(SALT).await.unwrap(),
                SyncOutcome::StaleRoot { .. }
            ));
        }
        assert_eq!(
            node.sync_step(SALT).await.unwrap(),
            SyncOutcome::Mismatch(Mismatch::Rollback {
                signed_size: kept as u64,
                local_size: 3
            })
        );
        assert_eq!(
            node.checkpoint().unwrap().tree_size,
            3,
            "nothing rolled back locally"
        );
    }
}

/// Leases on the production store: loops prove different jobs; an expired lease is taken
/// over; the first proof wins and a late one is dropped; a prover that lost its lease cannot
/// fail the job.
#[tokio::test]
async fn proof_leases_give_one_completion_per_job() {
    let log = MemLog::default();
    let config = NodeConfig {
        proof_lease_ms: 1000,
        ..NodeConfig::default()
    };
    let node = Node::new(
        &log,
        &log,
        SqliteStore::in_memory().unwrap(),
        StubProver,
        config,
    );
    log.append_foreign(b"j0");
    node.sync_step(SALT).await.unwrap();
    log.append_foreign(b"j1");
    node.sync_step(SALT).await.unwrap();

    let a = node.proof_lease(1, 0).unwrap().unwrap();
    let b = node.proof_lease(2, 0).unwrap().unwrap();
    assert_eq!((a.id, b.id), (0, 1), "two loops lease two jobs");
    assert!(
        node.proof_lease(3, 500).unwrap().is_none(),
        "both leases live"
    );

    // Loop 1 dies; at expiry loop 3 takes job 0 over and completes it.
    let c = node.proof_lease(3, 1000).unwrap().unwrap();
    assert_eq!(c.id, 0);
    let proof = StubProver.prove(&c.witness);
    assert_eq!(
        node.proof_finish(&c, 3, 1001, proof.clone()).unwrap(),
        ProveOutcome::Completed { job_id: 0 }
    );
    // Loop 1's late result is dropped, and its late failure changes nothing.
    assert_eq!(
        node.proof_finish(&a, 1, 1500, proof).unwrap(),
        ProveOutcome::Superseded { job_id: 0 }
    );
    assert_eq!(
        node.proof_finish(&a, 1, 1500, Err("late".into())).unwrap(),
        ProveOutcome::Superseded { job_id: 0 }
    );
    // Loop 2's lease on job 1 expired: its failure is refused, and job 1 stays pending.
    assert_eq!(
        node.proof_finish(&b, 2, 1000, Err("boom".into())).unwrap(),
        ProveOutcome::Superseded { job_id: 1 }
    );
    assert_eq!(
        node.prove_step(4, || 2000).unwrap(),
        ProveOutcome::Completed { job_id: 1 }
    );
    assert_eq!(node.prove_step(4, || 2000).unwrap(), ProveOutcome::Idle);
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
        match node.sync_step(SALT).await.unwrap() {
            SyncOutcome::Advanced { size_old, size_new } => ranges.push((size_old, size_new)),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(ranges, vec![(0, 2), (2, 4), (4, 5)]);
    for _ in 0..3 {
        assert!(matches!(
            node.prove_step(0, || 0).unwrap(),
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
    // GetJobStatus lists every chunk, not only the last one the state names.
    let submission = node.store().submission("job-c").unwrap().unwrap();
    let covering: Vec<(u64, u64, Vec<u64>)> = node
        .covering_proofs(&submission)
        .unwrap()
        .into_iter()
        .map(|proof| (proof.size_old, proof.size_new, proof.leaf_indexes))
        .collect();
    assert_eq!(
        covering,
        vec![(0, 2, vec![0, 1]), (2, 4, vec![2, 3]), (4, 5, vec![4])]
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
    node.sync_step(SALT).await.unwrap();
    assert!(node.receipt("job-d", 0).is_err(), "not proven yet");
    node.prove_step(0, || 0).unwrap();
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
        node.sync_step(SALT).await.unwrap(),
        SyncOutcome::Mismatch(Mismatch::RootDiffers { tree_size: 1 })
    );
    assert_eq!(node.checkpoint().unwrap().tree_size, 0);
    assert_eq!(node.prove_step(0, || 0).unwrap(), ProveOutcome::Idle);

    // Honest again: the same leaf syncs. Then a fork at the same size is equivocation.
    *log.forged_root.lock().unwrap() = None;
    assert!(matches!(
        node.sync_step(SALT).await.unwrap(),
        SyncOutcome::Advanced { .. }
    ));
    *log.forged_root.lock().unwrap() = Some([9; 32]);
    assert_eq!(
        node.sync_step(SALT).await.unwrap(),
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

// ---------------------------------------------------------------------------
// Policy: state chains across jobs and restarts, and an auditor accepts the chain.
// ---------------------------------------------------------------------------

mod policy {
    use super::*;
    use arbor_chain::{check_links, ChainHead, ChainRules, PolicyRequirement};
    use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
    use arbor_policy::{
        EntryBuilder, LedgerRule, OriginId, Policy, SignerKey, SignerRule, TimeRule, Window,
    };
    use arbor_server::node::{Incident, NodeError, PolicyConfig};
    use ed25519_dalek::{Signer, SigningKey};

    const TAG_POSTINGS: u16 = 1;
    const ISSUER: u64 = 0;
    const WINDOW: Window = Window {
        not_before: 0,
        not_after: 10_000,
    };

    fn policy(key: &SigningKey) -> Policy {
        Policy {
            signer: Some(SignerRule::new(vec![SignerKey::Ed25519(
                key.verifying_key().to_bytes(),
            )])),
            schema: None,
            time: Some(TimeRule { strict: true }),
            ledger: Some(LedgerRule {
                postings_tag: TAG_POSTINGS,
                issuers: vec![ISSUER],
            }),
            manifest: None,
            ..Policy::new(ORIGIN)
        }
    }

    const ORIGIN: &str = "example.com/node";

    /// Moves 10 from `from` to `to` at `timestamp`. Each test's timestamps
    /// count up from 100 by one per signed message, so the signer's sequence
    /// number is `timestamp - 99`.
    fn transfer(key: &SigningKey, timestamp: u64, from: u64, to: u64) -> Vec<u8> {
        let posting = |account, side| Posting {
            account,
            side,
            amount: 10,
        };
        EntryBuilder::new(OriginId::of(ORIGIN), timestamp - 99, timestamp)
            .field(
                TAG_POSTINGS,
                encode_postings(&[posting(from, Side::Debit), posting(to, Side::Credit)]),
            )
            .build(&key.verifying_key().to_bytes(), |m| key.sign(m).to_bytes())
    }

    fn config(policy: &Policy) -> NodeConfig {
        NodeConfig {
            proof_job_leaves_max: 2,
            policy: Some(PolicyConfig {
                policy_bytes: policy.encode(),
                window: WINDOW,
            }),
            ..NodeConfig::default()
        }
    }

    fn rules(policy: &Policy) -> ChainRules {
        ChainRules {
            leaf_mode: LeafMode::Committed,
            policy: Some(PolicyRequirement {
                policy_id: policy.id(),
                window: WINDOW,
            }),
        }
    }

    fn open<'a>(path: &std::path::Path, policy: &Policy, log: &'a MemLog) -> PolicedNode<'a> {
        Node::new(
            log,
            log,
            SqliteStore::open(path).unwrap(),
            StubProver,
            config(policy),
        )
    }

    type PolicedNode<'a> = Node<&'a MemLog, &'a MemLog, SqliteStore, StubProver>;

    /// Sequence, integrate, and sync until the log and the node are caught up.
    async fn drain(node: &PolicedNode<'_>, log: &MemLog, now_ms: u64) {
        for round in 0..32u8 {
            node.requeue_step(now_ms).await.unwrap();
            log.integrate();
            let outcome = node.sync_step([round + 1; 32]).await.unwrap();
            while node.prove_step(0, || 0).unwrap() != ProveOutcome::Idle {}
            if matches!(outcome, SyncOutcome::UpToDate { .. })
                && log.queued.lock().unwrap().is_empty()
            {
                let open = node.store().submissions_open().unwrap();
                if open.iter().all(|s| s.is_sequenced()) {
                    break;
                }
            }
        }
        node.settle_step(now_ms).unwrap();
    }

    fn statements(node: &PolicedNode<'_>) -> Vec<arbor_core::AppendStatement> {
        let listings = node.store().proofs().unwrap();
        listings
            .iter()
            .map(|l| {
                node.store()
                    .proof(l.size_old, l.size_new)
                    .unwrap()
                    .unwrap()
                    .statement
            })
            .collect()
    }

    #[tokio::test]
    async fn admission_counts_pending_entries_and_survives_restarts() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let policy = policy(&key);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("arbor.db");
        let log = MemLog::default();

        {
            let node = open(&path, &policy, &log);
            // Account 1 has money only once "fund" is admitted; nothing is synced yet.
            let fund = vec![
                transfer(&key, 100, ISSUER, 1),
                transfer(&key, 101, ISSUER, 1),
            ];
            node.submit("fund", fund, nonces(1, 2), 0).await.unwrap();
            // Spending it is admitted against the speculative state: no false rejection.
            node.submit("spend", vec![transfer(&key, 102, 1, 2)], nonces(2, 1), 0)
                .await
                .unwrap();
            // Overdrawing is rejected precisely, and nothing is written for it.
            let error = node
                .submit("over", vec![transfer(&key, 103, 3, 1)], nonces(3, 1), 0)
                .await
                .unwrap_err();
            assert!(matches!(error, NodeError::PolicyRejected(_)), "{error:?}");
            assert!(node.store().submission("over").unwrap().is_none());
            // Admission does not send: the sequencer does, one submission at a time.
            assert!(log.written.lock().unwrap().is_empty());
            assert_eq!(node.requeue_step(0).await.unwrap(), 1);
            assert_eq!(
                log.written.lock().unwrap().len(),
                2,
                "only \"fund\" was sent"
            );
            assert_eq!(
                node.requeue_step(1).await.unwrap(),
                0,
                "\"spend\" waits for \"fund\""
            );
        } // crash after admission, before anything is synced

        let node = open(&path, &policy, &log);
        // The rebuilt speculative state still counts both admitted submissions: spending the
        // rest of account 1 passes; spending more than it has does not.
        node.submit("spend-2", vec![transfer(&key, 103, 1, 2)], nonces(4, 1), 0)
            .await
            .unwrap();
        let error = node
            .submit("spend-3", vec![transfer(&key, 104, 1, 2)], nonces(5, 1), 0)
            .await
            .unwrap_err();
        assert!(matches!(error, NodeError::PolicyRejected(_)), "{error:?}");

        drain(&node, &log, 1).await;
        for id in ["fund", "spend", "spend-2"] {
            let state = node.store().submission(id).unwrap().unwrap().state;
            assert!(
                matches!(state, SubmissionState::Completed { .. }),
                "{id}: {state:?}"
            );
        }
        log.assert_no_plaintext(&[]);

        // Speculative state equals proven state once everything settles.
        let checkpoint = node.checkpoint().unwrap();
        assert_eq!(checkpoint.tree_size, 4);
        let proven =
            arbor_policy::State::decode(&checkpoint.policy.as_ref().unwrap().state).unwrap();
        assert_eq!(node.speculative_state().unwrap(), Some(proven));
        assert_eq!(
            node.open_manifest().unwrap().map(|m| m.entries_pending),
            Some(0),
            "no open manifest"
        );

        // Observability: log calls, store operations, and lag are exported by name.
        let exported = arbor_metrics::encode();
        for series in [
            "arbor_log_seconds_count{operation=\"latest_root\"}",
            "arbor_log_seconds_count{operation=\"queue_leaves\"}",
            "arbor_store_seconds_count{operation=\"commit_sync\",result=\"ok\"}",
            "arbor_sync_lag_leaves ",
            "arbor_policy_entries_pending ",
        ] {
            assert!(exported.contains(series), "missing {series}");
        }

        // An auditor accepts the whole chain, across the restart.
        let head = check_links(&ChainHead::genesis(), &rules(&policy), &statements(&node))
            .expect("an auditor accepts the chain");
        assert_eq!(head.tree_size, 4);
        assert_eq!(head.root, checkpoint.root);
        assert_eq!(
            head.policy_state,
            Some(checkpoint.policy.unwrap().commitment)
        );
    }

    #[tokio::test]
    async fn foreign_leaf_halts_a_policed_log() {
        let key = SigningKey::from_bytes(&[2; 32]);
        let policy = policy(&key);
        let directory = tempfile::tempdir().unwrap();
        let log = MemLog::default();
        let node = open(&directory.path().join("arbor.db"), &policy, &log);
        node.submit(
            "good",
            vec![transfer(&key, 100, ISSUER, 1)],
            nonces(1, 1),
            0,
        )
        .await
        .unwrap();
        drain(&node, &log, 0).await;

        log.append_foreign(b"not admitted");
        let outcome = node.sync_step([9; 32]).await.unwrap();
        assert_eq!(
            outcome,
            SyncOutcome::Halted(Incident::ForeignLeaf { log_index: 1 })
        );
        assert_eq!(
            node.checkpoint().unwrap().tree_size,
            1,
            "nothing past the incident"
        );
        let error = node
            .submit(
                "next",
                vec![transfer(&key, 101, ISSUER, 1)],
                nonces(2, 1),
                0,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, NodeError::Halted(_)), "{error:?}");
    }

    #[tokio::test]
    async fn reordered_leaves_halt_a_policed_log() {
        let key = SigningKey::from_bytes(&[3; 32]);
        let policy = policy(&key);
        let directory = tempfile::tempdir().unwrap();
        let log = MemLog::default();
        let node = open(&directory.path().join("arbor.db"), &policy, &log);
        let entries = vec![
            transfer(&key, 100, ISSUER, 1),
            transfer(&key, 101, ISSUER, 1),
        ];
        node.submit("pair", entries, nonces(1, 2), 0).await.unwrap();
        node.requeue_step(0).await.unwrap();
        log.queued.lock().unwrap().reverse(); // a writer that reorders one call's leaves
        log.integrate();
        let outcome = node.sync_step([9; 32]).await.unwrap();
        assert_eq!(
            outcome,
            SyncOutcome::Halted(Incident::OutOfOrder { log_index: 0 })
        );
        assert_eq!(node.checkpoint().unwrap().tree_size, 0);
    }
}
