use arbor_core::{empty_tree_root, hash_rfc6962_leaf};
use arbor_tiles::testing::{root, sign_checkpoint, signing_key, TestLog};
use arbor_tiles::{Checkpoint, CheckpointVerifier, WitnessPolicy};

use super::*;

const NOW_S: u64 = 1_800_000_000;

fn leaf_hashes(n: u64) -> Vec<Hash> {
    (0..n)
        .map(|i| hash_rfc6962_leaf(&i.to_be_bytes()))
        .collect()
}

fn checkpoint(log: &TestLog, size: u64) -> Vec<u8> {
    let cp = Checkpoint {
        origin: log.origin.clone(),
        size,
        root_hash: root(&leaf_hashes(size)),
        extensions: vec![],
    };
    sign_checkpoint(&cp, &log.name, &log.signer)
}

/// RFC 6962 consistency proof computed from the leaf hashes directly.
fn proof(size_old: u64, size_new: u64) -> Vec<Hash> {
    let leaves = leaf_hashes(size_new);
    arbor_tiles::tree::consistency_ranges(size_old, size_new)
        .iter()
        .map(|&(lo, hi)| root(&leaves[lo as usize..hi as usize]))
        .collect()
}

fn witness(mldsa: bool) -> (TestLog, Witness<MemoryStore>) {
    let log = TestLog::new("example.com/log");
    let verifier =
        CheckpointVerifier::new(&log.origin, vec![log.key()], WitnessPolicy::none()).unwrap();
    let keys =
        WitnessKeys::from_seeds("witness.example/w", [9; 32], mldsa.then_some([8; 32])).unwrap();
    let witness = Witness::new(keys, vec![verifier], MemoryStore::new()).unwrap();
    (log, witness)
}

fn request(log: &TestLog, size_old: u64, size_new: u64) -> AddRequest {
    AddRequest {
        size_old,
        proof: if size_old == 0 {
            vec![]
        } else {
            proof(size_old, size_new)
        },
        checkpoint: checkpoint(log, size_new),
    }
}

/// A client verifies the cosignature lines with the witness's public keys.
fn client_verifies(witness: &Witness<MemoryStore>, note: &[u8], lines: &[u8], quorum: usize) {
    let log = TestLog::new("example.com/log");
    let policy = WitnessPolicy::new(witness.keys().verifier_keys(), quorum).unwrap();
    let verifier = CheckpointVerifier::new(&log.origin, vec![log.key()], policy).unwrap();
    let cosigned = [note, lines].concat();
    let verified = verifier.verify(&cosigned, Some(NOW_S)).unwrap();
    assert_eq!(verified.cosignatures.len(), quorum);
    assert!(verified.cosignatures.iter().all(|c| c.timestamp == NOW_S));
}

#[test]
fn cosigns_a_growing_log_and_rejects_rollback() {
    let (log, witness) = witness(false);
    for (old, new) in [(0, 5), (5, 5), (5, 6), (6, 300), (300, 70_000)] {
        let req = request(&log, old, new);
        let lines = witness.add(&req, NOW_S).unwrap();
        client_verifies(&witness, &req.checkpoint, &lines, 1);
        assert_eq!(witness.state(&log.origin).unwrap().unwrap().size, new);
    }
    // Rollback: an older size, even with a correct old size, is a 400.
    let mut rollback = request(&log, 70_000, 70_000);
    rollback.checkpoint = checkpoint(&log, 10);
    assert_eq!(
        witness.add(&rollback, NOW_S).unwrap_err().http_status(),
        400
    );
    // A stale client is told the stored size.
    let stale = request(&log, 300, 70_001);
    assert_eq!(
        witness.add(&stale, NOW_S),
        Err(AddError::Conflict {
            size_stored: 70_000
        })
    );
    // The monitoring endpoint serves the cosigned checkpoint.
    let served = witness
        .monitored_checkpoint(&origin_hash(&log.origin))
        .unwrap()
        .unwrap();
    let note = Note::parse(&served).unwrap();
    assert_eq!(note.signatures.len(), 2);
    assert_eq!(
        witness.monitored_checkpoint(&origin_hash("other")).unwrap(),
        None
    );
}

#[test]
fn spec_status_codes() {
    let (log, witness) = witness(false);
    witness.add(&request(&log, 0, 8), NOW_S).unwrap();

    // 404: unknown origin.
    let other = TestLog::new("example.com/other");
    assert_eq!(
        witness
            .add(&request(&other, 0, 3), NOW_S)
            .unwrap_err()
            .http_status(),
        404
    );
    // 403: no trusted log signature; and a known key whose signature fails.
    let mut unsigned = request(&log, 8, 9);
    let cp = Checkpoint::parse_text(&Note::parse(&unsigned.checkpoint).unwrap().text).unwrap();
    unsigned.checkpoint = sign_checkpoint(&cp, "someone.else", &signing_key(3));
    assert_eq!(
        witness.add(&unsigned, NOW_S).unwrap_err().http_status(),
        403
    );
    let mut forged = request(&log, 8, 9);
    forged.checkpoint = sign_checkpoint(&cp, &log.name, &signing_key(3));
    assert_eq!(witness.add(&forged, NOW_S).unwrap_err().http_status(), 403);
    // 400: old size above the checkpoint size.
    let mut above = request(&log, 8, 9);
    above.size_old = 10;
    assert_eq!(witness.add(&above, NOW_S).unwrap_err().http_status(), 400);
    // 422: bad proof, and same size with another root (a fork).
    let mut bad = request(&log, 8, 9);
    bad.proof[0][0] ^= 1;
    assert_eq!(witness.add(&bad, NOW_S).unwrap_err().http_status(), 422);
    let fork = Checkpoint {
        root_hash: [1; 32],
        ..Checkpoint::parse_text(&Note::parse(&checkpoint(&log, 8)).unwrap().text).unwrap()
    };
    let fork = AddRequest {
        size_old: 8,
        proof: vec![],
        checkpoint: sign_checkpoint(&fork, &log.name, &log.signer),
    };
    assert_eq!(witness.add(&fork, NOW_S).unwrap_err().http_status(), 422);
    let metrics = arbor_metrics::encode();
    assert!(
        metrics
            .contains("arbor_witness_requests_total{operation=\"add\",outcome=\"unprocessable\"}"),
        "{metrics}"
    );
    // Nothing above changed the state.
    assert_eq!(witness.state(&log.origin).unwrap().unwrap().size, 8);
}

#[test]
fn empty_tree_rules() {
    let (log, witness) = witness(false);
    let empty = Checkpoint {
        origin: log.origin.clone(),
        size: 0,
        root_hash: [3; 32],
        extensions: vec![],
    };
    let req = AddRequest {
        size_old: 0,
        proof: vec![],
        checkpoint: sign_checkpoint(&empty, &log.name, &log.signer),
    };
    assert_eq!(witness.add(&req, NOW_S).unwrap_err().http_status(), 422);
    let mut with_proof = request(&log, 0, 4);
    with_proof.proof = vec![[0; 32]];
    assert_eq!(
        witness.add(&with_proof, NOW_S).unwrap_err().http_status(),
        422
    );
    let good = Checkpoint {
        root_hash: empty_tree_root(),
        ..empty
    };
    let req = AddRequest {
        size_old: 0,
        proof: vec![],
        checkpoint: sign_checkpoint(&good, &log.name, &log.signer),
    };
    witness.add(&req, NOW_S).unwrap();
}

#[test]
fn request_bodies_parse_strictly() {
    let (log, _) = witness(false);
    let req = request(&log, 5, 300);
    assert_eq!(AddRequest::parse(&req.to_body()).unwrap(), req);
    let note = checkpoint(&log, 1);
    let with = |head: &str| [head.as_bytes(), &note].concat();
    for bad in [
        "old 01\n\n",
        "old -1\n\n",
        "olde 1\n\n",
        "old 1\nAAAA\n\n",
        "old 1",
    ] {
        assert_eq!(
            AddRequest::parse(&with(bad)).unwrap_err().http_status(),
            400,
            "{bad:?}"
        );
    }
    let too_many = format!(
        "old 1\n{}\n",
        format!("{}\n", BASE64.encode([0u8; 32])).repeat(64)
    );
    assert!(matches!(
        AddRequest::parse(&with(&too_many)),
        Err(AddError::BadRequest(_))
    ));
}

#[test]
fn mldsa44_cosignatures_verify_and_skip_extension_lines() {
    let (log, witness) = witness(true);
    let req = request(&log, 0, 7);
    let lines = witness.add(&req, NOW_S).unwrap();
    // Ed25519 and ML-DSA-44, both from the same witness name; quorum counts names.
    assert_eq!(lines.iter().filter(|&&b| b == b'\n').count(), 2);
    let policy = WitnessPolicy::new(witness.keys().verifier_keys(), 1).unwrap();
    let verifier = CheckpointVerifier::new(&log.origin, vec![log.key()], policy).unwrap();
    let verified = verifier
        .verify(&[req.checkpoint.as_slice(), &lines].concat(), None)
        .unwrap();
    assert_eq!(verified.cosignatures.len(), 2);

    let with_extension = Checkpoint {
        extensions: vec!["ext".into()],
        ..Checkpoint::parse_text(&Note::parse(&checkpoint(&log, 8)).unwrap().text).unwrap()
    };
    let req = AddRequest {
        size_old: 7,
        proof: proof(7, 8),
        checkpoint: sign_checkpoint(&with_extension, &log.name, &log.signer),
    };
    let lines = witness.add(&req, NOW_S).unwrap();
    assert_eq!(lines.iter().filter(|&&b| b == b'\n').count(), 1);
}

#[test]
fn concurrent_requests_cannot_roll_back() {
    // Two requests both checked against size 5; only the first swap wins.
    let (log, witness) = witness(false);
    witness.add(&request(&log, 0, 5), NOW_S).unwrap();
    let state = LogState::from_note(checkpoint(&log, 9)).unwrap();
    witness
        .store()
        .compare_and_swap(&log.origin, 5, &state)
        .unwrap();
    assert_eq!(
        witness.add(&request(&log, 5, 6), NOW_S),
        Err(AddError::Conflict { size_stored: 9 })
    );
    let stale = LogState::from_note(checkpoint(&log, 6)).unwrap();
    assert_eq!(
        witness.store().compare_and_swap(&log.origin, 5, &stale),
        Err(StoreError::Conflict { size_stored: 9 })
    );
}

#[test]
fn directory_store_survives_reopen() {
    let dir = std::env::temp_dir().join(format!("arbor-witness-{}", std::process::id()));
    let log = TestLog::new("example.com/log");
    {
        let store = DirectoryStore::open(&dir).unwrap();
        let state = LogState::from_note(checkpoint(&log, 4)).unwrap();
        store.compare_and_swap(&log.origin, 0, &state).unwrap();
    }
    let store = DirectoryStore::open(&dir).unwrap();
    assert_eq!(store.load(&log.origin).unwrap().unwrap().size, 4);
    let next = LogState::from_note(checkpoint(&log, 5)).unwrap();
    assert!(matches!(
        store.compare_and_swap(&log.origin, 0, &next),
        Err(StoreError::Conflict { size_stored: 4 })
    ));
    std::fs::remove_dir_all(&dir).unwrap();
}

mod attesting {
    use super::*;
    use arbor_core::{AppendStatement, PolicyStatement, APPEND_STATEMENT_VERSION};
    use arbor_proof_file::ProofFile;

    const KEY_ID: [u8; 32] = [0xab; 32];
    /// The log `witness()` serves.
    const LOG_ORIGIN: &str = "example.com/log";

    /// The policy every proof here was checked against, for `origin`.
    fn policy_bytes(origin: &str) -> Vec<u8> {
        arbor_policy::Policy::new(origin).encode()
    }

    fn policy_id(origin: &str) -> [u8; 32] {
        arbor_policy::PolicyId::of_bytes(&policy_bytes(origin)).0
    }

    /// Accepts every proof except those whose bytes are `b"bad"`.
    struct FakeVerifier(String);

    impl AppendVerifier for FakeVerifier {
        fn key_id(&self) -> &str {
            &self.0
        }
        fn verify(&self, proof: &arbor_core::AppendProof) -> Result<bool, String> {
            Ok(proof.proof_bytes != b"bad")
        }
    }

    fn genesis() -> Hash {
        arbor_policy::State::genesis_commitment().0
    }

    fn proof(old: u64, new: u64, state_before: Hash, state_after: Hash) -> ProofFile {
        ProofFile {
            statement: AppendStatement {
                version: APPEND_STATEMENT_VERSION,
                root_old: root(&leaf_hashes(old)),
                root_new: root(&leaf_hashes(new)),
                tree_size_old: old,
                tree_size_new: new,
                leaf_mode: arbor_core::LeafMode::Committed,
                policy: Some(PolicyStatement {
                    policy_id: policy_id(LOG_ORIGIN),
                    state_before,
                    state_after,
                    window_not_before: NOW_S - 100,
                    window_not_after: NOW_S - 1,
                    entry_count: (new - old) as u32,
                    manifest_count: 0,
                    transition_count: 0,
                    policy_id_after: policy_id(LOG_ORIGIN),
                    transition_index: None,
                    pending_policy_id: None,
                    pending_effective_time: 0,
                    entries_pending: 0,
                }),
            },
            verifier_key_id: KEY_ID,
            proof_bytes: b"proof".to_vec(),
            policy_bytes: Some(policy_bytes(LOG_ORIGIN)),
            anchor: None,
        }
    }

    fn attesting(require: bool) -> (TestLog, Witness<MemoryStore>) {
        let (log, witness) = witness(false);
        let config = AttestConfig {
            verifier: Box::new(FakeVerifier(attest::hex(&KEY_ID))),
            policies: vec![policy_id(LOG_ORIGIN), policy_id("example.com/other-log")],
            require_proof: if require {
                vec![log.origin.clone()]
            } else {
                vec![]
            },
        };
        (log, witness.with_attestation(config).unwrap())
    }

    /// Check the attestation note's signature with the published vkey.
    fn attestation_text(witness: &Witness<MemoryStore>, note: &[u8]) -> String {
        let key = witness.attestation_key().verifier_key();
        let parsed = Note::parse(note).unwrap();
        assert_eq!(parsed.signatures.len(), 1);
        assert!(key.matches(&parsed.signatures[0]));
        let arbor_tiles::note::KeyAlgorithm::Ed25519(public) = key.algorithm else {
            panic!("attestation keys are Ed25519")
        };
        let signature =
            ed25519_dalek::Signature::from_slice(&parsed.signatures[0].signature).unwrap();
        public
            .verify_strict(parsed.text.as_bytes(), &signature)
            .unwrap();
        parsed.text
    }

    #[test]
    fn attests_a_proven_chain_and_continues_it() {
        let (log, witness) = attesting(false);
        let s1 = [1; 32];
        let s2 = [2; 32];
        let proofs = [proof(0, 5, genesis(), s1), proof(5, 9, s1, s2)];
        let (lines, note) = witness
            .attest(&request(&log, 0, 9), &proofs, NOW_S)
            .unwrap();
        client_verifies(&witness, &checkpoint(&log, 9), &lines, 1);
        let text = attestation_text(&witness, &note);
        assert!(text.starts_with("arbor-attestation/v1\nwitness witness.example/w\n"));
        assert!(text.contains("\nattested-since 0\n"));
        assert!(text.contains(&format!(
            "\npolicy {}\n",
            attest::hex(&policy_id(LOG_ORIGIN))
        )));
        assert!(text.contains("\nproofs 2\n"));
        // Served to monitors, and the next batch continues from s2.
        let served = witness
            .monitored_attestation(&origin_hash(&log.origin))
            .unwrap();
        assert_eq!(served, Some(note));
        let (_, note) = witness
            .attest(&request(&log, 9, 12), &[proof(9, 12, s2, [3; 32])], NOW_S)
            .unwrap();
        let text = attestation_text(&witness, &note);
        assert!(text.contains("\nold 9 ") && text.contains("\nnew 12 "));
        assert!(text.contains("\nattested-since 0\n"));
        let head = witness.state(&log.origin).unwrap().unwrap().head.unwrap();
        assert_eq!((head.since_size, head.state_after), (0, [3; 32]));
    }

    #[test]
    fn rejects_unproven_or_unlinked_growth() {
        let (log, witness) = attesting(false);
        let s1 = [1; 32];
        let ok = |p: ProofFile| vec![proof(0, 5, genesis(), s1), p];
        let cases: Vec<(&str, Vec<ProofFile>)> = vec![
            ("not genesis", vec![proof(0, 9, [7; 32], s1)]),
            ("gap", vec![proof(0, 5, genesis(), s1), proof(6, 9, s1, s1)]),
            ("state break", ok(proof(5, 9, [8; 32], s1))),
            ("short", vec![proof(0, 5, genesis(), s1)]),
            (
                "bad proof",
                ok(ProofFile {
                    proof_bytes: b"bad".to_vec(),
                    ..proof(5, 9, s1, s1)
                }),
            ),
            (
                "other key",
                ok(ProofFile {
                    verifier_key_id: [1; 32],
                    ..proof(5, 9, s1, s1)
                }),
            ),
            ("other policy", {
                let mut p = proof(5, 9, s1, s1);
                p.statement.policy.as_mut().unwrap().policy_id = [9; 32];
                ok(p)
            }),
            ("no policy", {
                let mut p = proof(5, 9, s1, s1);
                p.statement.policy = None;
                ok(p)
            }),
            ("no policy bytes", {
                let mut p = proof(5, 9, s1, s1);
                p.policy_bytes = None;
                ok(p)
            }),
            // F3: an allowed policy, but for another log, whose signed
            // entries could then be replayed into this one.
            ("other log", {
                let other = "example.com/other-log";
                let mut chain = vec![proof(0, 5, genesis(), s1), proof(5, 9, s1, s1)];
                for p in &mut chain {
                    let statement = p.statement.policy.as_mut().unwrap();
                    statement.policy_id = policy_id(other);
                    statement.policy_id_after = policy_id(other);
                    p.policy_bytes = Some(policy_bytes(other));
                }
                chain
            }),
            ("future window", {
                let mut p = proof(5, 9, s1, s1);
                p.statement.policy.as_mut().unwrap().window_not_after = NOW_S + 3601;
                ok(p)
            }),
            ("none", vec![]),
        ];
        for (name, proofs) in cases {
            let error = witness
                .attest(&request(&log, 0, 9), &proofs, NOW_S)
                .unwrap_err();
            assert_eq!(error.http_status(), 422, "{name}: {error}");
        }
        // Nothing was stored, so the valid chain still attests.
        assert_eq!(witness.state(&log.origin).unwrap(), None);
        let proofs = [proof(0, 5, genesis(), s1), proof(5, 9, s1, s1)];
        witness
            .attest(&request(&log, 0, 9), &proofs, NOW_S)
            .unwrap();
    }

    #[test]
    fn required_logs_need_proofs_to_grow() {
        let (log, witness) = attesting(true);
        // A baseline at first contact and a same-size refresh are allowed.
        witness.add(&request(&log, 0, 5), NOW_S).unwrap();
        witness.add(&request(&log, 5, 5), NOW_S).unwrap();
        let unproven = witness.add(&request(&log, 5, 9), NOW_S).unwrap_err();
        assert_eq!(unproven.http_status(), 403);
        // The baseline was not attested, so the chain starts at 5 with any state.
        let (_, note) = witness
            .attest(
                &request(&log, 5, 9),
                &[proof(5, 9, [4; 32], [5; 32])],
                NOW_S,
            )
            .unwrap();
        assert!(attestation_text(&witness, &note).contains("\nattested-since 5\n"));
        assert_eq!(witness.state(&log.origin).unwrap().unwrap().size, 9);
    }

    #[test]
    fn unproven_growth_ends_the_attested_chain() {
        let (log, witness) = attesting(false);
        let s1 = [1; 32];
        witness
            .attest(&request(&log, 0, 5), &[proof(0, 5, genesis(), s1)], NOW_S)
            .unwrap();
        witness.add(&request(&log, 5, 5), NOW_S).unwrap();
        assert!(witness.state(&log.origin).unwrap().unwrap().head.is_some());
        witness.add(&request(&log, 5, 7), NOW_S).unwrap();
        let state = witness.state(&log.origin).unwrap().unwrap();
        assert_eq!((state.head, state.attestation), (None, None));
        let (_, note) = witness
            .attest(&request(&log, 7, 9), &[proof(7, 9, [6; 32], s1)], NOW_S)
            .unwrap();
        assert!(attestation_text(&witness, &note).contains("\nattested-since 7\n"));
    }

    #[test]
    fn open_manifest_is_attested_only_once_closed() {
        let (log, witness) = attesting(true);
        let mut open = proof(0, 5, genesis(), [1; 32]);
        open.statement.policy.as_mut().unwrap().entries_pending = 2;
        let error = witness
            .attest(&request(&log, 0, 5), std::slice::from_ref(&open), NOW_S)
            .unwrap_err();
        assert_eq!(error.http_status(), 422);
        assert!(witness.state(&log.origin).unwrap().is_none());
        // The next proof closes the manifest: both are attested together.
        let (_, note) = witness
            .attest(
                &request(&log, 0, 7),
                &[open, proof(5, 7, [1; 32], [2; 32])],
                NOW_S,
            )
            .unwrap();
        assert!(attestation_text(&witness, &note).contains("\nproofs 2\n"));
    }

    #[test]
    fn attest_requests_round_trip_through_json() {
        let (log, witness) = attesting(false);
        let proofs = [proof(0, 5, genesis(), [1; 32])];
        let body = attest_request_body(&request(&log, 0, 5), &proofs);
        let response = witness.attest_checkpoint(&body, NOW_S).unwrap();
        let response: AttestResponse = serde_json::from_slice(&response).unwrap();
        attestation_text(&witness, response.attestation.as_bytes());
        assert_eq!(response.cosignatures.lines().count(), 1);
        for bad in [
            &b"{}"[..],
            b"{\"add_checkpoint\":\"x\",\"proofs\":[]}",
            b"not json",
        ] {
            assert_eq!(
                witness
                    .attest_checkpoint(bad, NOW_S)
                    .unwrap_err()
                    .http_status(),
                400
            );
        }
    }

    #[test]
    fn directory_store_keeps_the_head() {
        let dir = std::env::temp_dir().join(format!("arbor-witness-head-{}", std::process::id()));
        let log = TestLog::new("example.com/log");
        let mut state = LogState::from_note(checkpoint(&log, 4)).unwrap();
        state.head = Some(AttestationHead {
            since_size: 0,
            policy_id: policy_id(LOG_ORIGIN),
            state_after: [1; 32],
        });
        state.attestation = Some(b"note\n".to_vec());
        DirectoryStore::open(&dir)
            .unwrap()
            .compare_and_swap(&log.origin, 0, &state)
            .unwrap();
        let loaded = DirectoryStore::open(&dir)
            .unwrap()
            .load(&log.origin)
            .unwrap()
            .unwrap();
        assert_eq!(loaded, state);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
