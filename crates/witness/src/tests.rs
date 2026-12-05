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
