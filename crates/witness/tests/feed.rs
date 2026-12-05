//! Pull-mode witnessing of tile logs.

use arbor_tiles::testing::MemoryLog;
use arbor_tiles::{CheckpointVerifier, EntryFormat, TileLog, VerifierKey, WitnessPolicy};
use arbor_witness::feed::{feed_once, FeedOutcome};
use arbor_witness::{MemoryStore, Witness, WitnessKeys};

const NOW_S: u64 = 1_800_000_000;

#[tokio::test]
async fn follows_a_growing_memory_log_and_detects_a_fork() {
    let mut log = MemoryLog::new("example.com/log");
    let verifier =
        CheckpointVerifier::new(&log.log.origin, vec![log.log.key()], WitnessPolicy::none())
            .unwrap();
    let client = TileLog::new(
        log.fetcher.clone(),
        verifier.clone(),
        EntryFormat::TlogTiles,
    );
    let keys = WitnessKeys::from_seeds("witness.example/w", [9; 32], None).unwrap();
    let witness = Witness::new(keys, vec![verifier], MemoryStore::new()).unwrap();

    let mut size_old = 0;
    for size in [3, 256, 257, 1000] {
        for i in log.size()..size {
            log.append(&i.to_be_bytes());
        }
        log.publish();
        let outcome = feed_once(&client, &witness, NOW_S).await.unwrap();
        assert_eq!(
            outcome,
            FeedOutcome::Cosigned {
                size_old,
                size_new: size
            }
        );
        size_old = size;
    }

    // A second log with the same identity but different entries: a fork. The
    // witness's own tile client sees consistent data, but the witness holds
    // the old root, so the proof built from the forked tiles fails.
    let mut fork = MemoryLog::new("example.com/log");
    for i in 0..1001u64 {
        fork.append(&(i + 1).to_be_bytes());
    }
    fork.publish();
    let fork_client = TileLog::new(
        fork.fetcher.clone(),
        CheckpointVerifier::new(
            &fork.log.origin,
            vec![fork.log.key()],
            WitnessPolicy::none(),
        )
        .unwrap(),
        EntryFormat::TlogTiles,
    );
    let error = feed_once(&fork_client, &witness, NOW_S).await.unwrap_err();
    assert!(error.to_string().contains("consistency"), "{error}");
    assert_eq!(witness.state(&log.log.origin).unwrap().unwrap().size, 1000);
}

#[tokio::test]
#[ignore = "needs the network"]
async fn witnesses_sigstore_rekor_v2() {
    use base64::Engine as _;
    let spki = base64::engine::general_purpose::STANDARD
        .decode("MCowBQYDK2VwAyEAt8rlp1knGwjfbcXAYPYAkn0XiLz1x8O4t0YkEhie244=")
        .unwrap();
    let origin = "log2025-1.rekor.sigstore.dev";
    let key = VerifierKey::ed25519(origin, spki[spki.len() - 32..].try_into().unwrap()).unwrap();
    let verifier = CheckpointVerifier::new(origin, vec![key], WitnessPolicy::none()).unwrap();
    let fetcher =
        arbor_tiles::HttpFetcher::new("https://log2025-1.rekor.sigstore.dev/api/v2/").unwrap();
    let client = TileLog::new(fetcher, verifier.clone(), EntryFormat::TlogTiles);
    let keys = WitnessKeys::from_seeds("witness.example/arbor", [9; 32], Some([8; 32])).unwrap();
    let witness = Witness::new(keys, vec![verifier], MemoryStore::new()).unwrap();

    let first = feed_once(&client, &witness, NOW_S).await.unwrap();
    let FeedOutcome::Cosigned { size_new, .. } = first else {
        panic!("{first:?}")
    };
    // Wait for the log to grow, then witness the growth with a tile-built proof.
    for _ in 0..30 {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        if client.checkpoint().await.unwrap().size() > size_new {
            break;
        }
    }
    let second = feed_once(&client, &witness, NOW_S + 60).await.unwrap();
    let FeedOutcome::Cosigned {
        size_old,
        size_new: grown,
    } = second
    else {
        panic!("{second:?}")
    };
    assert_eq!(size_old, size_new);
    assert!(grown > size_new, "Rekor v2 did not grow within a minute");

    // The served checkpoint carries the log signature and both cosignatures,
    // and a client trusting this witness accepts it.
    let note = witness
        .monitored_checkpoint(&arbor_witness::origin_hash(origin))
        .unwrap()
        .unwrap();
    let policy = WitnessPolicy::new(witness.keys().verifier_keys(), 1).unwrap();
    let spki = base64::engine::general_purpose::STANDARD
        .decode("MCowBQYDK2VwAyEAt8rlp1knGwjfbcXAYPYAkn0XiLz1x8O4t0YkEhie244=")
        .unwrap();
    let key = VerifierKey::ed25519(origin, spki[spki.len() - 32..].try_into().unwrap()).unwrap();
    let client_verifier = CheckpointVerifier::new(origin, vec![key], policy).unwrap();
    let verified = client_verifier.verify(&note, None).unwrap();
    assert_eq!(verified.size(), grown);
    assert_eq!(verified.cosignatures.len(), 2);
}
