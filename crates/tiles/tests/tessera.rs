//! Opt-in end-to-end test against a local Tessera POSIX log:
//!
//! ```sh
//! docker compose -f etc/docker/docker-compose.examples.yml up -d --wait tessera
//! cargo test -p arbor-tiles --test tessera -- --ignored
//! ```

use std::time::Duration;

use arbor_core::hash_rfc6962_leaf;
use arbor_log::LogBackend;
use arbor_tiles::{
    CheckpointVerifier, EntryFormat, HttpFetcher, TesseraWriter, TileLog, VerifierKey,
    WitnessPolicy,
};

const LOG_VKEY: &str =
    "example.com/log/testdata+33d7b496+AeHTu4Q3hEIMHNqc6fASMsq3rKNx280NI+oO5xCFkkSx";
const CHECKPOINT_POLLS_MAX: u32 = 40;

#[tokio::test]
#[ignore = "needs a local Tessera log (docker compose up tessera)"]
async fn write_sync_and_prove_against_tessera() {
    let url = std::env::var("TESSERA_URL").unwrap_or_else(|_| "http://localhost:2025/".into());
    let key = VerifierKey::parse_vkey(LOG_VKEY).unwrap();
    let verifier =
        CheckpointVerifier::new("example.com/log/testdata", vec![key], WitnessPolicy::none())
            .unwrap();
    let log = TileLog::new(
        HttpFetcher::new(&url).unwrap(),
        verifier,
        EntryFormat::TlogTiles,
    );
    let writer = TesseraWriter::new(&url).unwrap();

    let start = log.checkpoint().await.unwrap();
    let mut range = log.compact_range_at(start.size()).await.unwrap();
    // Enough entries to cross a bundle boundary on a fresh log.
    let leaves: Vec<Vec<u8>> = (0..300u32)
        .map(|i| format!("{}-{i}", start.size()).into_bytes())
        .collect();
    // Raw concurrent adds: this test is about reading. Exactly-once writes are
    // ExactWriter's, tested in tests/exact.rs.
    let mut adds = tokio::task::JoinSet::new();
    for leaf in leaves.clone() {
        let writer = writer.clone();
        adds.spawn(async move { writer.add(&leaf).await.unwrap() });
    }
    while let Some(index) = adds.join_next().await {
        index.unwrap();
    }
    let target = start.size() + leaves.len() as u64;

    for _ in 0..CHECKPOINT_POLLS_MAX {
        if log.checkpoint().await.unwrap().size() >= target {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let outcome = log
        .sync(&mut range, arbor_tiles::SYNC_LEAVES_MAX)
        .await
        .unwrap();
    assert!(outcome.size_new >= target);
    // The log may hold other writers' entries too, and sequences concurrent
    // adds in any order; every one of ours is present.
    for leaf in &leaves {
        assert!(outcome.leaves.contains(leaf));
    }

    let size = outcome.size_new;
    let index = start.size();
    let inclusion = log.inclusion_proof(index, size).await.unwrap();
    assert!(inclusion.verify(&hash_rfc6962_leaf(&outcome.leaves[0]), &outcome.root_new));
    assert!(!inclusion.verify(&hash_rfc6962_leaf(&outcome.leaves[1]), &outcome.root_new));
    if start.size() > 0 {
        let consistency = log.consistency_proof(start.size(), size).await.unwrap();
        assert!(consistency.verify(start.root_hash(), &outcome.root_new));
    }
    let root = log.latest_root().await.unwrap();
    assert!(root.tree_size >= size);
}
