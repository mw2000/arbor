//! `TileLog` against an in-memory log laid out the way Tessera lays it out.

use arbor_core::{hash_rfc6962_leaf, CompactRange};
use arbor_log::{LogBackend, LogError};
use arbor_tiles::testing::{sign_checkpoint, MemoryLog};
use arbor_tiles::{
    CheckpointVerifier, EntryFormat, Fetcher, MemoryFetcher, TileId, TileLog, WitnessPolicy,
};
use std::sync::Arc;

fn client(log: &MemoryLog) -> TileLog<Arc<MemoryFetcher>> {
    let verifier =
        CheckpointVerifier::new(&log.log.origin, vec![log.log.key()], WitnessPolicy::none())
            .unwrap();
    TileLog::new(log.fetcher.clone(), verifier, EntryFormat::TlogTiles)
}

fn entry(i: u64) -> Vec<u8> {
    format!("entry {i}").into_bytes()
}

fn grow(log: &mut MemoryLog, to: u64) {
    for i in log.size()..to {
        log.append(&entry(i));
    }
    log.publish();
}

#[tokio::test]
async fn sync_follows_a_growing_log_and_proofs_verify() {
    let mut log = MemoryLog::new("example.com/log");
    let tiles = client(&log);
    let mut range = CompactRange::new();
    // Sizes cross bundle and level boundaries, including a size of exactly 256.
    for size in [1, 3, 255, 256, 257, 600, 65_537, 66_000] {
        grow(&mut log, size);
        let outcome = tiles
            .sync(&mut range, arbor_tiles::SYNC_LEAVES_MAX)
            .await
            .unwrap();
        assert_eq!(outcome.size_new, size);
        assert_eq!(range.root(), log.checkpoint().root_hash);
        for (offset, leaf) in outcome.leaves.iter().enumerate() {
            assert_eq!(*leaf, entry(outcome.size_old + offset as u64));
        }
    }

    let root = tiles.latest_root().await.unwrap();
    assert_eq!(root.tree_size, 66_000);
    for (index, size) in [
        (0, 1),
        (255, 256),
        (256, 600),
        (65_536, 65_537),
        (65_999, 66_000),
    ] {
        let proof = tiles.inclusion_proof(index, size).await.unwrap();
        let mut prefix = CompactRange::new();
        for i in 0..size {
            prefix.append(&entry(i));
        }
        assert!(proof.verify(&hash_rfc6962_leaf(&entry(index)), &prefix.root()));
        assert!(!proof.verify(&hash_rfc6962_leaf(&entry(index + 1)), &prefix.root()));
    }
    for (old, new) in [
        (1, 2),
        (255, 256),
        (256, 257),
        (300, 66_000),
        (65_536, 65_537),
    ] {
        let proof = tiles.consistency_proof(old, new).await.unwrap();
        let (mut a, mut b) = (CompactRange::new(), CompactRange::new());
        for i in 0..new {
            if i < old {
                a.append(&entry(i));
            }
            b.append(&entry(i));
        }
        assert!(proof.verify(&a.root(), &b.root()), "{old} -> {new}");
    }
    assert!(matches!(
        tiles.inclusion_proof(5, 66_001).await,
        Err(LogError::OutOfRange(_))
    ));
    assert!(matches!(
        tiles.leaves(66_000, 1).await,
        Err(LogError::OutOfRange(_))
    ));
}

#[tokio::test]
async fn capped_sync_verifies_intermediate_roots_and_leaves_reads_are_exact() {
    let mut log = MemoryLog::new("example.com/log");
    grow(&mut log, 1000);
    let tiles = client(&log);
    let mut range = CompactRange::new();
    let first = tiles.sync(&mut range, 333).await.unwrap();
    assert_eq!((first.size_old, first.size_new), (0, 333));
    let second = tiles.sync(&mut range, 1000).await.unwrap();
    assert_eq!((second.size_old, second.size_new), (333, 1000));
    let statement = arbor_core::apply_append(&second.to_append_witness()).unwrap();
    assert_eq!(statement.tree_size_old, 333);
    assert_eq!(statement.tree_size_new, 1000);
    assert_eq!(statement.root_old, first.root_new);
    assert_eq!(statement.root_new, second.root_new);
    assert_eq!(range.root(), log.checkpoint().root_hash);

    // A frontier read from tiles continues the same tree.
    let mut from_tiles = tiles.compact_range_at(333).await.unwrap();
    assert_eq!(from_tiles.root(), first.root_new);
    tiles.sync(&mut from_tiles, 1000).await.unwrap();
    assert_eq!(from_tiles.root(), range.root());

    let leaves = tiles.leaves(250, 10).await.unwrap();
    assert_eq!(leaves, (250..260).map(entry).collect::<Vec<_>>());
    // A read past the end is short, never long.
    assert_eq!(tiles.leaves(995, 100).await.unwrap().len(), 5);
}

#[tokio::test]
async fn pruned_partial_tiles_fall_back_to_full_tiles() {
    let mut log = MemoryLog::new("example.com/log");
    grow(&mut log, 100);
    let tiles = client(&log);
    tiles.checkpoint().await.unwrap();
    // The log grows past the old partial tile and deletes it, which the spec allows.
    grow(&mut log, 300);
    log.fetcher.remove("tile/0/000.p/100");
    log.fetcher.remove("tile/entries/000.p/100");
    // The client still trusts only the size-100 checkpoint until it refreshes.
    assert_eq!(tiles.latest_checkpoint().unwrap().size(), 100);
    let proof = tiles.inclusion_proof(7, 50).await.unwrap();
    assert_eq!(proof.tree_size, 50);
    assert_eq!(tiles.leaves(90, 50).await.unwrap().len(), 10);
}

#[tokio::test]
async fn rollback_fork_and_tampering_are_rejected() {
    let mut log = MemoryLog::new("example.com/log");
    grow(&mut log, 300);
    let tiles = client(&log);
    let mut range = CompactRange::new();
    tiles.sync(&mut range, 1000).await.unwrap();

    // Rollback: an older checkpoint.
    let mut small = log.checkpoint();
    small.size = 10;
    log.fetcher.insert(
        "checkpoint",
        sign_checkpoint(&small, &log.log.name, &log.log.signer),
    );
    assert!(
        matches!(tiles.latest_root().await, Err(LogError::Invalid(m)) if m.contains("rolled back"))
    );

    // Fork: same size, different root.
    let mut forked = log.checkpoint();
    forked.root_hash[0] ^= 1;
    log.fetcher.insert(
        "checkpoint",
        sign_checkpoint(&forked, &log.log.name, &log.log.signer),
    );
    assert!(
        matches!(tiles.latest_root().await, Err(LogError::Invalid(m)) if m.contains("different roots"))
    );
    log.publish();

    // A tampered entry no longer matches its level 0 tile hash.
    let mut bundle = log.fetcher.get("tile/entries/000").unwrap();
    bundle[3] ^= 1;
    log.fetcher.insert("tile/entries/000", bundle);
    assert!(matches!(tiles.leaves(0, 5).await, Err(LogError::Invalid(m)) if m.contains("level 0")));

    // A tampered hash tile no longer reproduces the checkpoint root.
    let path = TileId {
        level: 0,
        index: 1,
        width: 44,
    }
    .path();
    let mut tile = log.fetcher.get(&path).unwrap();
    tile[0] ^= 1;
    log.fetcher.insert(&path, tile);
    assert!(matches!(
        tiles.inclusion_proof(3, 300).await,
        Err(LogError::Invalid(_))
    ));

    // A sync that would diverge leaves the local range untouched.
    let before = range.clone();
    grow(&mut log, 301);
    let mut bad = log.fetcher.get("tile/entries/001.p/45").unwrap();
    let n = bad.len();
    bad[n - 1] ^= 1;
    log.fetcher.insert("tile/entries/001.p/45", bad);
    assert!(tiles.sync(&mut range, 10).await.is_err());
    assert_eq!(range.root(), before.root());
    assert_eq!(range.size(), 300);
}

#[tokio::test]
async fn oversized_resources_are_refused_before_parsing() {
    let mut log = MemoryLog::new("example.com/log");
    grow(&mut log, 3);
    log.fetcher.insert("tile/0/000.p/3", vec![0u8; 8193]);
    let tiles = client(&log);
    assert!(matches!(
        tiles.inclusion_proof(0, 3).await,
        Err(LogError::Invalid(_))
    ));
    log.fetcher.insert("checkpoint", vec![b'a'; 200 * 1024]);
    assert!(log.fetcher.fetch("checkpoint", 10).await.is_err());
    assert!(matches!(
        tiles.latest_root().await,
        Err(LogError::Invalid(_))
    ));
}
