//! Opt-in tests against real public tile logs. They need the network:
//!
//! ```sh
//! cargo test -p arbor-tiles --test public_logs -- --ignored
//! ```

use arbor_core::hash_rfc6962_leaf;
use arbor_log::LogBackend;
use arbor_tiles::{
    CheckpointVerifier, EntryFormat, HttpFetcher, TileLog, VerifierKey, WitnessPolicy,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;

/// Leaves read from the head of each log.
const TAIL_LEAVES: u64 = 300;

/// Exercise a live log: checkpoint, frontier from tiles, sync of the tail,
/// leaves, and inclusion and consistency proofs against the checkpoint root.
async fn exercise<F: arbor_tiles::Fetcher>(log: &TileLog<F>) {
    let checkpoint = log.checkpoint().await.expect("checkpoint verifies");
    let size = checkpoint.size();
    assert!(size > 2 * TAIL_LEAVES);
    let start = size - TAIL_LEAVES;

    let mut range = log
        .compact_range_at(start)
        .await
        .expect("frontier from tiles");
    let outcome = log
        .sync(&mut range, arbor_tiles::SYNC_LEAVES_MAX)
        .await
        .expect("sync tail");
    // The log may have grown between the two checkpoint fetches.
    assert_eq!(outcome.size_new, range.size());
    assert!(range.size() >= size);
    assert_eq!(range.root(), *outcome.checkpoint.root_hash());

    let size = outcome.checkpoint.size();
    let root = *outcome.checkpoint.root_hash();
    let index = size - 1 - TAIL_LEAVES / 2;
    let leaf = log.leaves(index, 1).await.expect("leaf").remove(0);
    let inclusion = log
        .inclusion_proof(index, size)
        .await
        .expect("inclusion proof");
    assert!(inclusion.verify(&hash_rfc6962_leaf(&leaf), &root));

    let old = log.compact_range_at(start).await.expect("old frontier");
    let consistency = log
        .consistency_proof(start, size)
        .await
        .expect("consistency proof");
    assert!(consistency.verify(&old.root(), &root));
}

#[tokio::test]
#[ignore = "needs the network"]
async fn sigstore_rekor_v2_with_witness_quorum() {
    // From Sigstore's TUF trusted_root.json (tlogs[].publicKey.rawBytes, an Ed25519 SPKI).
    let spki = BASE64
        .decode("MCowBQYDK2VwAyEAt8rlp1knGwjfbcXAYPYAkn0XiLz1x8O4t0YkEhie244=")
        .unwrap();
    let key: [u8; 32] = spki[spki.len() - 32..].try_into().unwrap();
    let origin = "log2025-1.rekor.sigstore.dev";
    let log_key = VerifierKey::ed25519(origin, key).unwrap();
    // Staging witnesses of the witness network that cosign this log
    // (https://transparency.dev/witnesses/, https://witness.stagemole.eu/about).
    let witnesses = vec![
        VerifierKey::parse_vkey("staging.witness.transparency.goog/ring-any-bells+2e1a8dc9+BG5JTpLc3FJtwzgh1Uv+Qelz9qeOH2bfWjS1s0s+y4rL").unwrap(),
        VerifierKey::parse_vkey("witness.stagemole.eu+67f7aea0+BEqSG3yu9YrmcM3BHvQYTxwFj3uSWakQepafafpUqklv").unwrap(),
    ];
    let policy = WitnessPolicy::new(witnesses, 2).unwrap();
    let verifier = CheckpointVerifier::new(origin, vec![log_key], policy).unwrap();
    let fetcher = HttpFetcher::new("https://log2025-1.rekor.sigstore.dev/api/v2/").unwrap();
    let log = TileLog::new(fetcher, verifier, EntryFormat::TlogTiles);
    exercise(&log).await;
    let checkpoint = log.latest_checkpoint().unwrap();
    assert!(checkpoint.cosignatures.len() >= 2);
    let root = log.latest_root().await.unwrap();
    let names: Vec<&str> = root.cosigners.iter().map(|c| c.name.as_str()).collect();
    assert!(names.contains(&"witness.stagemole.eu"), "{names:?}");
    assert!(root.cosigners.iter().all(|c| c.timestamp_s > 1_700_000_000));
}

#[tokio::test]
#[ignore = "needs the network"]
async fn static_ct_sunlight_log() {
    // Geomys Tuscolo2027h1, from https://www.gstatic.com/ct/log_list/v3/log_list.json.
    let spki = BASE64.decode("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEOYwwGoaNpZ/SQW0VNGICP7wGRQsSeEowTRl4DPSdPjSkO/+ouvFH78I8sQTR3FWPZDScALbclBqnqL0ptY8beA==").unwrap();
    let origin = "tuscolo2027h1.sunlight.geomys.org";
    let key = VerifierKey::rfc6962(origin, &spki).unwrap();
    let verifier = CheckpointVerifier::new(origin, vec![key], WitnessPolicy::none()).unwrap();
    let fetcher = HttpFetcher::new("https://tuscolo2027h1.skylight.geomys.org/").unwrap();
    let log = TileLog::new(fetcher, verifier, EntryFormat::StaticCt);
    exercise(&log).await;
    let root = log.latest_root().await.unwrap();
    assert!(
        root.timestamp_ns > 0,
        "RFC 6962 signatures carry the STH time"
    );
}
