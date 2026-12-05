//! Tessera tile log: write, sync from tiles, verify, and build proof inputs.
//!
//! Runs Arbor's tile-log client against a local Tessera POSIX log (C2SP
//! tlog-tiles), the log Google recommends in place of Trillian:
//!
//! 1. Submit entries with Tessera's `POST /add`.
//! 2. Wait for a checkpoint that covers them and verify its Ed25519 signature.
//! 3. Sync the new entries from entry bundles into a `CompactRange`, checking
//!    each entry against its level 0 tile hash and the local root against the
//!    checkpoint.
//! 4. Build inclusion and consistency proofs from hash tiles and verify them.
//! 5. Build the `AppendWitness` the Jolt guest proves over, and run the same
//!    append natively to show the public statement it proves.
//!
//! # Prerequisites
//!
//! ```sh
//! docker compose -f etc/docker/docker-compose.examples.yml up -d tessera
//! ```
//!
//! # Run
//!
//! ```sh
//! cargo run --example tessera-tiles
//! ```

use std::time::Duration;

use arbor_core::{apply_append, hash_rfc6962_leaf};
use arbor_log::LogBackend;
use arbor_tiles::{
    CheckpointVerifier, EntryFormat, HttpFetcher, TesseraWriter, TileLog, VerifierKey,
    WitnessPolicy,
};

/// The demo key Tessera's conformance setup uses (see etc/docker/docker-compose.examples.yml).
const LOG_VKEY: &str =
    "example.com/log/testdata+33d7b496+AeHTu4Q3hEIMHNqc6fASMsq3rKNx280NI+oO5xCFkkSx";
const LOG_ORIGIN: &str = "example.com/log/testdata";
const ENTRIES: u64 = 20;
/// Tessera publishes a checkpoint about once a second; wait at most this many polls.
const CHECKPOINT_POLLS_MAX: u32 = 30;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("TESSERA_URL").unwrap_or_else(|_| "http://localhost:2025/".into());
    println!("=== Tessera tile log example ({url}) ===\n");

    let key = VerifierKey::parse_vkey(LOG_VKEY)?;
    let verifier = CheckpointVerifier::new(LOG_ORIGIN, vec![key], WitnessPolicy::none())?;
    let log = TileLog::new(HttpFetcher::new(&url)?, verifier, EntryFormat::TlogTiles);
    let writer = TesseraWriter::new(&url)?;

    // Start from wherever the log is now, without replaying it.
    let start = log.checkpoint().await?;
    let mut range = log.compact_range_at(start.size()).await?;
    println!(
        "Log at size {}; local frontier rebuilt from tiles.",
        start.size()
    );

    println!("\nPhase 1: submitting {ENTRIES} entries with POST /add");
    let mut last_index = 0;
    for i in 0..ENTRIES {
        let entry = format!("{{\"event\":\"login\",\"user\":\"user-{i}\"}}");
        last_index = writer.add(entry.as_bytes()).await?;
    }
    println!("  last entry sequenced at index {last_index}");

    println!("\nPhase 2: waiting for a checkpoint that covers it");
    let mut checkpoint = log.checkpoint().await?;
    for _ in 0..CHECKPOINT_POLLS_MAX {
        if checkpoint.size() > last_index {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        checkpoint = log.checkpoint().await?;
    }
    if checkpoint.size() <= last_index {
        return Err("no checkpoint covered the new entries in time".into());
    }
    println!("  verified checkpoint: size {}", checkpoint.size());

    println!("\nPhase 3: syncing from entry bundles");
    let outcome = log.sync(&mut range, arbor_tiles::SYNC_LEAVES_MAX).await?;
    println!(
        "  synced {} leaves: size {} -> {}, root {} matches the checkpoint",
        outcome.leaves.len(),
        outcome.size_old,
        outcome.size_new,
        hex(&outcome.root_new)
    );

    println!("\nPhase 4: proofs from hash tiles");
    let size = outcome.size_new;
    let index = size - 1;
    let leaf = log.leaves(index, 1).await?.remove(0);
    let inclusion = log.inclusion_proof(index, size).await?;
    assert!(inclusion.verify(&hash_rfc6962_leaf(&leaf), &outcome.root_new));
    println!(
        "  inclusion of leaf {index}: {} hashes, verified",
        inclusion.hashes.len()
    );
    if outcome.size_old > 0 {
        let consistency = log.consistency_proof(outcome.size_old, size).await?;
        assert!(consistency.verify(&outcome.root_old, &outcome.root_new));
        println!(
            "  consistency {} -> {size}: {} hashes, verified",
            outcome.size_old,
            consistency.hashes.len()
        );
    }

    println!("\nPhase 5: the append statement the Jolt guest proves");
    let witness = outcome.to_append_witness();
    let statement = apply_append(&witness).map_err(|error| format!("{error:?}"))?;
    assert_eq!(statement.root_new, outcome.root_new);
    assert_eq!(statement.root_old, outcome.root_old);
    println!(
        "  tree (size {}, root {}) + {} private leaves = (size {}, root {})",
        statement.tree_size_old,
        hex(&statement.root_old),
        witness.entries_new.len(),
        statement.tree_size_new,
        hex(&statement.root_new)
    );
    println!("\n=== Done ===");
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
        + "..."
}
