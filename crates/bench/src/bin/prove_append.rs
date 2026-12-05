//! Proving benchmark for v2 append proofs: one batch size per process, so the
//! peak resident memory it reports belongs to that batch alone.
//!
//! ```sh
//! cargo run --release -p arbor-bench --bin prove_append -- 256 [leaf_bytes] [tree_size_old] [committed|plain]
//! ```
//!
//! Prints one JSON line: trace length, prove and verify time, proof size,
//! and peak RSS. `scripts/bench-prove.sh` sweeps batch sizes.

// Force linker to include jolt-inlines-sha2 inventory registrations.
extern crate jolt_inlines_sha2;

use std::time::Instant;

use arbor_core::{
    AppendProof, AppendWitness, CommittedEntry, CompactRange, EntriesNew, LeafMode,
    APPEND_BATCH_LEAVES_MAX,
};
use arbor_verify::Verifier;
use jolt_sdk::PrivateInput;

const TARGET_DIR: &str = "/tmp/arbor-guest-targets";
const LEAF_BYTES_DEFAULT: usize = 128;
const LEAF_BYTES_MAX: usize = 16 * 1024;
const TREE_SIZE_OLD_DEFAULT: u64 = 1_000_003;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let leaves_count: u64 = args.get(1).map_or(16, |a| a.parse().expect("leaf count"));
    let leaf_bytes: usize = args
        .get(2)
        .map_or(LEAF_BYTES_DEFAULT, |a| a.parse().expect("leaf bytes"));
    let tree_size_old: u64 = args
        .get(3)
        .map_or(TREE_SIZE_OLD_DEFAULT, |a| a.parse().expect("tree size"));
    assert!(leaves_count <= APPEND_BATCH_LEAVES_MAX);
    let leaf_mode = match args.get(4).map(String::as_str) {
        None | Some("committed") => LeafMode::Committed,
        Some("plain") => LeafMode::Plain,
        Some(other) => panic!("leaf mode must be committed or plain, got {other}"),
    };
    assert!(leaf_bytes <= LEAF_BYTES_MAX);

    let witness = witness(tree_size_old, leaves_count, leaf_bytes, leaf_mode);
    let witness_bytes = jolt_sdk::postcard::to_stdvec(&witness).unwrap().len();

    // ARBOR_BENCH_TRACE_ONLY=1: report the trace length without proving.
    if std::env::var_os("ARBOR_BENCH_TRACE_ONLY").is_some() {
        let native = guest::append_checked(&witness).expect("valid witness");
        let summary = guest::analyze_prove_append(PrivateInput::new(witness));
        // The guest's committed output must be the native statement: this
        // cross-checks the guest's hash inlines against the native code.
        let traced: arbor_core::AppendStatement =
            jolt_sdk::postcard::from_bytes(&summary.io_device.outputs).expect("statement output");
        assert_eq!(traced, native, "guest and native statements differ");
        let top: Vec<String> = summary
            .analyze()
            .iter()
            .take(12)
            .map(|(name, count)| format!("\"{name}\":{count}"))
            .collect();
        println!(
            "{{\"leaves\":{leaves_count},\"leaf_mode\":\"{leaf_mode:?}\",\"leaf_bytes\":{leaf_bytes},\"tree_size_old\":{tree_size_old},\
\"trace_length\":{},\"instructions\":{{{}}}}}",
            summary.trace_len(),
            top.join(",")
        );
        return;
    }

    let started = Instant::now();
    let mut program = guest::compile_prove_append(TARGET_DIR);
    arbor_verify::dory_setup::install_pinned().unwrap();
    let shared = guest::preprocess_shared_prove_append(&mut program).unwrap();
    let prover_preprocessing = guest::preprocess_prover_prove_append(shared);
    let verifier = Verifier::from_preprocessing(
        guest::verifier_preprocessing_from_prover_prove_append(&prover_preprocessing),
    );
    let prove = guest::build_prover_prove_append(program, prover_preprocessing);
    let setup_ms = started.elapsed().as_millis();
    let rss_after_setup_mib = peak_rss_mib();

    let trace_length = guest::analyze_prove_append(PrivateInput::new(witness.clone())).trace_len();

    let started = Instant::now();
    let (statement, proof, device) = prove(PrivateInput::new(witness));
    let prove_ms = started.elapsed().as_millis();
    assert!(!device.panic);

    let proof_bytes = jolt_sdk::serialize_verifier_object(&proof).unwrap();
    let bundle = AppendProof::new(statement, proof_bytes);
    let started = Instant::now();
    assert!(verifier.verify_append(&bundle).unwrap());
    let verify_ms = started.elapsed().as_millis();

    println!(
        "{{\"leaves\":{leaves_count},\"leaf_mode\":\"{leaf_mode:?}\",\"leaf_bytes\":{leaf_bytes},\"tree_size_old\":{tree_size_old},\
\"witness_bytes\":{witness_bytes},\"trace_length\":{trace_length},\"setup_ms\":{setup_ms},\
\"prove_ms\":{prove_ms},\"verify_ms\":{verify_ms},\"proof_bytes\":{},\
\"rss_after_setup_mib\":{rss_after_setup_mib},\"rss_peak_mib\":{}}}",
        bundle.proof_bytes.len(),
        peak_rss_mib()
    );
}

fn witness(
    tree_size_old: u64,
    leaves_count: u64,
    leaf_bytes: usize,
    leaf_mode: LeafMode,
) -> AppendWitness {
    // Build the old frontier without hashing a million leaves: any frontier
    // of the right shape is a valid old tree for proving cost.
    let frontier_old = (0..tree_size_old.count_ones())
        .map(|i| [i as u8 + 1; 32])
        .collect();
    let compact = CompactRange::from_parts(frontier_old, tree_size_old);
    let entries = (0..leaves_count).map(|i| {
        let mut entry = vec![0u8; leaf_bytes];
        entry[..8].copy_from_slice(&i.to_le_bytes());
        entry
    });
    let entries_new = match leaf_mode {
        LeafMode::Plain => EntriesNew::Plain(entries.collect()),
        // Fixed nonces: proving cost does not depend on their values.
        LeafMode::Committed => EntriesNew::Committed(
            entries
                .enumerate()
                .map(|(i, entry)| CommittedEntry {
                    nonce: [i as u8; 32],
                    entry,
                })
                .collect(),
        ),
    };
    AppendWitness {
        frontier_old: compact.frontier().to_vec(),
        tree_size_old,
        entries_new,
        policy: None,
    }
}

/// Peak resident set size of this process (Linux `VmHWM`), in MiB.
fn peak_rss_mib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|rest| {
            rest.trim()
                .trim_end_matches(" kB")
                .trim()
                .parse::<u64>()
                .ok()
        })
        .map_or(0, |kib| kib / 1024)
}
