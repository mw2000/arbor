//! Proving benchmark for policed appends: `<entries>` ledger transfers under
//! a ledger policy, over a policy state of `<accounts>` accounts, one run per
//! process so the peak resident memory belongs to that run alone.
//!
//! ```sh
//! cargo run --release -p arbor-bench --bin prove_ledger -- <entries> <accounts> [partial|full]
//! ```
//!
//! `partial` (the default) hands the guest only the accounts the batch
//! touches, opened against the account tree (`arbor_policy::open_for_batch`);
//! `full` hands it the whole state, which the guest hashes account by
//! account. Prints one JSON line; `ARBOR_BENCH_TRACE_ONLY=1` reports the
//! trace length only.

// Force linker to include jolt-inlines-sha2 inventory registrations.
extern crate jolt_inlines_sha2;

use std::time::Instant;

use arbor_core::{
    AppendProof, AppendWitness, CommittedEntry, CompactRange, EntriesNew, PolicyWitness,
};
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::{
    open_for_batch, CommittedLeaf, EntryBuilder, LedgerRule, Policy, State, Window,
    STATE_ACCOUNTS_MAX,
};
use arbor_verify::Verifier;
use jolt_sdk::PrivateInput;

const TARGET_DIR: &str = "/tmp/arbor-guest-targets";
const POSTINGS_TAG: u16 = 7;
const TREE_SIZE_OLD: u64 = 1_000_003;
const ENTRIES_MAX: u64 = 4096;
const BALANCE_START: i64 = 1_000_000;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let entries_count: u64 = args.get(1).map_or(16, |a| a.parse().expect("entries"));
    let accounts: u64 = args.get(2).map_or(1024, |a| a.parse().expect("accounts"));
    let mode = args.get(3).map_or("partial", String::as_str);
    assert!((1..=ENTRIES_MAX).contains(&entries_count));
    assert!((2..=u64::from(STATE_ACCOUNTS_MAX)).contains(&accounts));
    assert!(
        mode == "partial" || mode == "full",
        "mode must be partial or full"
    );

    let witness = witness(entries_count, accounts, mode == "partial");
    let witness_bytes = jolt_sdk::postcard::to_stdvec(&witness).unwrap().len();
    let prefix = format!(
        "\"entries\":{entries_count},\"accounts\":{accounts},\"state\":\"{mode}\",\
\"witness_bytes\":{witness_bytes}"
    );
    let trace_length = guest::analyze_prove_append(PrivateInput::new(witness.clone())).trace_len();
    if std::env::var_os("ARBOR_BENCH_TRACE_ONLY").is_some() {
        println!("{{{prefix},\"trace_length\":{trace_length}}}");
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

    let started = Instant::now();
    let (statement, proof, device) = prove(PrivateInput::new(witness));
    let prove_ms = started.elapsed().as_millis();
    assert!(!device.panic);
    assert!(statement.policy.is_some());

    let bundle = AppendProof::new(
        statement,
        jolt_sdk::serialize_verifier_object(&proof).unwrap(),
    );
    let started = Instant::now();
    assert!(verifier.verify_append(&bundle).unwrap());
    let verify_ms = started.elapsed().as_millis();
    println!(
        "{{{prefix},\"trace_length\":{trace_length},\"setup_ms\":{setup_ms},\
\"prove_ms\":{prove_ms},\"verify_ms\":{verify_ms},\"proof_bytes\":{},\"rss_peak_mib\":{}}}",
        bundle.proof_bytes.len(),
        peak_rss_mib()
    );
}

/// Transfers between pseudo-random funded accounts, onto a log of
/// `TREE_SIZE_OLD` leaves.
fn witness(entries_count: u64, accounts: u64, partial: bool) -> AppendWitness {
    let policy = Policy {
        ledger: Some(LedgerRule {
            postings_tag: POSTINGS_TAG,
            issuers: vec![],
        }),
        ..Policy::default()
    };
    let mut state = State::default();
    for account in 0..accounts {
        state.set_balance(account, BALANCE_START).unwrap();
    }
    let entries: Vec<CommittedEntry> = (0..entries_count)
        .map(|i| CommittedEntry {
            nonce: [i as u8; 32],
            entry: transfer(i, (i * 7919) % accounts, (i * 104_729 + 1) % accounts),
        })
        .collect();
    let leaves: Vec<_> = entries.iter().map(CommittedEntry::leaf).collect();
    let opened: Vec<CommittedLeaf<'_>> = entries
        .iter()
        .zip(&leaves)
        .map(|(entry, leaf)| CommittedLeaf {
            entry: &entry.entry,
            commitment: *leaf,
        })
        .collect();
    let policy_bytes = policy.encode();
    let state_before = if partial {
        open_for_batch(&policy_bytes, &state, Window::ANY, &opened)
            .unwrap()
            .encode()
    } else {
        state.encode()
    };
    let frontier_old = (0..TREE_SIZE_OLD.count_ones())
        .map(|i| [i as u8 + 1; 32])
        .collect();
    let compact = CompactRange::from_parts(frontier_old, TREE_SIZE_OLD);
    AppendWitness {
        frontier_old: compact.frontier().to_vec(),
        tree_size_old: TREE_SIZE_OLD,
        entries_new: EntriesNew::Committed(entries),
        policy: Some(PolicyWitness {
            policy_bytes,
            state_before,
            salt_before: [1; 32],
            salt_after: [2; 32],
            window_not_before: Window::ANY.not_before,
            window_not_after: Window::ANY.not_after,
        }),
    }
}

/// A one-unit transfer; `from == to` nets to nothing, which the rule allows.
fn transfer(timestamp: u64, from: u64, to: u64) -> Vec<u8> {
    let postings = encode_postings(&[
        Posting {
            account: from,
            side: Side::Debit,
            amount: 1,
        },
        Posting {
            account: to,
            side: Side::Credit,
            amount: 1,
        },
    ]);
    EntryBuilder::new(timestamp)
        .field(POSTINGS_TAG, postings)
        .build(&[0xC3; 32], |_| [0x3C; 64])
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
