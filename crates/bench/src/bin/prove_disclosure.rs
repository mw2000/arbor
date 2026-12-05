//! Proving benchmark for disclosure proofs, one size per process so the peak
//! resident memory belongs to that run alone.
//!
//! ```sh
//! cargo run --release -p arbor-bench --bin prove_disclosure -- balance|balance-full <accounts>
//! cargo run --release -p arbor-bench --bin prove_disclosure -- range <entries>
//! ```
//!
//! `balance`: open one account of a policy state of `<accounts>` non-zero
//! balances (a partial state) and prove its balance is at least a bound;
//! `balance-full` does the same from the whole state. `range`: open `<entries>`
//! committed ledger transfers and total one account's flows. Prints one JSON
//! line; `ARBOR_BENCH_TRACE_ONLY=1` reports the trace length only.

// Force linker to include jolt-inlines-sha2 inventory registrations.
extern crate jolt_inlines_sha2;

use std::time::Instant;

use arbor_core::{AppendWitness, CommittedEntry, CompactRange, EntriesNew};
use arbor_disclosure::{
    BalanceBound, BalanceWitness, DisclosureInput, DisclosureProof, DisclosureWitness, Filter,
    LedgerMatch, QueryPolicy, RangeWitness,
};
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::{EntryBuilder, OriginId, PartialState, State, STATE_ACCOUNTS_MAX};
use arbor_verify::DisclosureVerifier;
use jolt_sdk::PrivateInput;

const TARGET_DIR: &str = "/tmp/arbor-guest-targets";
const POSTINGS_TAG: u16 = 7;
const RANGE_ENTRIES_MAX: u64 = 1 << 16;
const TREE_SIZE_OLD: u64 = 1_000_003;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let kind = args.get(1).map_or("balance", String::as_str);
    let size: u64 = args.get(2).map_or(1, |a| a.parse().expect("size"));
    let witness = DisclosureInput {
        query_policy: QueryPolicy::UNRESTRICTED.encode(),
        witness: match kind {
            "balance" => balance_witness(size, true),
            "balance-full" => balance_witness(size, false),
            "range" => range_witness(size),
            other => panic!("kind must be balance, balance-full or range, got {other}"),
        },
    };
    let witness_bytes = jolt_sdk::postcard::to_stdvec(&witness).unwrap().len();
    let prefix = format!("\"kind\":\"{kind}\",\"size\":{size},\"witness_bytes\":{witness_bytes}");

    let trace_length =
        arbor_disclosure::analyze_prove_disclosure(PrivateInput::new(witness.clone())).trace_len();
    if std::env::var_os("ARBOR_BENCH_TRACE_ONLY").is_some() {
        println!("{{{prefix},\"trace_length\":{trace_length}}}");
        return;
    }

    let started = Instant::now();
    let mut program = arbor_disclosure::compile_prove_disclosure(TARGET_DIR);
    arbor_verify::dory_setup::install_pinned().unwrap();
    let shared = arbor_disclosure::preprocess_shared_prove_disclosure(&mut program).unwrap();
    let prover_preprocessing = arbor_disclosure::preprocess_prover_prove_disclosure(shared);
    let verifier = DisclosureVerifier::from_preprocessing(
        arbor_disclosure::verifier_preprocessing_from_prover_prove_disclosure(
            &prover_preprocessing,
        ),
    );
    let prove = arbor_disclosure::build_prover_prove_disclosure(program, prover_preprocessing);
    let setup_ms = started.elapsed().as_millis();

    let started = Instant::now();
    let (statement, proof, device) = prove(PrivateInput::new(witness));
    let prove_ms = started.elapsed().as_millis();
    assert!(!device.panic);

    let bundle = DisclosureProof {
        statement,
        proof_bytes: jolt_sdk::serialize_verifier_object(&proof).unwrap(),
    };
    let started = Instant::now();
    assert!(verifier.verify(&bundle).unwrap());
    let verify_ms = started.elapsed().as_millis();
    println!(
        "{{{prefix},\"trace_length\":{trace_length},\"setup_ms\":{setup_ms},\
\"prove_ms\":{prove_ms},\"verify_ms\":{verify_ms},\"proof_bytes\":{},\"rss_peak_mib\":{}}}",
        bundle.proof_bytes.len(),
        peak_rss_mib()
    );
}

/// `partial`: open only the account asked about; otherwise the whole state.
fn balance_witness(accounts: u64, partial: bool) -> DisclosureWitness {
    assert!(accounts >= 1);
    assert!(accounts <= u64::from(STATE_ACCOUNTS_MAX));
    let mut state = State::default();
    state.last_timestamp = Some(1);
    for account in 0..accounts {
        state.set_balance(account, 1_000 + account as i64).unwrap();
    }
    let account = accounts / 2;
    DisclosureWitness::Balance(BalanceWitness {
        state: if partial {
            PartialState::open(&state, &[account]).encode()
        } else {
            state.encode()
        },
        salt: [0x42; 32],
        account,
        bound: BalanceBound::AtLeast(1_000),
    })
}

/// `entries` two-posting transfers onto a log of `TREE_SIZE_OLD` leaves.
fn range_witness(entries: u64) -> DisclosureWitness {
    assert!(entries <= RANGE_ENTRIES_MAX);
    let frontier_old = (0..TREE_SIZE_OLD.count_ones())
        .map(|i| [i as u8 + 1; 32])
        .collect();
    let compact = CompactRange::from_parts(frontier_old, TREE_SIZE_OLD);
    let committed = (0..entries)
        .map(|i| CommittedEntry {
            nonce: [i as u8; 32],
            entry: transfer(i, i % 16, (i + 1) % 16, 1 + i),
        })
        .collect();
    DisclosureWitness::Range(RangeWitness {
        range: AppendWitness {
            frontier_old: compact.frontier().to_vec(),
            tree_size_old: TREE_SIZE_OLD,
            entries_new: EntriesNew::Committed(committed),
            policy: None,
        },
        filter: Filter {
            ledger: Some(LedgerMatch {
                postings_tag: POSTINGS_TAG,
                account: Some(3),
            }),
            ..Filter::ANY
        },
    })
}

fn transfer(timestamp: u64, from: u64, to: u64, amount: u64) -> Vec<u8> {
    let postings = encode_postings(&[
        Posting {
            account: from,
            side: Side::Debit,
            amount,
        },
        Posting {
            account: to,
            side: Side::Credit,
            amount,
        },
    ]);
    EntryBuilder::new(OriginId::of("bench.arbor/disclosure"), timestamp, timestamp)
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
