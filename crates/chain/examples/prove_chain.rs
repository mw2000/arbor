//! Throughput benchmark: prove a large signed batch as a chain of chunks.
//!
//! ```sh
//! cargo run --release -p arbor-chain --example prove_chain -- \
//!     --entries 70 --chunk 35 --concurrency 2 --trace-log 24
//! ```
//!
//! Each entry is a bank transfer (memo, reference, two postings) signed with
//! ECDSA P-256, under the full policy (signer, schema, time, ledger). The
//! real guest is used; `--trace-log` rebuilds its preprocessing with that
//! `max_trace_length` (the verifier key changes with it). Prints one JSON line.
//! Set `RAYON_NUM_THREADS` to limit the cores Jolt uses.

// Inline registrations for the host-side tracer and verifier.
extern crate jolt_inlines_sha2;

use std::time::Instant;

use arbor_chain::{
    plan_chunks, prove_chunks, verify_chain, ChainHead, ChainRules, PolicyCarry, PolicyRequirement,
};
use arbor_core::{CommittedEntry, CompactRange, EntriesNew, LeafMode};
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::rules::p256 as p256_rule;
use arbor_policy::{
    EntryBuilder, FieldKind, FieldRule, LedgerRule, OriginId, Policy, SchemaRule, SignerKey,
    SignerRule, State, TimeRule, Window,
};
use arbor_verify::Verifier;

const TARGET_DIR: &str = "/tmp/arbor-guest-targets";
const ISSUER: u64 = 0;

struct Args {
    entries: usize,
    chunk: usize,
    concurrency: usize,
    trace_log: u32,
}

fn args() -> Args {
    let mut args = Args {
        entries: 35,
        chunk: 35,
        concurrency: 1,
        trace_log: 24,
    };
    let raw: Vec<String> = std::env::args().skip(1).collect();
    for pair in raw.chunks(2) {
        let value: usize = pair[1].parse().expect("numeric argument");
        match pair[0].as_str() {
            "--entries" => args.entries = value,
            "--chunk" => args.chunk = value,
            "--concurrency" => args.concurrency = value,
            "--trace-log" => args.trace_log = u32::try_from(value).expect("small"),
            other => panic!("unknown argument {other}"),
        }
    }
    assert!((20..=28).contains(&args.trace_log));
    args
}

fn signing_key() -> p256::ecdsa::SigningKey {
    let mut secret = [7u8; 32];
    secret[0] = 0x11;
    p256::ecdsa::SigningKey::from_bytes(&secret.into()).unwrap()
}

fn public_key(key: &p256::ecdsa::SigningKey) -> SignerKey {
    let point = key.verifying_key().to_encoded_point(false);
    SignerKey::P256(point.as_bytes()[1..].try_into().unwrap())
}

fn policy(key: &SignerKey) -> Policy {
    let ascii = |tag, max_len| FieldRule {
        tag,
        required: true,
        kind: FieldKind::Ascii,
        min_len: 1,
        max_len,
    };
    Policy {
        signer: Some(SignerRule::new(vec![*key])),
        schema: Some(SchemaRule {
            max_entry_bytes: 1024,
            allow_unknown: false,
            fields: vec![
                ascii(1, 64),
                ascii(2, 32),
                FieldRule {
                    tag: 3,
                    required: true,
                    kind: FieldKind::Bytes,
                    min_len: 1,
                    max_len: 1 + 16 * 17,
                },
            ],
        }),
        time: Some(TimeRule { strict: true }),
        ledger: Some(LedgerRule {
            postings_tag: 3,
            issuers: vec![ISSUER],
        }),
        manifest: None,
        ..Policy::new("example.com/prove-chain")
    }
}

fn entries(key: &p256::ecdsa::SigningKey, count: usize) -> Vec<Vec<u8>> {
    use p256::ecdsa::signature::Signer as _;
    let id = public_key(key).id();
    (0..count as u64)
        .map(|i| {
            let posting = |account, side| Posting {
                account,
                side,
                amount: 150_000,
            };
            // One signer, so entry `i` is its `i + 1`th signed message.
            EntryBuilder::new(
                OriginId::of("example.com/prove-chain"),
                i + 1,
                1_700_000_000 + i,
            )
            .field(1, format!("Invoice #{i:06} payment").into_bytes())
            .field(2, format!("TXN-2026-{i:05}").into_bytes())
            .field(
                3,
                encode_postings(&[
                    posting(ISSUER, Side::Debit),
                    posting(1 + i % 8, Side::Credit),
                ]),
            )
            .build(&id, |message| {
                let signature: p256::ecdsa::Signature = key.sign(message);
                p256_rule::normalize_s(&signature.to_bytes().into())
            })
        })
        .collect()
}

fn main() {
    let args = args();
    let key = signing_key();
    let policy = policy(&public_key(&key));
    // The log stores commitments; each entry gets its own nonce.
    let entries = EntriesNew::Committed(
        entries(&key, args.entries)
            .into_iter()
            .enumerate()
            .map(|(i, entry)| {
                let mut nonce = [0u8; 32];
                nonce[..8].copy_from_slice(&(i as u64).to_le_bytes());
                CommittedEntry { nonce, entry }
            })
            .collect(),
    );

    let started = Instant::now();
    let mut program = guest::compile_prove_append(TARGET_DIR);
    let shared = jolt_sdk::preprocess_shared_program(
        &mut program,
        guest::memory_config_prove_append(),
        1usize << args.trace_log,
    )
    .expect("preprocess");
    let prover_preprocessing = guest::preprocess_prover_prove_append(shared);
    let verifier = Verifier::from_preprocessing(
        guest::verifier_preprocessing_from_prover_prove_append(&prover_preprocessing),
    );
    let prove = guest::build_prover_prove_append(program, prover_preprocessing);
    let setup_ms = started.elapsed().as_millis();

    let mut salt = 0u8;
    let carry = PolicyCarry {
        policy_bytes: policy.encode(),
        state: State::default(),
        salt: [0; 32],
        window: Window::ANY,
    };
    let plan = plan_chunks(
        &CompactRange::new(),
        Some(carry),
        &entries,
        args.chunk,
        || {
            salt = salt.wrapping_add(1);
            [salt; 32]
        },
    )
    .expect("every entry satisfies the policy");
    let trace_length =
        guest::analyze_prove_append(jolt_sdk::PrivateInput::new(plan.witnesses[0].clone()))
            .trace_len();
    assert!(
        trace_length.next_power_of_two() <= 1 << args.trace_log,
        "chunk of {} needs a 2^{} trace",
        args.chunk,
        trace_length.next_power_of_two().trailing_zeros()
    );

    let started = Instant::now();
    let proofs = prove_chunks(&prove, &plan.witnesses, args.concurrency).expect("prove");
    let prove_ms = started.elapsed().as_millis();

    let started = Instant::now();
    let rules = ChainRules {
        leaf_mode: LeafMode::Committed,
        policy: Some(PolicyRequirement {
            policy_id: policy.id(),
            window: Window::ANY,
        }),
    };
    let head =
        verify_chain(&verifier, &ChainHead::genesis(), &rules, &proofs).expect("chain verifies");
    let verify_ms = started.elapsed().as_millis();
    assert_eq!(head.root, plan.tree_after.root());

    let threads = std::env::var("RAYON_NUM_THREADS").unwrap_or_else(|_| "all".into());
    println!(
        "{{\"entries\":{},\"chunk\":{},\"chunks\":{},\"concurrency\":{},\"rayon_threads\":\"{threads}\",\
\"trace_log\":{},\"chunk_trace_length\":{trace_length},\"setup_ms\":{setup_ms},\"prove_ms\":{prove_ms},\
\"entries_per_s\":{:.3},\"verify_chain_ms\":{verify_ms},\"proof_bytes\":{},\"rss_peak_mib\":{}}}",
        args.entries,
        args.chunk,
        proofs.len(),
        args.concurrency,
        args.trace_log,
        args.entries as f64 * 1000.0 / prove_ms as f64,
        proofs[0].proof_bytes.len(),
        peak_rss_mib()
    );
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
