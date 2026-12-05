//! Traces signed batch manifests in the policy guest and compares them with
//! one signature per entry.
//!
//! ```sh
//! cargo test --release -p arbor-policy-guest --test manifests -- --ignored --nocapture
//! ```
//!
//! Each scenario checks bank transfers under the full policy (signer, schema,
//! strict time, ledger), signed by a P-256 key either per entry (32 entries)
//! or in manifests of 10, 100, or 1,000 entries (1,000 entries). Leaves are cut into
//! guest batches of at most `CHUNK_LEAVES`, carrying the state between them as
//! the prover does, so a 1,000-entry manifest spans several batches. Leaves
//! are committed (`commit_entry(nonce, entry)`), as in the production guest,
//! and manifests chain those commitments. Every
//! batch's guest statement must equal the native one.

extern crate jolt_inlines_blake3;
extern crate jolt_inlines_p256;
extern crate jolt_inlines_secp256k1;
extern crate jolt_inlines_sha2;

use std::collections::BTreeMap;

mod common;
use common::{marker_totals, Captured};

use arbor_core::{commit_entry, CommittedEntry, CompactRange};

/// Every entry is committed with the same nonce; the cost does not depend on it.
const ORIGIN: &str = "example.com/manifests";
const NONCE: [u8; 32] = [3; 32];
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::rules::p256 as p256_rule;
use arbor_policy::{
    build_manifest, check_batch, EntryBuilder, FieldKind, FieldRule, LedgerRule, ManifestRule,
    OriginId, Policy, SchemaRule, SignerKey, SignerRule, State, TimeRule, Window,
};
use arbor_policy_guest::{analyze_append_with_policy, PolicyAppendInput};
use p256::ecdsa::signature::Signer as _;

const ENTRIES: u64 = 1000;
const PER_ENTRY_ENTRIES: u64 = 32;
const CHUNK_LEAVES: usize = 250;
const TRACE_LENGTH_MAX: u64 = 1 << 24;
const ISSUER: u64 = 0;
const TAG_MEMO: u16 = 1;
const TAG_REFERENCE: u16 = 2;
const TAG_POSTINGS: u16 = 3;

/// Transfer `index`, its signer's `index + 1`th signed message; covered
/// entries reset the sequence number to 0.
fn transfer(index: u64) -> EntryBuilder {
    let account = 1 + index % 8;
    EntryBuilder::new(OriginId::of(ORIGIN), index + 1, 1_700_000_000 + index)
        .field(
            TAG_MEMO,
            format!("Invoice #{index:06} payment").into_bytes(),
        )
        .field(TAG_REFERENCE, format!("TXN-2026-{index:05}").into_bytes())
        .field(
            TAG_POSTINGS,
            encode_postings(&[
                Posting {
                    account: ISSUER,
                    side: Side::Debit,
                    amount: 150_000,
                },
                Posting {
                    account,
                    side: Side::Credit,
                    amount: 150_000,
                },
            ]),
        )
}

fn policy(key: SignerKey) -> Policy {
    let ascii = |tag, max_len| FieldRule {
        tag,
        required: true,
        kind: FieldKind::Ascii,
        min_len: 1,
        max_len,
    };
    Policy {
        signer: Some(SignerRule::new(vec![key])),
        schema: Some(SchemaRule {
            max_entry_bytes: 1024,
            allow_unknown: false,
            fields: vec![
                ascii(TAG_MEMO, 64),
                ascii(TAG_REFERENCE, 32),
                FieldRule {
                    tag: TAG_POSTINGS,
                    required: true,
                    kind: FieldKind::Bytes,
                    min_len: 1 + 2 * 17,
                    max_len: 1 + 16 * 17,
                },
            ],
        }),
        time: Some(TimeRule { strict: true }),
        ledger: Some(LedgerRule {
            postings_tag: TAG_POSTINGS,
            issuers: vec![ISSUER],
        }),
        manifest: Some(ManifestRule { entries_max: 1000 }),
        ..Policy::new(ORIGIN)
    }
}

/// The leaves for `entries` transfers: per-entry signatures when `group` is
/// 0, otherwise manifests of `group` entries each.
fn leaves(
    hsm: &p256::ecdsa::SigningKey,
    key: &SignerKey,
    policy: &Policy,
    entries: u64,
    group: u64,
) -> Vec<Vec<u8>> {
    let sign = |message: &[u8]| {
        let signature: p256::ecdsa::Signature = hsm.sign(message);
        p256_rule::normalize_s(&signature.to_bytes().into())
    };
    if group == 0 {
        return (0..entries)
            .map(|i| transfer(i).build(&key.id(), sign))
            .collect();
    }
    let mut leaves = Vec::new();
    for (seq, start) in (0..entries).step_by(group as usize).enumerate() {
        let body: Vec<Vec<u8>> = (start..start + group)
            .map(|i| transfer(i).with_seq(0).build(&key.id(), |_| [0; 64]))
            .collect();
        let time = 1_700_000_000 + start + group - 1;
        let commitments: Vec<[u8; 32]> = body.iter().map(|e| commit_entry(&NONCE, e)).collect();
        leaves.push(build_manifest(
            &policy.origin_id(),
            &policy.id(),
            &key.id(),
            seq as u64 + 1,
            time,
            &commitments,
            sign,
        ));
        leaves.extend(body);
    }
    leaves
}

#[test]
#[ignore = "needs the jolt CLI; run with --release --ignored --nocapture"]
fn manifest_cycles_per_entry() {
    let log = Captured::default();
    let writer = log.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();

    let mut secret = [7u8; 32];
    secret[0] = 0x11;
    let hsm = p256::ecdsa::SigningKey::from_bytes(&secret.into()).unwrap();
    let point = hsm.verifying_key().to_encoded_point(false);
    let key = SignerKey::P256(point.as_bytes()[1..].try_into().unwrap());
    let policy = policy(key);
    let bytes = policy.encode();

    println!("| signing | leaves | cycles per entry | entries per 2^24 trace | vs per-entry |");
    println!("| --- | ---: | ---: | ---: | ---: |");
    let mut baseline = 0u64;
    let mut labels: Vec<(u64, u64, BTreeMap<String, u64>)> = vec![];
    for group in [0u64, 10, 100, 1000] {
        // Per-entry P-256 costs ~470k cycles per entry, so its trace is kept short.
        let (entries, chunk_leaves) = if group == 0 {
            (PER_ENTRY_ENTRIES, 16)
        } else {
            (ENTRIES, CHUNK_LEAVES)
        };
        let leaves = leaves(&hsm, &key, &policy, entries, group);
        let mut compact = CompactRange::new();
        let mut state = State::default();
        let (mut cycles, mut totals) = (0u64, BTreeMap::<String, u64>::new());
        for chunk in leaves.chunks(chunk_leaves) {
            let opened: Vec<CommittedEntry> = chunk
                .iter()
                .map(|entry| CommittedEntry {
                    nonce: NONCE,
                    entry: entry.clone(),
                })
                .collect();
            let input = PolicyAppendInput {
                frontier: compact.frontier().to_vec(),
                tree_size: compact.size(),
                entries: chunk.to_vec(),
                nonces: vec![NONCE; chunk.len()],
                policy: bytes.clone(),
                state: state.encode(),
                salt_before: [1; 32],
                salt_after: [2; 32],
                window: Window::ANY,
            };
            let (expected, after) = check_batch(
                &bytes,
                state,
                &input.salt_before,
                &input.salt_after,
                input.window,
                &opened,
            )
            .expect("native check accepts the batch");
            log.0.lock().unwrap().clear();
            let summary = analyze_append_with_policy(input);
            assert!(!summary.io_device.panic, "guest rejected a valid batch");
            let output: arbor_policy_guest::PolicyAppendOutput =
                jolt::postcard::from_bytes(&summary.io_device.outputs).unwrap();
            assert_eq!(output.policy, expected, "guest and native statements agree");
            cycles += summary.trace_len() as u64;
            let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
            for (label, total) in marker_totals(&text) {
                *totals.entry(label).or_insert(0) += total;
            }
            for leaf in &opened {
                compact.append(&leaf.leaf());
            }
            state = after;
        }
        assert_eq!(state.entries_pending(), 0);
        let per_entry = cycles / entries;
        if group == 0 {
            baseline = per_entry;
        }
        let name = if group == 0 {
            "per entry".to_string()
        } else {
            format!("manifest of {group}")
        };
        println!(
            "| {name} | {} | {per_entry} | {} | {:.1}x |",
            leaves.len(),
            TRACE_LENGTH_MAX / per_entry,
            baseline as f64 / per_entry as f64
        );
        labels.push((group, entries, totals));
    }
    println!();
    println!("| signing | label | cycles per entry |");
    println!("| --- | --- | ---: |");
    for (group, entries, totals) in labels {
        for (label, total) in totals {
            println!("| {group} | {label} | {} |", total / entries);
        }
    }
}
