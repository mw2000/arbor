//! Traces the policy guest and reports cycles per entry for each rule.
//!
//! ```sh
//! cargo test --release -p arbor-policy-guest --test cycles -- --ignored --nocapture
//! ```
//!
//! Needs the `jolt` CLI (see the Dockerfile for the pinned install). Each
//! scenario runs the real guest in the Jolt tracer; nothing is proven, so the
//! counts are exact trace lengths, which is what `max_trace_length` bounds.
//! The same run cross-checks the guest against the native implementation:
//! accepted batches must produce the native statement, and forged entries
//! must make the guest panic.

// Link the inline registrations the tracer needs for SHA-256 and P-256.
extern crate jolt_inlines_p256;
extern crate jolt_inlines_sha2;

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

use arbor_core::CompactRange;
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::rules::p256 as p256_rule;
use arbor_policy::{
    check_batch, EntryBuilder, FieldKind, FieldRule, LedgerRule, Policy, SchemaRule, SignerKey,
    SignerRule, State, TimeRule, Window,
};
use arbor_policy_guest::{analyze_append_with_policy, PolicyAppendInput, PolicyAppendOutput};
use ed25519_dalek::Signer as _;

/// The production guest's trace limit (`crates/guest`, `max_trace_length`).
const TRACE_LENGTH_MAX: u64 = 1 << 24;
const ISSUER: u64 = 0;
const TAG_MEMO: u16 = 1;
const TAG_REFERENCE: u16 = 2;
const TAG_POSTINGS: u16 = 3;

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Sums "<label>: ... = N total cycles" tracer lines by label.
fn marker_totals(log: &str) -> BTreeMap<String, u64> {
    let mut totals = BTreeMap::new();
    for line in log.lines() {
        let Some(start) = line.find('"') else {
            continue;
        };
        let rest = &line[start + 1..];
        let Some(end) = rest.find('"') else { continue };
        // Newer tracers append structured fields after the message.
        let Some(total) = rest
            .split_once(" total cycles")
            .and_then(|(head, _)| head.rsplit_once(" = "))
            .map(|(_, total)| total)
        else {
            continue;
        };
        *totals.entry(rest[..end].to_string()).or_insert(0) += total.trim().parse::<u64>().unwrap();
    }
    totals
}

struct Keys {
    ed25519: ed25519_dalek::SigningKey,
    p256: p256::ecdsa::SigningKey,
}

impl Keys {
    fn new() -> Self {
        let mut secret = [7u8; 32];
        secret[0] = 0x11;
        Self {
            ed25519: ed25519_dalek::SigningKey::from_bytes(&[3; 32]),
            p256: p256::ecdsa::SigningKey::from_bytes(&secret.into()).unwrap(),
        }
    }

    fn ed25519_key(&self) -> SignerKey {
        SignerKey::Ed25519(self.ed25519.verifying_key().to_bytes())
    }

    fn p256_key(&self) -> SignerKey {
        let point = self.p256.verifying_key().to_encoded_point(false);
        SignerKey::P256(point.as_bytes()[1..].try_into().unwrap())
    }

    fn sign(&self, p256: bool, builder: &EntryBuilder) -> Vec<u8> {
        if p256 {
            use p256::ecdsa::signature::Signer as _;
            builder.build(&self.p256_key().id(), |message| {
                let signature: p256::ecdsa::Signature = self.p256.sign(message);
                p256_rule::normalize_s(&signature.to_bytes().into())
            })
        } else {
            builder.build(&self.ed25519.verifying_key().to_bytes(), |message| {
                self.ed25519.sign(message).to_bytes()
            })
        }
    }
}

/// A bank transfer like the bank-ledger example: memo, reference, two postings.
fn transfer(index: u64) -> EntryBuilder {
    let account = 1 + index % 8;
    EntryBuilder::new(1_700_000_000 + index)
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

fn schema() -> SchemaRule {
    let ascii = |tag, max_len| FieldRule {
        tag,
        required: true,
        kind: FieldKind::Ascii,
        min_len: 1,
        max_len,
    };
    SchemaRule {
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
    }
}

struct Scenario {
    name: &'static str,
    policy: Policy,
    p256: bool,
}

fn scenarios(keys: &Keys) -> Vec<Scenario> {
    let ed = SignerRule::new(vec![keys.ed25519_key()]);
    let p2 = SignerRule::new(vec![keys.p256_key()]);
    let ledger = LedgerRule {
        postings_tag: TAG_POSTINGS,
        issuers: vec![ISSUER],
    };
    let time = TimeRule { strict: true };
    let full = |signer: SignerRule| Policy {
        signer: Some(signer),
        schema: Some(schema()),
        time: Some(time),
        ledger: Some(ledger.clone()),
    };
    let only = |f: &dyn Fn(&mut Policy)| {
        let mut policy = Policy::default();
        f(&mut policy);
        policy
    };
    vec![
        Scenario {
            name: "envelope only",
            policy: Policy::default(),
            p256: false,
        },
        Scenario {
            name: "signer ed25519",
            policy: only(&|p| p.signer = Some(ed.clone())),
            p256: false,
        },
        Scenario {
            name: "signer p256",
            policy: only(&|p| p.signer = Some(p2.clone())),
            p256: true,
        },
        Scenario {
            name: "schema",
            policy: only(&|p| p.schema = Some(schema())),
            p256: false,
        },
        Scenario {
            name: "time",
            policy: only(&|p| p.time = Some(time)),
            p256: false,
        },
        Scenario {
            name: "ledger",
            policy: only(&|p| p.ledger = Some(ledger.clone())),
            p256: false,
        },
        Scenario {
            name: "schema time ledger",
            policy: Policy {
                signer: None,
                ..full(ed.clone())
            },
            p256: false,
        },
        Scenario {
            name: "full ed25519",
            policy: full(ed.clone()),
            p256: false,
        },
        Scenario {
            name: "full p256",
            policy: full(p2.clone()),
            p256: true,
        },
    ]
}

fn input(policy: &Policy, entries: Vec<Vec<u8>>) -> PolicyAppendInput {
    let mut compact = CompactRange::new();
    for leaf in 0..5u8 {
        compact.append(&[leaf]);
    }
    PolicyAppendInput {
        frontier: compact.frontier().to_vec(),
        tree_size: compact.size(),
        entries,
        policy: policy.encode(),
        state: State::default().encode(),
        salt_before: [1; 32],
        salt_after: [2; 32],
        window: Window::ANY,
    }
}

/// Traces one input; returns (trace length, per-label totals, output or None on panic).
fn trace(
    log: &Captured,
    input: PolicyAppendInput,
) -> (u64, BTreeMap<String, u64>, Option<PolicyAppendOutput>) {
    log.0.lock().unwrap().clear();
    let summary = analyze_append_with_policy(input);
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    let output = (!summary.io_device.panic)
        .then(|| jolt::postcard::from_bytes(&summary.io_device.outputs).unwrap());
    (summary.trace_len() as u64, marker_totals(&text), output)
}

#[test]
#[ignore = "needs the jolt CLI; run with --release --ignored --nocapture"]
fn cycles_per_rule() {
    let log = Captured::default();
    let writer = log.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();

    let keys = Keys::new();
    let (small, large) = (8u64, 16u64);
    println!("| scenario | label | cycles per entry |");
    println!("| --- | --- | ---: |");
    let mut capacity = vec![];
    for scenario in scenarios(&keys) {
        let entries = |count: u64| -> Vec<Vec<u8>> {
            (0..count)
                .map(|i| keys.sign(scenario.p256, &transfer(i)))
                .collect()
        };
        let mut lengths = vec![];
        for count in [small, large] {
            let input = input(&scenario.policy, entries(count));
            let (expected, _) = check_batch(
                &input.policy,
                State::default(),
                &input.salt_before,
                &input.salt_after,
                input.window,
                &input.entries,
            )
            .expect("native check accepts the batch");
            let (length, totals, output) = trace(&log, input);
            let output = output.expect("guest accepts what native accepts");
            assert_eq!(output.policy, expected, "guest and native statements agree");
            lengths.push(length);
            if count == large {
                for (label, total) in &totals {
                    println!("| {} | {label} | {} |", scenario.name, total / count);
                }
                println!(
                    "| {} | **trace total** | {} |",
                    scenario.name,
                    length / count
                );
            }
        }
        let marginal = (lengths[1] - lengths[0]) / (large - small);
        let fixed = lengths[0] - marginal * small;
        capacity.push((
            scenario.name,
            marginal,
            fixed,
            (TRACE_LENGTH_MAX - fixed) / marginal,
        ));
    }
    println!();
    println!("| scenario | marginal cycles per entry | fixed cycles | entries per 2^24 trace |");
    println!("| --- | ---: | ---: | ---: |");
    for (name, marginal, fixed, entries) in capacity {
        println!("| {name} | {marginal} | {fixed} | {entries} |");
    }
}

#[test]
#[ignore = "needs the jolt CLI; run with --release --ignored --nocapture"]
fn guest_rejects_forgeries_like_native() {
    // Differential check of the two P-256 backends and dalek on RV64: the
    // guest must panic exactly where the native check rejects.
    let log = Captured::default();
    let keys = Keys::new();
    let full_p256 = scenarios(&keys).into_iter().nth(8).unwrap().policy;
    let full_ed = scenarios(&keys).into_iter().nth(7).unwrap().policy;

    let mut cases: Vec<(&str, &Policy, Vec<u8>)> = vec![];
    let good_p = keys.sign(true, &transfer(0));
    let good_e = keys.sign(false, &transfer(0));
    let at = good_p.len() - 64;
    let mut high_s = good_p.clone();
    let signature: [u8; 64] = good_p[at..].try_into().unwrap();
    high_s[at..].copy_from_slice(&p256_rule::negate_s(&signature));
    let mut p_body = good_p.clone();
    p_body[at - 1] ^= 1;
    let mut e_sig = good_e.clone();
    e_sig[at + 5] ^= 1;
    let unbalanced = keys.sign(
        true,
        &transfer(0).field(
            TAG_POSTINGS,
            encode_postings(&[
                Posting {
                    account: ISSUER,
                    side: Side::Debit,
                    amount: 1,
                },
                Posting {
                    account: 1,
                    side: Side::Credit,
                    amount: u64::MAX,
                },
                Posting {
                    account: 2,
                    side: Side::Credit,
                    amount: 2,
                },
            ]),
        ),
    );
    cases.push(("p256 valid", &full_p256, good_p.clone()));
    cases.push(("ed25519 valid", &full_ed, good_e.clone()));
    cases.push(("p256 high s", &full_p256, high_s));
    cases.push(("p256 body flipped", &full_p256, p_body));
    cases.push(("ed25519 signature flipped", &full_ed, e_sig));
    cases.push(("ledger wraps to balance", &full_p256, unbalanced));

    for (name, policy, entry) in cases {
        let input = input(policy, vec![entry]);
        let native = check_batch(
            &input.policy,
            State::default(),
            &input.salt_before,
            &input.salt_after,
            input.window,
            &input.entries,
        );
        let (_, _, guest) = trace(&log, input);
        assert_eq!(native.is_ok(), guest.is_some(), "{name}: native {native:?}");
        println!(
            "{name}: native ok = {}, guest ok = {}",
            native.is_ok(),
            guest.is_some()
        );
    }
}
