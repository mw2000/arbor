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

// Link the inline registrations the tracer needs for SHA-256, BLAKE3, P-256, and secp256k1.
extern crate jolt_inlines_blake3;
extern crate jolt_inlines_p256;
extern crate jolt_inlines_secp256k1;
extern crate jolt_inlines_sha2;

use std::collections::BTreeMap;

mod common;
use common::{marker_totals, Captured};

use arbor_core::CompactRange;
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::rules::p256 as p256_rule;
use arbor_policy::rules::secp256k1 as k1_rule;
use arbor_policy::{
    check_batch, open_for_batch, EntryBuilder, FieldKind, FieldRule, LedgerRule, OriginId, Policy,
    SchemaRule, SignerKey, SignerRule, State, TimeRule, Window,
};
use arbor_policy_guest::{analyze_append_with_policy, PolicyAppendInput, PolicyAppendOutput};
use ed25519_dalek::Signer as _;

/// The production guest's trace limit (`crates/guest`, `max_trace_length`).
const ORIGIN: &str = "example.com/cycles";
const TRACE_LENGTH_MAX: u64 = 1 << 24;
const ISSUER: u64 = 0;
const TAG_MEMO: u16 = 1;
const TAG_REFERENCE: u16 = 2;
const TAG_POSTINGS: u16 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Alg {
    Ed25519,
    P256,
    Secp256k1,
}

struct Keys {
    ed25519: ed25519_dalek::SigningKey,
    p256: p256::ecdsa::SigningKey,
    secp256k1: k256::ecdsa::SigningKey,
}

impl Keys {
    fn new() -> Self {
        let mut secret = [7u8; 32];
        secret[0] = 0x11;
        Self {
            ed25519: ed25519_dalek::SigningKey::from_bytes(&[3; 32]),
            p256: p256::ecdsa::SigningKey::from_bytes(&secret.into()).unwrap(),
            secp256k1: k256::ecdsa::SigningKey::from_bytes(&secret.into()).unwrap(),
        }
    }

    fn ed25519_key(&self) -> SignerKey {
        SignerKey::Ed25519(self.ed25519.verifying_key().to_bytes())
    }

    fn p256_key(&self) -> SignerKey {
        let point = self.p256.verifying_key().to_encoded_point(false);
        SignerKey::P256(point.as_bytes()[1..].try_into().unwrap())
    }

    fn secp256k1_key(&self) -> SignerKey {
        let point = self.secp256k1.verifying_key().to_encoded_point(false);
        SignerKey::Secp256k1(point.as_bytes()[1..].try_into().unwrap())
    }

    fn sign(&self, alg: Alg, builder: &EntryBuilder) -> Vec<u8> {
        match alg {
            Alg::P256 => {
                use p256::ecdsa::signature::Signer as _;
                builder.build(&self.p256_key().id(), |message| {
                    let signature: p256::ecdsa::Signature = self.p256.sign(message);
                    p256_rule::normalize_s(&signature.to_bytes().into())
                })
            }
            Alg::Secp256k1 => {
                use k256::ecdsa::signature::Signer as _;
                builder.build(&self.secp256k1_key().id(), |message| {
                    let signature: k256::ecdsa::Signature = self.secp256k1.sign(message);
                    k1_rule::normalize_s(&signature.to_bytes().into())
                })
            }
            Alg::Ed25519 => builder.build(&self.ed25519.verifying_key().to_bytes(), |message| {
                self.ed25519.sign(message).to_bytes()
            }),
        }
    }
}

/// A bank transfer like the bank-ledger example: memo, reference, two postings.
/// Transfer `index`, its signer's `index + 1`th signed message.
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
    alg: Alg,
}

fn scenarios(keys: &Keys) -> Vec<Scenario> {
    let ed = SignerRule::new(vec![keys.ed25519_key()]);
    let p2 = SignerRule::new(vec![keys.p256_key()]);
    let k1 = SignerRule::new(vec![keys.secp256k1_key()]);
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
        ..Policy::new(ORIGIN)
    };
    let only = |f: &dyn Fn(&mut Policy)| {
        let mut policy = Policy::new(ORIGIN);
        f(&mut policy);
        policy
    };
    vec![
        Scenario {
            name: "envelope only",
            policy: Policy::new(ORIGIN),
            alg: Alg::Ed25519,
        },
        Scenario {
            name: "signer ed25519",
            policy: only(&|p| p.signer = Some(ed.clone())),
            alg: Alg::Ed25519,
        },
        Scenario {
            name: "signer p256",
            policy: only(&|p| p.signer = Some(p2.clone())),
            alg: Alg::P256,
        },
        Scenario {
            name: "schema",
            policy: only(&|p| p.schema = Some(schema())),
            alg: Alg::Ed25519,
        },
        Scenario {
            name: "time",
            policy: only(&|p| p.time = Some(time)),
            alg: Alg::Ed25519,
        },
        Scenario {
            name: "ledger",
            policy: only(&|p| p.ledger = Some(ledger.clone())),
            alg: Alg::Ed25519,
        },
        Scenario {
            name: "schema time ledger",
            policy: Policy {
                signer: None,
                ..full(ed.clone())
            },
            alg: Alg::Ed25519,
        },
        Scenario {
            name: "full ed25519",
            policy: full(ed.clone()),
            alg: Alg::Ed25519,
        },
        Scenario {
            name: "full p256",
            policy: full(p2.clone()),
            alg: Alg::P256,
        },
        Scenario {
            name: "signer secp256k1",
            policy: only(&|p| p.signer = Some(k1.clone())),
            alg: Alg::Secp256k1,
        },
        Scenario {
            name: "full secp256k1",
            policy: full(k1.clone()),
            alg: Alg::Secp256k1,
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
        nonces: vec![],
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
                .map(|i| keys.sign(scenario.alg, &transfer(i)))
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

/// Every key that ever signs keeps a sequence record in the state tree.
/// Traces one full ed25519 transfer with other signers' records already in
/// the state, up to `STATE_SIGNERS_MAX` including the transfer's signer, from
/// the partial state the production guest takes (`open_for_batch`). State v3
/// kept these records in the meta and hashed all of them into both
/// commitments: 10.56M cycles above one signer at 1,024. State v4 costs
/// 180k at 65,535, the limit.
#[test]
#[ignore = "needs the jolt CLI; run with --release --ignored --nocapture"]
fn cycles_per_signer_record() {
    let log = Captured::default();
    let writer = log.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();
    let keys = Keys::new();
    let policy = Policy {
        signer: Some(SignerRule::new(vec![keys.ed25519_key()])),
        schema: Some(schema()),
        time: Some(TimeRule { strict: true }),
        ledger: Some(LedgerRule {
            postings_tag: TAG_POSTINGS,
            issuers: vec![ISSUER],
        }),
        ..Policy::new(ORIGIN)
    };
    let others_max = arbor_policy::STATE_SIGNERS_MAX as u64 - 1;
    println!(
        "| signers in state | trace length | above one signer | state_commit | state_decode |"
    );
    println!("| ---: | ---: | ---: | ---: | ---: |");
    let mut base = None;
    for others in [0, 255, 1023, 16_383, others_max] {
        let mut state = State::default();
        for other in 0..others {
            let mut signer = [0xEE; 32];
            // Big-endian, so each record is appended in signer order.
            signer[..8].copy_from_slice(&other.to_be_bytes());
            state.set_seq(&signer, 1).expect("below STATE_SIGNERS_MAX");
        }
        let mut input = input(&policy, vec![keys.sign(Alg::Ed25519, &transfer(0))]);
        input.state = open_for_batch(&input.policy, &state, input.window, &input.entries)
            .expect("native check accepts the batch")
            .encode();
        let (expected, _) = check_batch(
            &input.policy,
            state,
            &input.salt_before,
            &input.salt_after,
            input.window,
            &input.entries,
        )
        .expect("native check accepts the batch");
        let (length, totals, output) = trace(&log, input);
        assert_eq!(output.expect("guest accepts").policy, expected);
        let base = *base.get_or_insert(length);
        println!(
            "| {} | {length} | {} | {} | {} |",
            others + 1,
            length - base,
            totals["state_commit"],
            totals["state_decode"]
        );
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
    let full_k1 = scenarios(&keys).into_iter().nth(10).unwrap().policy;

    let mut cases: Vec<(&str, &Policy, Vec<u8>)> = vec![];
    let good_p = keys.sign(Alg::P256, &transfer(0));
    let good_e = keys.sign(Alg::Ed25519, &transfer(0));
    let at = good_p.len() - 64;
    let mut high_s = good_p.clone();
    let signature: [u8; 64] = good_p[at..].try_into().unwrap();
    high_s[at..].copy_from_slice(&p256_rule::negate_s(&signature));
    let mut p_body = good_p.clone();
    p_body[at - 1] ^= 1;
    let mut e_sig = good_e.clone();
    e_sig[at + 5] ^= 1;
    let unbalanced = keys.sign(
        Alg::P256,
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
    let good_k = keys.sign(Alg::Secp256k1, &transfer(0));
    let signature_k: [u8; 64] = good_k[at..].try_into().unwrap();
    let mut k_high_s = good_k.clone();
    k_high_s[at..].copy_from_slice(&k1_rule::negate_s(&signature_k));
    let mut k_body = good_k.clone();
    k_body[at - 1] ^= 1;
    let mut k_r = good_k.clone();
    k_r[at + 31] ^= 1;
    cases.push(("secp256k1 valid", &full_k1, good_k));
    cases.push(("secp256k1 high s", &full_k1, k_high_s));
    cases.push(("secp256k1 body flipped", &full_k1, k_body));
    cases.push(("secp256k1 r flipped", &full_k1, k_r));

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
