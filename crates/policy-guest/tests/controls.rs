//! Traces the controls pack (two-person rule, per-signer limits, counterparty
//! allowlist) in the policy guest and reports cycles per entry for each rule.
//!
//! ```sh
//! cargo test --release -p arbor-policy-guest --test controls -- --ignored --nocapture --test-threads 1
//! ```
//!
//! Bank transfers under the full policy with a P-256 initiator, plain log
//! (no commitments) so only the rules differ between scenarios. Each batch
//! starts with one admin onboarding entry; marginal costs are taken between
//! two batch sizes, so it cancels out. The guest must reach the native
//! statement on accepted batches and panic where native rejects.

extern crate jolt_inlines_blake3;
extern crate jolt_inlines_p256;
extern crate jolt_inlines_secp256k1;
extern crate jolt_inlines_sha2;

use std::collections::BTreeMap;

mod common;
use common::{marker_totals, Captured};

use arbor_core::CompactRange;
use arbor_policy::rules::controls::encode_onboarding;
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::rules::p256 as p256_rule;
use arbor_policy::{
    check_batch, ApprovalRule, CounterpartyRule, EntryBuilder, FieldKind, FieldRule, LedgerRule,
    LimitRule, OriginId, Policy, SchemaRule, SignerKey, SignerRule, State, TimeRule, Window,
};
use arbor_policy_guest::{analyze_append_with_policy, PolicyAppendInput, PolicyAppendOutput};
use p256::ecdsa::signature::Signer as _;

const ORIGIN: &str = "example.com/controls";
const TRACE_LENGTH_MAX: u64 = 1 << 24;
const ISSUER: u64 = 0;
const TAG_MEMO: u16 = 1;
const TAG_REFERENCE: u16 = 2;
const TAG_POSTINGS: u16 = 3;
const TAG_ONBOARDING: u16 = 4;
const TAG_APPROVAL: u16 = 9;
const AMOUNT: u64 = 150_000;
const START: u64 = 1_700_000_000;

struct Signer {
    key: p256::ecdsa::SigningKey,
}

impl Signer {
    fn new(seed: u8) -> Self {
        let mut secret = [seed; 32];
        secret[0] = 0x11;
        Self {
            key: p256::ecdsa::SigningKey::from_bytes(&secret.into()).unwrap(),
        }
    }

    fn public(&self) -> SignerKey {
        let point = self.key.verifying_key().to_encoded_point(false);
        SignerKey::P256(point.as_bytes()[1..].try_into().unwrap())
    }

    fn id(&self) -> [u8; 32] {
        self.public().id()
    }

    fn sign_bytes(&self, message: &[u8]) -> [u8; 64] {
        let signature: p256::ecdsa::Signature = self.key.sign(message);
        p256_rule::normalize_s(&signature.to_bytes().into())
    }

    fn sign(&self, builder: &EntryBuilder) -> Vec<u8> {
        builder.build(&self.id(), |message| self.sign_bytes(message))
    }
}

struct Bank {
    teller: Signer,
    manager: Signer,
    admin: Signer,
}

/// Transfer `index`, the teller's `index + 1`th signed message.
fn transfer(index: u64) -> EntryBuilder {
    EntryBuilder::new(OriginId::of(ORIGIN), index + 1, START + index)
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
                    amount: AMOUNT,
                },
                Posting {
                    account: 1 + index % 8,
                    side: Side::Credit,
                    amount: AMOUNT,
                },
            ]),
        )
}

fn schema() -> SchemaRule {
    let field = |tag, required, kind, min_len, max_len| FieldRule {
        tag,
        required,
        kind,
        min_len,
        max_len,
    };
    SchemaRule {
        max_entry_bytes: 1024,
        allow_unknown: false,
        fields: vec![
            field(TAG_MEMO, true, FieldKind::Ascii, 1, 64),
            field(TAG_REFERENCE, true, FieldKind::Ascii, 1, 32),
            field(
                TAG_POSTINGS,
                false,
                FieldKind::Bytes,
                1 + 2 * 17,
                1 + 16 * 17,
            ),
            field(TAG_ONBOARDING, false, FieldKind::Bytes, 10, 1 + 16 * 9),
            field(TAG_APPROVAL, false, FieldKind::Bytes, 96, 96),
        ],
    }
}

/// `approval` adds the two-person rule with a threshold below every transfer.
fn policy(bank: &Bank, controls: bool, approval: bool) -> Policy {
    let sorted = |mut ids: Vec<[u8; 32]>| {
        ids.sort();
        ids
    };
    Policy {
        signer: Some(SignerRule::new(vec![
            bank.teller.public(),
            bank.manager.public(),
            bank.admin.public(),
        ])),
        schema: Some(schema()),
        time: Some(TimeRule { strict: true }),
        ledger: Some(LedgerRule {
            postings_tag: TAG_POSTINGS,
            issuers: vec![ISSUER],
        }),
        limit: controls.then_some(LimitRule {
            entry_max: 1_000_000,
            period: 86_400,
            period_max: u64::MAX,
        }),
        counterparty: controls.then(|| CounterpartyRule {
            onboarding_tag: TAG_ONBOARDING,
            admins: vec![bank.admin.id()],
        }),
        approval: approval.then(|| ApprovalRule {
            threshold: AMOUNT - 1,
            approval_tag: TAG_APPROVAL,
            approvers: sorted(vec![bank.manager.id()]),
        }),
        ..Policy::new(ORIGIN)
    }
}

fn entries(bank: &Bank, policy: &Policy, count: u64) -> Vec<Vec<u8>> {
    let mut entries = vec![];
    if policy.counterparty.is_some() {
        entries.push(
            bank.admin.sign(
                &EntryBuilder::new(OriginId::of(ORIGIN), 1, START - 1)
                    .field(TAG_MEMO, b"KYC batch".to_vec())
                    .field(TAG_REFERENCE, b"KYC-1".to_vec())
                    .field(
                        TAG_ONBOARDING,
                        encode_onboarding(&(1..=8).map(|a| (a, true)).collect::<Vec<_>>()),
                    ),
            ),
        );
    }
    for i in 0..count {
        let builder = if policy.approval.is_some() {
            transfer(i).approve(TAG_APPROVAL, &bank.teller.id(), &bank.manager.id(), |m| {
                bank.manager.sign_bytes(m)
            })
        } else {
            transfer(i)
        };
        entries.push(bank.teller.sign(&builder));
    }
    entries
}

fn input(policy: &Policy, entries: Vec<Vec<u8>>) -> PolicyAppendInput {
    let compact = CompactRange::new();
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

fn native(input: &PolicyAppendInput) -> Result<arbor_policy::Statement, arbor_policy::Rejection> {
    check_batch(
        &input.policy,
        State::default(),
        &input.salt_before,
        &input.salt_after,
        input.window,
        &input.entries,
    )
    .map(|(statement, _)| statement)
}

fn bank() -> Bank {
    Bank {
        teller: Signer::new(7),
        manager: Signer::new(8),
        admin: Signer::new(9),
    }
}

#[test]
#[ignore = "needs the jolt CLI; run with --release --ignored --nocapture"]
fn controls_cycles_per_rule() {
    let log = Captured::default();
    let writer = log.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();
    let bank = bank();
    // Both sizes touch all 8 customer accounts, so the account tree is the same size.
    let (small, large) = (8u64, 16u64);
    let mut capacity = vec![];
    println!("| scenario | label | cycles per entry (marginal) |");
    println!("| --- | --- | ---: |");
    for (name, controls, approval) in [
        ("full p256", false, false),
        ("+ limit + counterparty", true, false),
        ("+ two-person (p256 approver)", true, true),
    ] {
        let policy = policy(&bank, controls, approval);
        let mut runs = vec![];
        for count in [small, large] {
            let input = input(&policy, entries(&bank, &policy, count));
            let expected = native(&input).expect("native accepts");
            let (length, totals, output) = trace(&log, input);
            assert_eq!(output.expect("guest accepts").policy, expected);
            runs.push((length, totals));
        }
        let marginal = (runs[1].0 - runs[0].0) / (large - small);
        for (label, total) in &runs[1].1 {
            let before = runs[0].1.get(label).copied().unwrap_or(0);
            println!(
                "| {name} | {label} | {} |",
                (total - before) / (large - small)
            );
        }
        println!("| {name} | **trace total** | {marginal} |");
        let fixed = runs[0].0 - marginal * small;
        capacity.push((name, marginal, (TRACE_LENGTH_MAX - fixed) / marginal));
    }
    println!();
    println!("| scenario | cycles per entry | entries per 2^24 trace |");
    println!("| --- | ---: | ---: |");
    for (name, marginal, entries) in capacity {
        println!("| {name} | {marginal} | {entries} |");
    }
}

#[test]
#[ignore = "needs the jolt CLI; run with --release --ignored --nocapture"]
fn guest_rejects_control_breaches_like_native() {
    let log = Captured::default();
    let bank = bank();
    let policy = policy(&bank, true, true);
    let good = entries(&bank, &policy, 1);
    let onboarding = good[0].clone();
    let self_approved = bank.teller.sign(&transfer(0).approve(
        TAG_APPROVAL,
        &bank.teller.id(),
        &bank.teller.id(),
        |m| bank.teller.sign_bytes(m),
    ));
    let mut flipped = good[1].clone();
    // A bit of the approval signature; the teller then re-signs the entry.
    let at = flipped.len() - 64 - 40;
    flipped[at] ^= 1;
    let message = flipped[..flipped.len() - 64].to_vec();
    let n = flipped.len();
    flipped[n - 64..].copy_from_slice(&bank.teller.sign_bytes(&message));
    let unapproved = bank.teller.sign(&transfer(0));
    let not_onboarded = bank.teller.sign(&transfer(8).with_seq(1).approve(
        TAG_APPROVAL,
        &bank.teller.id(),
        &bank.manager.id(),
        |m| bank.manager.sign_bytes(m),
    ));
    let rogue_kyc = bank.teller.sign(
        &EntryBuilder::new(OriginId::of(ORIGIN), 1, START - 1)
            .field(TAG_MEMO, b"KYC".to_vec())
            .field(TAG_REFERENCE, b"KYC-2".to_vec())
            .field(TAG_ONBOARDING, encode_onboarding(&[(1, true)])),
    );
    let cases: Vec<(&str, Vec<Vec<u8>>)> = vec![
        ("valid", good.clone()),
        ("self-approved", vec![onboarding.clone(), self_approved]),
        (
            "approval signature flipped",
            vec![onboarding.clone(), flipped],
        ),
        (
            "above threshold, no approval",
            vec![onboarding.clone(), unapproved],
        ),
        ("onboarding by a non-admin", vec![rogue_kyc]),
        ("no onboarding entry first", vec![not_onboarded]),
    ];
    for (name, leaves) in cases {
        let input = input(&policy, leaves);
        let native = native(&input);
        let (_, _, guest) = trace(&log, input);
        assert_eq!(native.is_ok(), guest.is_some(), "{name}: native {native:?}");
        println!(
            "{name}: native {:?}, guest ok = {}",
            native.map(|_| ()),
            guest.is_some()
        );
    }
}
