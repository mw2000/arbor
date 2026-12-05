//! Traces signed policy transitions in the policy guest and reports what one
//! transition leaf costs: a board revocation (immediate), an announcement
//! (pending), and the unsigned activation that switches to it.
//!
//! ```sh
//! cargo test --release -p arbor-policy-guest --test transitions -- --ignored --nocapture --test-threads 1
//! ```
//!
//! Each scenario is a batch of Ed25519-signed entries with one transition
//! leaf in the middle; its cost is the trace length minus that of the same
//! entries without it. The guest must reach the native statement.

extern crate jolt_inlines_blake3;
extern crate jolt_inlines_p256;
extern crate jolt_inlines_secp256k1;
extern crate jolt_inlines_sha2;

use std::collections::BTreeMap;

mod common;
use common::{marker_totals, Captured};

use arbor_core::CompactRange;
use arbor_policy::transition::build_transition;
use arbor_policy::{
    check_batch, EntryBuilder, GovernanceRule, OriginId, Policy, SignerKey, SignerRule, State,
    TimeRule, Window,
};
use arbor_policy_guest::{analyze_append_with_policy, PolicyAppendInput, PolicyAppendOutput};
use ed25519_dalek::{Signer as _, SigningKey};

const ORIGIN: &str = "example.com/transitions";
const ENTRIES_COUNT: u64 = 8;
const START: u64 = 1_700_000_000;
const DELAY: u64 = 3_600;
/// Governance admins; the quorum is two of three.
const ADMINS: [u8; 3] = [10, 11, 12];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn keys(seeds: &[u8]) -> Vec<SignerKey> {
    let mut keys: Vec<SignerKey> = seeds
        .iter()
        .map(|&s| SignerKey::Ed25519(key(s).verifying_key().to_bytes()))
        .collect();
    keys.sort_by_key(SignerKey::id);
    keys
}

fn policy(signers: &[u8]) -> Policy {
    Policy {
        signer: Some(SignerRule::new(keys(signers))),
        time: Some(TimeRule { strict: true }),
        governance: Some(GovernanceRule {
            admins: keys(&ADMINS),
            quorum: 2,
            delay: DELAY,
        }),
        ..Policy::new(ORIGIN)
    }
}

/// Signer 1's `seq`th signed message.
fn entry(seq: u64, time: u64) -> Vec<u8> {
    let key = key(1);
    EntryBuilder::new(OriginId::of(ORIGIN), seq, time)
        .build(&key.verifying_key().to_bytes(), |m| key.sign(m).to_bytes())
}

/// `ENTRIES_COUNT` entries from signer 1 starting at `time`, with `middle`
/// (if any) inserted halfway at its own timestamp.
/// Signer 1 continues from its sequence number in `state`.
fn batch(state: &State, time: u64, middle: Option<Vec<u8>>) -> Vec<Vec<u8>> {
    let half = ENTRIES_COUNT / 2;
    let first = state.seq(&key(1).verifying_key().to_bytes()) + 1;
    let mut leaves: Vec<Vec<u8>> = (0..half).map(|i| entry(first + i, time + i)).collect();
    leaves.extend(middle);
    leaves.extend((half..ENTRIES_COUNT).map(|i| entry(first + i, time + i + 1)));
    leaves
}

fn transition(time: u64, old: &Policy, new: &Policy, effective: u64, admins: &[u8]) -> Vec<u8> {
    build_transition(
        &old.origin_id(),
        time,
        &old.id(),
        &new.encode(),
        effective,
        |message| {
            admins
                .iter()
                .map(|&a| {
                    (
                        key(a).verifying_key().to_bytes(),
                        key(a).sign(message).to_bytes(),
                    )
                })
                .collect()
        },
    )
}

fn input(policy: &Policy, state: &State, entries: Vec<Vec<u8>>) -> PolicyAppendInput {
    let compact = CompactRange::new();
    PolicyAppendInput {
        frontier: compact.frontier().to_vec(),
        tree_size: compact.size(),
        entries,
        nonces: vec![],
        policy: policy.encode(),
        state: state.encode(),
        salt_before: [1; 32],
        salt_after: [2; 32],
        window: Window::ANY,
    }
}

fn native(input: &PolicyAppendInput) -> (arbor_policy::Statement, State) {
    check_batch(
        &input.policy,
        State::decode(&input.state).unwrap(),
        &input.salt_before,
        &input.salt_after,
        input.window,
        &input.entries,
    )
    .expect("native accepts")
}

fn trace(log: &Captured, input: PolicyAppendInput) -> (u64, BTreeMap<String, u64>) {
    let (expected, _) = native(&input);
    log.0.lock().unwrap().clear();
    let summary = analyze_append_with_policy(input);
    assert!(!summary.io_device.panic, "guest rejected");
    let output: PolicyAppendOutput =
        jolt::postcard::from_bytes(&summary.io_device.outputs).unwrap();
    assert_eq!(output.policy, expected);
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    (summary.trace_len() as u64, marker_totals(&text))
}

#[test]
#[ignore = "needs the jolt CLI; run with --release --ignored --nocapture"]
fn transition_cycles() {
    let log = Captured::default();
    let writer = log.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();
    let old = policy(&[1, 2]);
    let revoked = policy(&[1]);
    let added = policy(&[1, 2, 3]);
    let half = ENTRIES_COUNT / 2;
    let at = START + half;

    let revoke = transition(at, &old, &revoked, at, &ADMINS[..2]);
    let revoke3 = transition(at, &old, &revoked, at, &ADMINS);
    let announce = transition(at, &old, &added, at + DELAY, &ADMINS[..2]);
    // The activation runs on the state the announcement left behind.
    let (_, pending) = native(&input(
        &old,
        &State::default(),
        batch(&State::default(), START, Some(announce.clone())),
    ));
    assert!(pending.pending.is_some());
    let later = START + DELAY + 10;
    let activate = transition(later + half, &old, &added, at + DELAY, &[]);

    let genesis = State::default();
    let scenarios: [(&str, &State, u64, Option<Vec<u8>>); 6] = [
        ("baseline (no transition)", &genesis, START, None),
        ("revoke, 2 of 3 admins", &genesis, START, Some(revoke)),
        ("revoke, 3 of 3 admins", &genesis, START, Some(revoke3)),
        ("announce, 2 of 3 admins", &genesis, START, Some(announce)),
        ("baseline (pending state)", &pending, later, None),
        ("activate (unsigned)", &pending, later, Some(activate)),
    ];
    println!("policy bytes carried: {}", added.encode().len());
    println!("| scenario | trace length | over baseline | rule_transition |");
    println!("| --- | ---: | ---: | ---: |");
    let mut baseline = BTreeMap::new();
    for (name, state, time, middle) in scenarios {
        let has_transition = middle.is_some();
        let (length, totals) = trace(&log, input(&old, state, batch(state, time, middle)));
        let base = *baseline.entry(state.pending.is_some()).or_insert(length);
        let rule = totals.get("rule_transition").copied().unwrap_or(0);
        assert_eq!(rule > 0, has_transition);
        println!(
            "| {name} | {length} | {} | {rule} |",
            length as i64 - base as i64
        );
    }
}
