//! Adversarial tests for signed batch manifests, through `check_batch`.
//!
//! Each test names the wrong implementation it is built to catch.

use arbor_core::{commit_entry, CommittedEntry};
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::rules::p256 as p256_rule;
use arbor_policy::{
    build_manifest, check_batch, EntryBuilder, LedgerRule, ManifestRule, OriginId, Policy,
    Rejection, SignerKey, SignerRule, State, TimeRule, Violation, Window, MANIFEST_ENTRIES_MAX,
};
use ed25519_dalek::{Signer, SigningKey};

const TAG_MEMO: u16 = 1;
const TAG_POSTINGS: u16 = 2;
const ISSUER: u64 = 0;
const ENTRIES_MAX: u16 = 8;
const ORIGIN: &str = "example.com/manifests";

fn origin() -> OriginId {
    OriginId::of(ORIGIN)
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn id(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
}

fn policy(keys: &[&SigningKey]) -> Policy {
    Policy {
        signer: Some(SignerRule::new(
            keys.iter().map(|k| SignerKey::Ed25519(id(k))).collect(),
        )),
        manifest: Some(ManifestRule {
            entries_max: ENTRIES_MAX,
        }),
        ..Policy::new(ORIGIN)
    }
}

/// A covered entry: names its signer, carries no signature of its own.
fn covered(signer: &SigningKey, timestamp: u64, memo: &str) -> Vec<u8> {
    EntryBuilder::new(origin(), 0, timestamp)
        .field(TAG_MEMO, memo.as_bytes().to_vec())
        .build(&id(signer), |_| [0; 64])
}

fn manifest(
    policy: &Policy,
    signer: &SigningKey,
    seq: u64,
    time: u64,
    entries: &[Vec<u8>],
) -> Vec<u8> {
    build_manifest(
        &policy.origin_id(),
        &policy.id(),
        &id(signer),
        seq,
        time,
        &commitments(entries),
        |message| signer.sign(message).to_bytes(),
    )
}

/// Every leaf is opened with the same nonce; tests that change it say so.
const NONCE: [u8; 32] = [7; 32];

/// The log leaves a signer chains: `commit_entry(NONCE, entry)`.
fn commitments(entries: &[Vec<u8>]) -> Vec<[u8; 32]> {
    entries.iter().map(|e| commit_entry(&NONCE, e)).collect()
}

fn committed(leaves: &[Vec<u8>]) -> Vec<CommittedEntry> {
    leaves
        .iter()
        .map(|entry| CommittedEntry {
            nonce: NONCE,
            entry: entry.clone(),
        })
        .collect()
}

/// A manifest followed by the entries it covers.
fn group(
    policy: &Policy,
    signer: &SigningKey,
    seq: u64,
    time: u64,
    entries: &[Vec<u8>],
) -> Vec<Vec<u8>> {
    let mut leaves = vec![manifest(policy, signer, seq, time, entries)];
    leaves.extend_from_slice(entries);
    leaves
}

fn entries(signer: &SigningKey, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| covered(signer, 10 + i as u64, &format!("e{i}")))
        .collect()
}

fn run_from(
    policy: &Policy,
    state: State,
    window: Window,
    leaves: &[Vec<u8>],
) -> Result<State, (u32, Violation)> {
    let leaves = committed(leaves);
    match check_batch(&policy.encode(), state, &[1; 32], &[2; 32], window, &leaves) {
        Ok((_, state)) => Ok(state),
        Err(Rejection::Entry { index, violation }) => Err((index, violation)),
        Err(other) => panic!("unexpected batch rejection {other:?}"),
    }
}

fn run(policy: &Policy, leaves: &[Vec<u8>]) -> Result<State, (u32, Violation)> {
    run_from(policy, State::default(), Window::ANY, leaves)
}

#[test]
fn one_signature_covers_a_group_and_bumps_the_sequence() {
    let alice = key(1);
    let policy = policy(&[&alice]);
    let mut leaves = group(&policy, &alice, 1, 100, &entries(&alice, 3));
    leaves.extend(group(
        &policy,
        &alice,
        2,
        100,
        &entries(&alice, ENTRIES_MAX as usize),
    ));
    let state = run(&policy, &leaves).unwrap();
    assert_eq!(state.seq(&id(&alice)), 2);
    assert_eq!(state.open, None);
    assert_eq!(state.entries_pending(), 0);
    assert_eq!(state.last_timestamp, Some(10 + u64::from(ENTRIES_MAX) - 1));
}

#[test]
fn sequence_must_increase() {
    // Catches: no replay protection, refusing a gap (one rejected message
    // would block the signer), and a wrapping increment.
    let alice = key(1);
    let policy = policy(&[&alice]);
    let first = group(&policy, &alice, 1, 100, &entries(&alice, 2));

    // Replay the same signed group.
    let mut replay = first.clone();
    replay.extend(first.clone());
    assert_eq!(run(&policy, &replay), Err((3, Violation::ManifestSequence)));

    // 0 is never above the last; any larger number may start.
    let leaves = group(&policy, &alice, 0, 100, &entries(&alice, 2));
    assert_eq!(run(&policy, &leaves), Err((0, Violation::ManifestSequence)));
    assert!(run(
        &policy,
        &group(&policy, &alice, 2, 100, &entries(&alice, 2))
    )
    .is_ok());
    // Skip from 1 to 3, but not back from 3 to 2.
    let mut skip = first.clone();
    skip.extend(group(&policy, &alice, 3, 100, &entries(&alice, 1)));
    let state = run(&policy, &skip).unwrap();
    assert_eq!(state.seq(&id(&alice)), 3);
    let back = group(&policy, &alice, 2, 100, &entries(&alice, 1));
    assert_eq!(
        run_from(&policy, state, Window::ANY, &back),
        Err((0, Violation::ManifestSequence))
    );

    // Replay across batches: the sequence lives in the committed state.
    let state = run(&policy, &first).unwrap();
    assert_eq!(
        run_from(&policy, state, Window::ANY, &first),
        Err((0, Violation::ManifestSequence))
    );

    // At u64::MAX nothing is above the last, and 0 must not wrap around.
    let mut state = State::default();
    state.set_seq(&id(&alice), u64::MAX).unwrap();
    let wrapped = group(&policy, &alice, 0, 100, &entries(&alice, 1));
    assert_eq!(
        run_from(&policy, state, Window::ANY, &wrapped),
        Err((0, Violation::ManifestSequence))
    );
}

#[test]
fn sequences_are_per_signer() {
    // Catches: one global counter, which would make signers block each other.
    let (alice, bob) = (key(1), key(2));
    let policy = policy(&[&alice, &bob]);
    let mut leaves = group(&policy, &alice, 1, 100, &entries(&alice, 1));
    leaves.extend(group(&policy, &bob, 1, 100, &entries(&bob, 1)));
    leaves.extend(group(&policy, &alice, 2, 100, &entries(&alice, 1)));
    let state = run(&policy, &leaves).unwrap();
    assert_eq!((state.seq(&id(&alice)), state.seq(&id(&bob))), (2, 1));
}

#[test]
fn digest_covers_every_entry_exactly() {
    // Catches: not checking the digest, checking it only over a prefix, and
    // accepting a substituted, reordered, or extra entry.
    let alice = key(1);
    let policy = policy(&[&alice]);
    let signed = entries(&alice, 3);
    let head = manifest(&policy, &alice, 1, 100, &signed);

    let mut substituted = signed.clone();
    substituted[2] = covered(&alice, 12, "evil");
    let mut reordered = signed.clone();
    reordered.swap(0, 1);
    for body in [substituted, reordered] {
        let mut leaves = vec![head.clone()];
        leaves.extend(body);
        // Detected when the last covered entry arrives.
        assert_eq!(run(&policy, &leaves), Err((3, Violation::ManifestDigest)));
    }

    // An extra entry after the group needs its own signature.
    let mut extra = vec![head.clone()];
    extra.extend(signed.clone());
    extra.push(covered(&alice, 13, "extra"));
    assert_eq!(run(&policy, &extra), Err((4, Violation::SignatureInvalid)));
}

#[test]
fn a_manifest_cannot_be_reused_for_part_of_its_list() {
    // Catches: letting the count, which the signature covers, be shortened
    // so a signer's manifest vouches for a prefix of what it signed.
    let alice = key(1);
    let policy = policy(&[&alice]);
    let signed = entries(&alice, 3);
    let mut head = manifest(&policy, &alice, 1, 100, &signed);
    let count_at = 8 + 32 + 32 + 32 + 8 + 8;
    head[count_at..count_at + 2].copy_from_slice(&2u16.to_le_bytes());
    let mut leaves = vec![head];
    leaves.extend_from_slice(&signed[..2]);
    assert_eq!(run(&policy, &leaves), Err((0, Violation::SignatureInvalid)));
}

#[test]
fn no_entry_is_covered_twice_and_manifests_do_not_nest() {
    // Catches: starting a new manifest before the open one is complete, so
    // two manifests share entries or one is abandoned half-checked.
    let alice = key(1);
    let policy = policy(&[&alice]);
    let signed = entries(&alice, 3);
    let mut leaves = vec![manifest(&policy, &alice, 1, 100, &signed)];
    leaves.extend_from_slice(&signed[..2]);
    leaves.extend(group(&policy, &alice, 2, 100, &signed[2..]));
    // The second manifest arrives where an entry is due and is not an entry.
    assert!(matches!(
        run(&policy, &leaves),
        Err((3, Violation::EntryMalformed(_)))
    ));
}

#[test]
fn manifest_is_bound_to_its_policy() {
    // Catches: not binding the policy ID, so a signer's manifest for a lax
    // policy is replayed under a stricter one, or the reverse.
    let alice = key(1);
    let lax = policy(&[&alice]);
    let mut strict = lax.clone();
    strict.time = Some(TimeRule { strict: true });
    let leaves = group(&lax, &alice, 1, 100, &entries(&alice, 2));
    assert_eq!(
        run(&strict, &leaves),
        Err((0, Violation::ManifestPolicyMismatch))
    );

    // A policy change while a manifest is open.
    let state = run(&lax, &leaves[..2]).unwrap();
    assert_eq!(state.entries_pending(), 1);
    let mut other = strict.clone();
    other.manifest = Some(ManifestRule { entries_max: 7 });
    assert_eq!(
        run_from(&other, state, Window::ANY, &leaves[2..]),
        Err((0, Violation::ManifestPolicyMismatch))
    );
}

#[test]
fn covered_entries_name_the_manifest_signer_and_carry_no_signature() {
    // Catches: attributing covered entries to anyone, and accepting stray
    // signature bytes (a second, unchecked encoding of the same entry).
    let (alice, bob) = (key(1), key(2));
    let policy = policy(&[&alice, &bob]);
    let mut body = entries(&alice, 2);
    body[1] = covered(&bob, 11, "e1");
    let leaves = group(&policy, &alice, 1, 100, &body);
    assert_eq!(
        run(&policy, &leaves),
        Err((2, Violation::ManifestSignerMismatch))
    );

    // Even a valid per-entry signature is not allowed inside a group.
    let builder = EntryBuilder::new(origin(), 1, 11).field(TAG_MEMO, b"e1".to_vec());
    let mut body = entries(&alice, 2);
    body[1] = builder.build(&id(&alice), |message| alice.sign(message).to_bytes());
    let leaves = group(&policy, &alice, 1, 100, &body);
    assert_eq!(
        run(&policy, &leaves),
        Err((2, Violation::ManifestEntrySigned))
    );
}

#[test]
fn covered_entries_are_not_later_than_the_manifest() {
    // Catches: an off-by-one (`>=`), and not checking at all, which lets a
    // signer vouch for entries that did not exist when it signed.
    let alice = key(1);
    let policy = policy(&[&alice]);
    let body = vec![covered(&alice, 100, "at"), covered(&alice, 100, "at2")];
    assert!(run(&policy, &group(&policy, &alice, 1, 100, &body)).is_ok());
    let late = vec![covered(&alice, 100, "at"), covered(&alice, 101, "late")];
    assert_eq!(
        run(&policy, &group(&policy, &alice, 1, 100, &late)),
        Err((2, Violation::ManifestEntryLate))
    );
}

#[test]
fn manifest_time_is_inside_the_window_inclusively() {
    let alice = key(1);
    let policy = policy(&[&alice]);
    let window = Window {
        not_before: 50,
        not_after: 100,
    };
    for (time, ok) in [(49, false), (50, true), (100, true), (101, false)] {
        let leaves = group(&policy, &alice, 1, time, &[covered(&alice, 10, "e")]);
        let result = run_from(&policy, State::default(), window, &leaves);
        if ok {
            assert!(result.is_ok(), "time {time}");
        } else {
            assert_eq!(result, Err((0, Violation::ManifestTimeOutsideWindow)));
        }
    }
}

#[test]
fn count_is_bounded_inclusively_and_never_zero() {
    let alice = key(1);
    let policy = policy(&[&alice]);
    let at_max = group(
        &policy,
        &alice,
        1,
        100,
        &entries(&alice, ENTRIES_MAX as usize),
    );
    assert!(run(&policy, &at_max).is_ok());
    let over = group(
        &policy,
        &alice,
        1,
        100,
        &entries(&alice, ENTRIES_MAX as usize + 1),
    );
    assert_eq!(run(&policy, &over), Err((0, Violation::ManifestCount)));
    let empty = group(&policy, &alice, 1, 100, &[]);
    assert_eq!(run(&policy, &empty), Err((0, Violation::ManifestCount)));
    assert!(u32::from(ENTRIES_MAX) < MANIFEST_ENTRIES_MAX);
}

#[test]
fn manifest_signature_is_verified_against_the_allowlist() {
    // Catches: trusting the manifest's signer field, and skipping verification.
    let (alice, mallory) = (key(1), key(66));
    let policy = policy(&[&alice]);
    let leaves = group(&policy, &mallory, 1, 100, &entries(&mallory, 1));
    assert_eq!(run(&policy, &leaves), Err((0, Violation::SignerNotAllowed)));

    // Mallory signs but claims Alice's ID.
    let body = entries(&alice, 1);
    let mut forged = vec![build_manifest(
        &policy.origin_id(),
        &policy.id(),
        &id(&alice),
        1,
        100,
        &commitments(&body),
        |m| mallory.sign(m).to_bytes(),
    )];
    forged.extend(body.clone());
    assert_eq!(run(&policy, &forged), Err((0, Violation::SignatureInvalid)));

    // Flip one bit of each signed field.
    let good = group(&policy, &alice, 1, 100, &body);
    for byte in [8, 8 + 32, 8 + 64, 8 + 72, 8 + 80, 8 + 82, 8 + 82 + 31] {
        let mut leaves = good.clone();
        leaves[0][byte] ^= 1;
        let result = run(&policy, &leaves);
        assert!(result.is_err(), "flipped byte {byte} accepted");
        assert_eq!(result.unwrap_err().0, 0, "flipped byte {byte}");
    }
}

#[test]
fn manifests_need_the_manifest_rule() {
    // Catches: honoring manifests under a policy that never allowed them.
    let alice = key(1);
    let mut no_manifests = policy(&[&alice]);
    no_manifests.manifest = None;
    let leaves = group(&no_manifests, &alice, 1, 100, &entries(&alice, 1));
    assert!(matches!(
        run(&no_manifests, &leaves),
        Err((0, Violation::EntryMalformed(_)))
    ));
}

#[test]
fn per_entry_signatures_still_work_beside_manifests() {
    let alice = key(1);
    let policy = policy(&[&alice]);
    let signed = |seq: u64, t: u64| {
        EntryBuilder::new(origin(), seq, t)
            .field(TAG_MEMO, b"own".to_vec())
            .build(&id(&alice), |m| alice.sign(m).to_bytes())
    };
    // One counter per signer, shared by its entries and its manifests.
    let mut leaves = vec![signed(1, 1)];
    leaves.extend(group(&policy, &alice, 2, 100, &entries(&alice, 2)));
    leaves.push(signed(3, 20));
    assert!(run(&policy, &leaves).is_ok());
    // Outside a group, a zero signature is just an invalid signature.
    leaves.push(covered(&alice, 21, "unsigned"));
    assert_eq!(run(&policy, &leaves), Err((5, Violation::SignatureInvalid)));
}

#[test]
fn other_rules_still_apply_to_covered_entries() {
    // Catches: treating manifest coverage as a pass for the whole entry.
    let alice = key(1);
    let mut policy = policy(&[&alice]);
    policy.ledger = Some(LedgerRule {
        postings_tag: TAG_POSTINGS,
        issuers: vec![ISSUER],
    });
    let tx = |amount_out: u64| {
        let postings = [
            Posting {
                account: ISSUER,
                side: Side::Debit,
                amount: 10,
            },
            Posting {
                account: 1,
                side: Side::Credit,
                amount: amount_out,
            },
        ];
        EntryBuilder::new(origin(), 0, 5)
            .field(TAG_POSTINGS, encode_postings(&postings))
            .build(&id(&alice), |_| [0; 64])
    };
    assert!(run(&policy, &group(&policy, &alice, 1, 100, &[tx(10)])).is_ok());
    assert_eq!(
        run(&policy, &group(&policy, &alice, 1, 100, &[tx(10), tx(11)])),
        Err((2, Violation::Unbalanced))
    );
}

#[test]
fn an_open_manifest_carries_across_batches_and_is_public() {
    // Catches: forgetting the open manifest at a batch boundary (entries
    // after it would need no signature) and hiding pending entries.
    let alice = key(1);
    let policy = policy(&[&alice]);
    let body = entries(&alice, 4);
    let leaves = group(&policy, &alice, 1, 100, &body);
    let bytes = policy.encode();
    let mut state = State::default();
    let mut pending = vec![];
    for chunk in leaves.chunks(2) {
        let (statement, after) = check_batch(
            &bytes,
            state,
            &[0; 32],
            &[0; 32],
            Window::ANY,
            &committed(chunk),
        )
        .unwrap();
        pending.push(statement.entries_pending);
        state = after;
    }
    // [manifest, e0] -> 1 pending; [e1, e2] -> 3; [e3] closes it.
    assert_eq!(pending, vec![1, 3, 0]);
    assert_eq!(state.seq(&id(&alice)), 1);

    // A substituted entry in a later batch is still caught.
    let mut state = run(&policy, &leaves[..3]).unwrap();
    let mut tail = leaves[3..].to_vec();
    tail[1] = covered(&alice, 13, "evil");
    state = match run_from(&policy, state.clone(), Window::ANY, &tail) {
        Err((1, Violation::ManifestDigest)) => state,
        other => panic!("expected digest violation, got {other:?}"),
    };
    // The state round-trips through its encoding with the manifest open.
    assert_eq!(State::decode(&state.encode()).unwrap(), state);
}

#[test]
fn p256_signers_can_sign_manifests() {
    use p256::ecdsa::signature::Signer as _;
    let mut secret = [0u8; 32];
    secret[0] = 0x11;
    secret[31] = 3;
    let hsm = p256::ecdsa::SigningKey::from_bytes(&secret.into()).unwrap();
    let point = hsm.verifying_key().to_encoded_point(false);
    let mut xy = [0u8; 64];
    xy.copy_from_slice(&point.as_bytes()[1..]);
    let public = SignerKey::P256(xy);
    let policy = Policy {
        signer: Some(SignerRule::new(vec![public])),
        manifest: Some(ManifestRule { entries_max: 4 }),
        ..Policy::new(ORIGIN)
    };
    let body: Vec<Vec<u8>> = (0..3)
        .map(|i| {
            EntryBuilder::new(origin(), 0, i)
                .field(TAG_MEMO, b"x".to_vec())
                .build(&public.id(), |_| [0; 64])
        })
        .collect();
    let sign = |message: &[u8]| {
        let signature: p256::ecdsa::Signature = hsm.sign(message);
        p256_rule::normalize_s(&signature.to_bytes().into())
    };
    let mut leaves = vec![build_manifest(
        &policy.origin_id(),
        &policy.id(),
        &public.id(),
        1,
        9,
        &commitments(&body),
        sign,
    )];
    leaves.extend(body);
    assert!(run(&policy, &leaves).is_ok());
}

#[test]
fn the_manifest_binds_each_entry_through_its_commitment() {
    // Catches: chaining something the log does not store, or trusting a caller's
    // commitment. The signer chained commitments under one nonce; the same entry
    // bytes appended under another nonce are different leaves and must not pass.
    let alice = key(1);
    let policy = policy(&[&alice]);
    let body = entries(&alice, 2);
    let leaves = group(&policy, &alice, 1, 100, &body);
    let mut opened = committed(&leaves);
    opened[2].nonce[0] ^= 1;
    let result = check_batch(
        &policy.encode(),
        State::default(),
        &[0; 32],
        &[0; 32],
        Window::ANY,
        &opened,
    );
    assert_eq!(
        result.unwrap_err(),
        Rejection::Entry {
            index: 2,
            violation: Violation::ManifestDigest
        }
    );
}

#[test]
fn manifests_need_committed_leaves() {
    // Plain bytes carry no commitment, so a manifest cannot cover them.
    let alice = key(1);
    let policy = policy(&[&alice]);
    let leaves = group(&policy, &alice, 1, 100, &entries(&alice, 1));
    let result = check_batch(
        &policy.encode(),
        State::default(),
        &[0; 32],
        &[0; 32],
        Window::ANY,
        &leaves,
    );
    assert_eq!(
        result.unwrap_err(),
        Rejection::Entry {
            index: 1,
            violation: Violation::ManifestNeedsCommitment
        }
    );
}
