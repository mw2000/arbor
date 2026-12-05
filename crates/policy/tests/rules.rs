//! Adversarial tests for each rule, through the public `check_batch` API.
//!
//! Each test names the wrong implementation it is built to catch.

use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::{
    check_batch, EntryBuilder, FieldKind, FieldRule, LedgerRule, OriginId, Policy, Rejection,
    SchemaRule, SignerKey, SignerRule, State, TimeRule, Violation, Window,
};
use ed25519_dalek::{Signer, SigningKey};

const TAG_MEMO: u16 = 1;
const TAG_POSTINGS: u16 = 2;
const TAG_REF: u16 = 5;
const ISSUER: u64 = 0;
const ORIGIN: &str = "example.com/rules";

fn origin() -> OriginId {
    OriginId::of(ORIGIN)
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
}

fn sign(key: &SigningKey, builder: &EntryBuilder) -> Vec<u8> {
    builder.build(&public(key), |message| key.sign(message).to_bytes())
}

fn allowlist(keys: &[&SigningKey]) -> SignerRule {
    SignerRule::new(keys.iter().map(|k| SignerKey::Ed25519(public(k))).collect())
}

fn schema() -> SchemaRule {
    SchemaRule {
        max_entry_bytes: 512,
        allow_unknown: false,
        fields: vec![
            FieldRule {
                tag: TAG_MEMO,
                required: true,
                kind: FieldKind::Ascii,
                min_len: 2,
                max_len: 8,
            },
            FieldRule {
                tag: TAG_POSTINGS,
                required: false,
                kind: FieldKind::Bytes,
                min_len: 1,
                max_len: 1 + 16 * 17,
            },
        ],
    }
}

fn ledger() -> LedgerRule {
    LedgerRule {
        postings_tag: TAG_POSTINGS,
        issuers: vec![ISSUER],
    }
}

fn debit(account: u64, amount: u64) -> Posting {
    Posting {
        account,
        side: Side::Debit,
        amount,
    }
}

fn credit(account: u64, amount: u64) -> Posting {
    Posting {
        account,
        side: Side::Credit,
        amount,
    }
}

fn tx(timestamp: u64, postings: &[Posting]) -> EntryBuilder {
    EntryBuilder::new(origin(), 1, timestamp)
        .field(TAG_MEMO, b"tx".to_vec())
        .field(TAG_POSTINGS, encode_postings(postings))
}

/// Runs one batch from `state` and returns the first violation, if any.
fn run(
    policy: &Policy,
    state: State,
    window: Window,
    entries: &[Vec<u8>],
) -> Result<State, Violation> {
    match check_batch(&policy.encode(), state, &[1; 32], &[2; 32], window, entries) {
        Ok((_, state)) => Ok(state),
        Err(Rejection::Entry { violation, .. }) => Err(violation),
        Err(other) => panic!("unexpected batch rejection {other:?}"),
    }
}

fn only(rule: impl FnOnce(&mut Policy)) -> Policy {
    let mut policy = Policy::new(ORIGIN);
    rule(&mut policy);
    policy
}

// ---------------------------------------------------------------- signer

#[test]
fn signer_accepts_allowlisted_signatures() {
    let (alice, bob) = (key(1), key(2));
    let policy = only(|p| p.signer = Some(allowlist(&[&alice, &bob])));
    let entries = vec![
        sign(
            &alice,
            &EntryBuilder::new(origin(), 1, 1).field(TAG_MEMO, b"a".to_vec()),
        ),
        sign(
            &bob,
            &EntryBuilder::new(origin(), 1, 2).field(TAG_MEMO, b"b".to_vec()),
        ),
    ];
    assert!(run(&policy, State::default(), Window::ANY, &entries).is_ok());
}

#[test]
fn signer_rejects_forgeries() {
    // Catches: skipping verification, verifying only a prefix of the message,
    // or trusting the signer field without checking it signed.
    let (alice, bob, mallory) = (key(1), key(2), key(3));
    let policy = only(|p| p.signer = Some(allowlist(&[&alice, &bob])));
    let builder = EntryBuilder::new(origin(), 1, 5).field(TAG_MEMO, b"pay mallory".to_vec());
    let good = sign(&alice, &builder);
    let signature_start = good.len() - 64;

    let mut flipped_signature = good.clone();
    flipped_signature[signature_start + 10] ^= 1;
    let mut flipped_body = good.clone();
    flipped_body[signature_start - 1] ^= 1;
    let mut flipped_timestamp = good.clone();
    flipped_timestamp[8 + 32 + 8] ^= 1;
    let mut flipped_seq = good.clone();
    flipped_seq[8 + 32] ^= 3;
    // Alice's signature presented as Bob's: the signer field is signed too.
    let mut swapped_signer = builder.message(&public(&bob));
    swapped_signer.extend_from_slice(&good[signature_start..]);

    for forged in [
        flipped_signature,
        flipped_body,
        flipped_timestamp,
        flipped_seq,
        swapped_signer,
    ] {
        assert_eq!(
            run(&policy, State::default(), Window::ANY, &[forged]).unwrap_err(),
            Violation::SignatureInvalid
        );
    }

    // A valid signature from a key outside the allowlist.
    let outsider = sign(&mallory, &builder);
    assert_eq!(
        run(&policy, State::default(), Window::ANY, &[outsider]).unwrap_err(),
        Violation::SignerNotAllowed
    );
}

#[test]
fn signer_rejects_malleated_signature() {
    // Catches: non-strict verification that accepts s + L, a second valid
    // encoding of the same signature.
    let alice = key(1);
    let policy = only(|p| p.signer = Some(allowlist(&[&alice])));
    let mut entry = sign(
        &alice,
        &EntryBuilder::new(origin(), 1, 1).field(TAG_MEMO, b"m".to_vec()),
    );
    let s_start = entry.len() - 32;
    // L = 2^252 + 27742317777372353535851937790883648493, little-endian.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut carry = 0u16;
    for (byte, l) in entry[s_start..].iter_mut().zip(L) {
        let sum = u16::from(*byte) + u16::from(l) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "s < L so s + L fits in 256 bits");
    assert_eq!(
        run(&policy, State::default(), Window::ANY, &[entry]).unwrap_err(),
        Violation::SignatureInvalid
    );
}

#[test]
fn signer_rejects_weak_key_universal_forgery() {
    // Catches: cofactorless `verify` instead of `verify_strict`. With the
    // identity point as the public key, R = identity and s = 0 "verify" for
    // every message, so a careless operator allowlisting it would let anyone sign.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let policy = only(|p| p.signer = Some(SignerRule::new(vec![SignerKey::Ed25519(identity)])));
    let builder = EntryBuilder::new(origin(), 1, 1).field(TAG_MEMO, b"anything".to_vec());
    let forged = builder.build(&identity, |_| {
        let mut signature = [0u8; 64];
        signature[0] = 1; // R = identity, s = 0
        signature
    });
    // Sanity check that the forgery is real: dalek's lenient verify accepts it.
    let lenient = ed25519_dalek::VerifyingKey::from_bytes(&identity).unwrap();
    let signature =
        ed25519_dalek::Signature::from_bytes(forged[forged.len() - 64..].try_into().unwrap());
    assert!(lenient
        .verify_strict(&forged[..forged.len() - 64], &signature)
        .is_err());
    assert!(
        ed25519_dalek::Verifier::verify(&lenient, &forged[..forged.len() - 64], &signature).is_ok()
    );

    assert_eq!(
        run(&policy, State::default(), Window::ANY, &[forged]).unwrap_err(),
        Violation::SignatureInvalid
    );
}

// ---------------------------------------------------------------- signer, P-256

fn p256_key(seed: u8) -> p256::ecdsa::SigningKey {
    let mut secret = [0u8; 32];
    secret[31] = seed;
    secret[0] = 0x11;
    p256::ecdsa::SigningKey::from_bytes(&secret.into()).unwrap()
}

fn p256_public(key: &p256::ecdsa::SigningKey) -> SignerKey {
    let point = key.verifying_key().to_encoded_point(false);
    let mut xy = [0u8; 64];
    xy.copy_from_slice(&point.as_bytes()[1..]);
    SignerKey::P256(xy)
}

/// Signs like a KMS would (RFC 6979, SHA-256), then normalizes `s` as operators must.
fn p256_sign(key: &p256::ecdsa::SigningKey, builder: &EntryBuilder) -> Vec<u8> {
    use p256::ecdsa::signature::Signer as _;
    builder.build(&p256_public(key).id(), |message| {
        let signature: p256::ecdsa::Signature = key.sign(message);
        p256_rule::normalize_s(&signature.to_bytes().into())
    })
}

use arbor_policy::rules::p256 as p256_rule;

#[test]
fn p256_signer_accepts_kms_style_signatures_in_mixed_allowlist() {
    let (hsm, laptop) = (p256_key(1), key(9));
    let policy = only(|p| {
        p.signer = Some(SignerRule::new(vec![
            p256_public(&hsm),
            SignerKey::Ed25519(public(&laptop)),
        ]))
    });
    let entries: Vec<Vec<u8>> = (0..8u64)
        .map(|t| {
            // Each key counts its own messages: 1, 2, 3, 4.
            let builder = EntryBuilder::new(origin(), t / 2 + 1, t)
                .field(TAG_MEMO, format!("e{t}").into_bytes());
            if t % 2 == 0 {
                p256_sign(&hsm, &builder)
            } else {
                sign(&laptop, &builder)
            }
        })
        .collect();
    assert!(run(&policy, State::default(), Window::ANY, &entries).is_ok());
}

#[test]
fn p256_signer_rejects_forgeries_and_high_s() {
    // Catches: accepting both (r, s) and (r, n - s); checking the key ID but
    // verifying under another key; skipping the hash of the full message.
    let (hsm, other) = (p256_key(1), p256_key(2));
    let policy = only(|p| {
        p.signer = Some(SignerRule::new(vec![
            p256_public(&hsm),
            p256_public(&other),
        ]))
    });
    let builder = EntryBuilder::new(origin(), 1, 3).field(TAG_MEMO, b"wire $1M".to_vec());
    let good = p256_sign(&hsm, &builder);
    let signature_start = good.len() - 64;
    assert!(run(
        &policy,
        State::default(),
        Window::ANY,
        std::slice::from_ref(&good)
    )
    .is_ok());

    let mut high_s = good.clone();
    let signature: [u8; 64] = good[signature_start..].try_into().unwrap();
    high_s[signature_start..].copy_from_slice(&p256_rule::negate_s(&signature));
    let mut flipped_body = good.clone();
    flipped_body[signature_start - 1] ^= 1;
    let mut flipped_r = good.clone();
    flipped_r[signature_start + 31] ^= 1;
    // The HSM's signature presented under the other allowlisted key's ID.
    let mut swapped = builder.message(&p256_public(&other).id());
    swapped.extend_from_slice(&good[signature_start..]);
    let zero_r = {
        let mut e = good.clone();
        e[signature_start..signature_start + 32].fill(0);
        e
    };
    let zero_s = {
        let mut e = good.clone();
        e[signature_start + 32..].fill(0);
        e
    };

    for forged in [high_s, flipped_body, flipped_r, swapped, zero_r, zero_s] {
        assert_eq!(
            run(&policy, State::default(), Window::ANY, &[forged]).unwrap_err(),
            Violation::SignatureInvalid
        );
    }
}

#[test]
fn p256_key_id_is_not_a_key() {
    // Catches: treating an entry's 32-byte signer field as an Ed25519 key when
    // it is a P-256 key ID. An attacker who knows the ID (it is a public hash)
    // must not be able to sign under it with Ed25519.
    let hsm = p256_key(1);
    let policy = only(|p| p.signer = Some(SignerRule::new(vec![p256_public(&hsm)])));
    let attacker = key(4);
    let builder = EntryBuilder::new(origin(), 1, 1).field(TAG_MEMO, b"x".to_vec());
    let forged = builder.build(&p256_public(&hsm).id(), |message| {
        attacker.sign(message).to_bytes()
    });
    assert_eq!(
        run(&policy, State::default(), Window::ANY, &[forged]).unwrap_err(),
        Violation::SignatureInvalid
    );
}

#[test]
fn p256_off_curve_key_is_reported() {
    // A key not on the curve can never verify; flag the policy error clearly.
    let mut bad = [0u8; 64];
    bad[31] = 1;
    bad[63] = 1;
    let bad = SignerKey::P256(bad);
    let policy = only(|p| p.signer = Some(SignerRule::new(vec![bad])));
    let entry = EntryBuilder::new(origin(), 1, 1).build(&bad.id(), |_| [1; 64]);
    assert_eq!(
        run(&policy, State::default(), Window::ANY, &[entry]).unwrap_err(),
        Violation::SignerKeyInvalid
    );
}

// ---------------------------------------------------------------- schema

fn memo(value: &[u8]) -> Vec<u8> {
    EntryBuilder::new(origin(), 1, 0)
        .field(TAG_MEMO, value.to_vec())
        .build(&[0; 32], |_| [0; 64])
}

#[test]
fn schema_length_bounds_are_inclusive() {
    // Catches: `<` for `<=` on either bound.
    let policy = only(|p| p.schema = Some(schema()));
    let check = |len: usize| {
        run(
            &policy,
            State::default(),
            Window::ANY,
            &[memo(&vec![b'a'; len])],
        )
    };
    assert_eq!(
        check(1).unwrap_err(),
        Violation::FieldLength { tag: TAG_MEMO }
    );
    assert!(check(2).is_ok());
    assert!(check(8).is_ok());
    assert_eq!(
        check(9).unwrap_err(),
        Violation::FieldLength { tag: TAG_MEMO }
    );
}

#[test]
fn schema_entry_size_bound_is_inclusive() {
    let mut rule = schema();
    rule.allow_unknown = true;
    let at_limit = |extra: usize| {
        EntryBuilder::new(origin(), 1, 0)
            .field(TAG_MEMO, b"ok".to_vec())
            .field(99, vec![0u8; extra])
            .build(&[0; 32], |_| [0; 64])
    };
    let base = at_limit(0).len();
    rule.max_entry_bytes = u32::try_from(base + 10).unwrap();
    let policy = only(|p| p.schema = Some(rule));
    assert!(run(&policy, State::default(), Window::ANY, &[at_limit(10)]).is_ok());
    assert_eq!(
        run(&policy, State::default(), Window::ANY, &[at_limit(11)]).unwrap_err(),
        Violation::EntryTooLarge
    );
}

#[test]
fn schema_ascii_boundaries() {
    // Catches: off-by-one on the printable range, or a check that skips the last byte.
    let policy = only(|p| p.schema = Some(schema()));
    let check = |value: &[u8]| run(&policy, State::default(), Window::ANY, &[memo(value)]);
    assert!(check(&[0x20, 0x7e]).is_ok());
    assert_eq!(
        check(&[0x41, 0x1f]).unwrap_err(),
        Violation::FieldKind { tag: TAG_MEMO }
    );
    assert_eq!(
        check(&[0x41, 0x7f]).unwrap_err(),
        Violation::FieldKind { tag: TAG_MEMO }
    );
    assert_eq!(
        check(&[0x41, 0xc3]).unwrap_err(),
        Violation::FieldKind { tag: TAG_MEMO }
    );
}

#[test]
fn schema_required_and_unknown_fields() {
    // Catches: unknown fields slipping through before, between, or after ruled tags,
    // and an optional field treated as required.
    let policy = only(|p| p.schema = Some(schema()));
    let entry = |fields: &[(u16, &[u8])]| {
        let mut builder = EntryBuilder::new(origin(), 1, 0);
        for (tag, value) in fields {
            builder = builder.field(*tag, value.to_vec());
        }
        builder.build(&[0; 32], |_| [0; 64])
    };
    let check = |e| run(&policy, State::default(), Window::ANY, &[e]);
    assert!(check(entry(&[(TAG_MEMO, b"ok")])).is_ok());
    assert_eq!(
        check(entry(&[])).unwrap_err(),
        Violation::FieldMissing { tag: TAG_MEMO }
    );
    assert_eq!(
        check(entry(&[(TAG_POSTINGS, b"x")])).unwrap_err(),
        Violation::FieldMissing { tag: TAG_MEMO }
    );
    assert_eq!(
        check(entry(&[(0, b"x"), (TAG_MEMO, b"ok")])).unwrap_err(),
        Violation::FieldUnknown { tag: 0 }
    );
    assert_eq!(
        check(entry(&[(TAG_MEMO, b"ok"), (TAG_REF, b"x")])).unwrap_err(),
        Violation::FieldUnknown { tag: TAG_REF }
    );

    let mut open = schema();
    open.allow_unknown = true;
    let policy = only(|p| p.schema = Some(open));
    let e = entry(&[(0, b"x"), (TAG_MEMO, b"ok"), (TAG_REF, b"x")]);
    assert!(run(&policy, State::default(), Window::ANY, &[e]).is_ok());
}

// ---------------------------------------------------------------- time

fn at(timestamp: u64) -> Vec<u8> {
    EntryBuilder::new(origin(), 1, timestamp).build(&[0; 32], |_| [0; 64])
}

#[test]
fn time_window_bounds_are_inclusive() {
    let policy = only(|p| p.time = Some(TimeRule { strict: true }));
    let window = Window {
        not_before: 100,
        not_after: 200,
    };
    let check = |t| run(&policy, State::default(), window, &[at(t)]);
    assert_eq!(check(99).unwrap_err(), Violation::TimestampOutsideWindow);
    assert!(check(100).is_ok());
    assert!(check(200).is_ok());
    assert_eq!(check(201).unwrap_err(), Violation::TimestampOutsideWindow);
}

#[test]
fn time_strict_and_non_strict_monotonicity() {
    let strict = only(|p| p.time = Some(TimeRule { strict: true }));
    let loose = only(|p| p.time = Some(TimeRule { strict: false }));
    let equal = [at(5), at(5)];
    let backwards = [at(5), at(4)];
    assert_eq!(
        run(&strict, State::default(), Window::ANY, &equal).unwrap_err(),
        Violation::TimestampNotMonotonic
    );
    assert!(run(&loose, State::default(), Window::ANY, &equal).is_ok());
    assert_eq!(
        run(&loose, State::default(), Window::ANY, &backwards).unwrap_err(),
        Violation::TimestampNotMonotonic
    );
}

#[test]
fn time_monotonicity_carries_across_batches() {
    // Catches: resetting the previous timestamp at each batch boundary.
    let policy = only(|p| p.time = Some(TimeRule { strict: true }));
    let state = run(&policy, State::default(), Window::ANY, &[at(10), at(20)]).unwrap();
    assert_eq!(state.last_timestamp, Some(20));
    assert_eq!(
        run(&policy, state.clone(), Window::ANY, &[at(20)]).unwrap_err(),
        Violation::TimestampNotMonotonic
    );
    assert!(run(&policy, state, Window::ANY, &[at(21)]).is_ok());
}

#[test]
fn inverted_window_is_rejected() {
    let policy = only(|p| p.time = Some(TimeRule { strict: true }));
    let window = Window {
        not_before: 2,
        not_after: 1,
    };
    let result = check_batch(
        &policy.encode(),
        State::default(),
        &[0; 32],
        &[0; 32],
        window,
        &[at(1)],
    );
    assert_eq!(result.unwrap_err(), Rejection::WindowInvalid);
}

// ---------------------------------------------------------------- ledger

fn ledger_policy() -> Policy {
    only(|p| p.ledger = Some(ledger()))
}

fn ledger_run(state: State, txs: &[&[Posting]]) -> Result<State, Violation> {
    let entries: Vec<Vec<u8>> = txs
        .iter()
        .map(|postings| tx(0, postings).build(&[0; 32], |_| [0; 64]))
        .collect();
    run(&ledger_policy(), state, Window::ANY, &entries)
}

#[test]
fn ledger_moves_money_and_conserves_it() {
    let state = ledger_run(
        State::default(),
        &[
            &[debit(ISSUER, 1_000), credit(1, 1_000)],
            &[debit(1, 300), credit(2, 200), credit(3, 100)],
        ],
    )
    .unwrap();
    assert_eq!(state.balance(ISSUER), -1_000);
    assert_eq!(state.balance(1), 700);
    assert_eq!(state.balance(2), 200);
    assert_eq!(state.balance(3), 100);
    let total: i128 = state.balances().iter().map(|(_, b)| i128::from(*b)).sum();
    assert_eq!(total, 0);
}

#[test]
fn ledger_rejects_imbalance_by_one() {
    assert_eq!(
        ledger_run(State::default(), &[&[debit(ISSUER, 100), credit(1, 99)]]).unwrap_err(),
        Violation::Unbalanced
    );
    assert_eq!(
        ledger_run(State::default(), &[&[debit(ISSUER, 100), credit(1, 101)]]).unwrap_err(),
        Violation::Unbalanced
    );
}

#[test]
fn ledger_rejects_balance_by_wrapping_sum() {
    // Catches: u64 sums. Credits u64::MAX + 2 wrap to 1, which equals the
    // debit of 1, so a wrapping implementation calls this balanced and mints
    // u64::MAX + 1 out of nothing.
    assert_eq!(
        ledger_run(
            State::default(),
            &[&[debit(ISSUER, 1), credit(1, u64::MAX), credit(2, 2)]]
        )
        .unwrap_err(),
        Violation::Unbalanced
    );
    // Same trick on the debit side.
    assert_eq!(
        ledger_run(
            State::default(),
            &[&[debit(ISSUER, u64::MAX), debit(ISSUER, 2), credit(1, 1)]]
        )
        .unwrap_err(),
        Violation::Unbalanced
    );
}

#[test]
fn ledger_rejects_balance_overflow_instead_of_wrapping() {
    // Catches: wrapping i64 balance arithmetic. Crediting past i64::MAX must
    // not wrap to a large negative (or, for issuers, positive) balance.
    let issued = ledger_run(
        State::default(),
        &[&[debit(ISSUER, i64::MAX as u64), credit(1, i64::MAX as u64)]],
    )
    .unwrap();
    assert_eq!(issued.balance(1), i64::MAX);
    assert_eq!(
        ledger_run(issued.clone(), &[&[debit(ISSUER, 1), credit(1, 1)]]).unwrap_err(),
        Violation::BalanceOverflow { account: 1 }
    );
    // Issuer at -i64::MAX can go one lower (i64::MIN) but not two.
    assert!(ledger_run(issued.clone(), &[&[debit(ISSUER, 1), credit(2, 1)]]).is_ok());
    assert_eq!(
        ledger_run(issued, &[&[debit(ISSUER, 2), credit(2, 2)]]).unwrap_err(),
        Violation::BalanceOverflow { account: ISSUER }
    );
    // An amount above i64::MAX cannot land in any balance.
    assert_eq!(
        ledger_run(
            State::default(),
            &[&[debit(ISSUER, u64::MAX), credit(1, u64::MAX)]]
        )
        .unwrap_err(),
        Violation::BalanceOverflow { account: ISSUER }
    );
}

#[test]
fn ledger_overdraft_boundary() {
    // Catches: `<=` for `<` on the non-negative check, and issuer exemptions
    // leaking to other accounts.
    let funded = ledger_run(State::default(), &[&[debit(ISSUER, 100), credit(1, 100)]]).unwrap();
    let emptied = ledger_run(funded.clone(), &[&[debit(1, 100), credit(2, 100)]]).unwrap();
    assert_eq!(emptied.balance(1), 0);
    assert_eq!(
        ledger_run(funded, &[&[debit(1, 101), credit(2, 101)]]).unwrap_err(),
        Violation::Overdraft { account: 1 }
    );
    assert_eq!(
        ledger_run(State::default(), &[&[debit(7, 1), credit(1, 1)]]).unwrap_err(),
        Violation::Overdraft { account: 7 }
    );
}

#[test]
fn ledger_applies_transactions_atomically_and_batches_in_order() {
    // A round trip through an empty account nets to zero inside one transaction.
    let funded = ledger_run(State::default(), &[&[debit(ISSUER, 50), credit(1, 50)]]).unwrap();
    let state = ledger_run(
        funded.clone(),
        &[&[debit(2, 40), credit(1, 40), debit(1, 40), credit(2, 40)]],
    )
    .unwrap();
    assert_eq!(state, funded);
    // Across transactions, order matters: spending before receiving overdraws.
    assert_eq!(
        ledger_run(
            State::default(),
            &[
                &[debit(1, 5), credit(2, 5)],
                &[debit(ISSUER, 5), credit(1, 5)]
            ]
        )
        .unwrap_err(),
        Violation::Overdraft { account: 1 }
    );
}

#[test]
fn ledger_rejects_malformed_postings() {
    let raw = |value: Vec<u8>| {
        EntryBuilder::new(origin(), 1, 0)
            .field(TAG_POSTINGS, value)
            .build(&[0; 32], |_| [0; 64])
    };
    let good = encode_postings(&[debit(ISSUER, 1), credit(1, 1)]);
    let mut zero_count = good.clone();
    zero_count[0] = 0;
    let mut short = good.clone();
    short.pop();
    let mut long = good.clone();
    long.push(0);
    let mut bad_side = good.clone();
    bad_side[1 + 8] = 2;
    let zero_amount = encode_postings(&[debit(ISSUER, 0), credit(1, 0)]);
    let mut too_many = vec![17u8];
    too_many.extend(std::iter::repeat_n(0u8, 17 * 17));

    for value in [
        zero_count,
        short,
        long,
        bad_side,
        zero_amount,
        too_many,
        vec![],
    ] {
        assert_eq!(
            run(
                &ledger_policy(),
                State::default(),
                Window::ANY,
                &[raw(value)]
            )
            .unwrap_err(),
            Violation::PostingsMalformed
        );
    }
    // A missing postings field.
    let missing = EntryBuilder::new(origin(), 1, 0).build(&[0; 32], |_| [0; 64]);
    assert_eq!(
        run(&ledger_policy(), State::default(), Window::ANY, &[missing]).unwrap_err(),
        Violation::PostingsMalformed
    );
}

// ---------------------------------------------------------------- batch

#[test]
fn full_policy_batch_and_statement_chain() {
    let (teller, auditor) = (key(1), key(2));
    let policy = Policy {
        signer: Some(allowlist(&[&teller, &auditor])),
        schema: Some(schema()),
        time: Some(TimeRule { strict: true }),
        ledger: Some(ledger()),
        ..Policy::new(ORIGIN)
    };
    let policy_bytes = policy.encode();
    let window = Window {
        not_before: 1_000,
        not_after: 2_000,
    };
    let batch_one = vec![
        sign(&teller, &tx(1_000, &[debit(ISSUER, 500), credit(1, 500)])),
        sign(&auditor, &tx(1_001, &[debit(1, 200), credit(2, 200)])),
    ];
    let (one, state) = check_batch(
        &policy_bytes,
        State::default(),
        &[0; 32],
        &[7; 32],
        window,
        &batch_one,
    )
    .unwrap();
    assert_eq!(one.policy_id, policy.id());
    assert_eq!(one.state_before, State::genesis_commitment());
    assert_eq!(one.state_after, state.commit(&[7; 32]));
    assert_eq!(one.entry_count, 2);
    assert_eq!(one.window, window);

    // The teller's second signed message: sequence number 2, carried in the state.
    let second = EntryBuilder::new(origin(), 2, 1_500)
        .field(TAG_MEMO, b"tx".to_vec())
        .field(
            TAG_POSTINGS,
            encode_postings(&[debit(2, 200), credit(3, 200)]),
        );
    let batch_two = vec![sign(&teller, &second)];
    let (two, state) =
        check_batch(&policy_bytes, state, &[7; 32], &[8; 32], window, &batch_two).unwrap();
    // The verifier's chain check: each batch starts where the last one ended.
    assert_eq!(two.state_before, one.state_after);
    assert_eq!(state.balance(2), 0);
    assert_eq!(state.balance(3), 200);

    // The wrong salt for the prior state breaks the chain.
    let (forked, _) = check_batch(
        &policy_bytes,
        state.clone(),
        &[9; 32],
        &[8; 32],
        window,
        &batch_two[..0],
    )
    .unwrap();
    assert_ne!(forked.state_before, two.state_after);
}

#[test]
fn rejection_names_the_offending_entry() {
    let policy = only(|p| p.time = Some(TimeRule { strict: true }));
    let result = check_batch(
        &policy.encode(),
        State::default(),
        &[0; 32],
        &[0; 32],
        Window::ANY,
        &[at(1), at(2), at(2), at(3)],
    );
    assert_eq!(
        result.unwrap_err(),
        Rejection::Entry {
            index: 2,
            violation: Violation::TimestampNotMonotonic
        }
    );
}

#[test]
fn tampered_policy_bytes_are_rejected() {
    // Changing the issuer still decodes, but names a different policy.
    let mut bytes = ledger_policy().encode();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    let none: &[Vec<u8>] = &[];
    let (statement, _) = check_batch(
        &bytes,
        State::default(),
        &[0; 32],
        &[0; 32],
        Window::ANY,
        none,
    )
    .unwrap();
    assert_ne!(statement.policy_id, ledger_policy().id());
    // A trailing byte does not decode at all.
    bytes.push(0);
    assert!(matches!(
        check_batch(
            &bytes,
            State::default(),
            &[0; 32],
            &[0; 32],
            Window::ANY,
            &[] as &[Vec<u8>]
        ),
        Err(Rejection::Policy(_))
    ));
}

// ---------------------------------------------------------------- model check

/// SplitMix64: a tiny deterministic generator so failures replay exactly.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    /// Amounts clustered where bugs live: small values and the edges of i64 and u64.
    fn amount(&mut self) -> u64 {
        match self.below(16) {
            0 => 1 + self.below(3),
            1 => i64::MAX as u64 - self.below(3),
            2 => (i64::MAX as u64) + 1 + self.below(3),
            3 => u64::MAX - self.below(3),
            _ => 1 + self.below(1_000),
        }
    }
}

/// An independent reference ledger: i128 balances, no shared code with the crate.
fn model_apply(balances: &mut std::collections::BTreeMap<u64, i128>, postings: &[Posting]) -> bool {
    let debits: u128 = postings
        .iter()
        .filter(|p| p.side == Side::Debit)
        .map(|p| u128::from(p.amount))
        .sum();
    let credits: u128 = postings
        .iter()
        .filter(|p| p.side == Side::Credit)
        .map(|p| u128::from(p.amount))
        .sum();
    if debits != credits {
        return false;
    }
    let mut next = balances.clone();
    for p in postings {
        let change = i128::from(p.amount);
        *next.entry(p.account).or_insert(0) += if p.side == Side::Debit {
            -change
        } else {
            change
        };
    }
    let ok = next.iter().all(|(account, balance)| {
        let in_range = *balance >= i128::from(i64::MIN) && *balance <= i128::from(i64::MAX);
        in_range && (*balance >= 0 || *account == ISSUER)
    });
    if ok {
        *balances = next;
    }
    ok
}

#[test]
fn ledger_matches_reference_model() {
    // Catches any divergence from the specification on random transactions,
    // including near-overflow amounts, repeated accounts, and three-way splits.
    let mut accepted = 0u32;
    let mut rejected = 0u32;
    for seed in 0..64u64 {
        let mut rng = Rng(seed);
        let mut model = std::collections::BTreeMap::new();
        let mut state = State::default();
        for _ in 0..200 {
            let count = 2 + rng.below(3) as usize;
            let mut postings: Vec<Posting> = (0..count)
                .map(|_| Posting {
                    account: rng.below(5),
                    side: if rng.below(2) == 0 {
                        Side::Debit
                    } else {
                        Side::Credit
                    },
                    amount: rng.amount(),
                })
                .collect();
            // Usually force balance so the overdraft and overflow paths get exercised.
            if rng.below(4) != 0 {
                let debits: u128 = postings
                    .iter()
                    .filter(|p| p.side == Side::Debit)
                    .map(|p| u128::from(p.amount))
                    .sum();
                let credits: u128 = postings
                    .iter()
                    .filter(|p| p.side == Side::Credit)
                    .map(|p| u128::from(p.amount))
                    .sum();
                let (side, gap) = if debits > credits {
                    (Side::Credit, debits - credits)
                } else {
                    (Side::Debit, credits - debits)
                };
                if gap > 0 && gap <= u128::from(u64::MAX) {
                    postings.push(Posting {
                        account: rng.below(5),
                        side,
                        amount: gap as u64,
                    });
                }
            }
            let expected = model_apply(&mut model, &postings);
            let actual = ledger_run(state.clone(), &[&postings]);
            assert_eq!(
                actual.is_ok(),
                expected,
                "seed {seed}: {postings:?} -> {actual:?}"
            );
            if let Ok(next) = actual {
                state = next;
                accepted += 1;
            } else {
                rejected += 1;
            }
            let model_state: Vec<(u64, i64)> = model
                .iter()
                .filter(|(_, b)| **b != 0)
                .map(|(a, b)| (*a, i64::try_from(*b).unwrap()))
                .collect();
            assert_eq!(state.balances(), &model_state[..], "seed {seed}");
        }
    }
    // Both outcomes must be common, or the comparison proves little.
    assert!(
        accepted > 64 * 200 / 5,
        "accepted {accepted}, rejected {rejected}"
    );
    assert!(
        rejected > 64 * 200 / 5,
        "accepted {accepted}, rejected {rejected}"
    );
}

// ---------------------------------------------------------------- signer, secp256k1

use arbor_policy::rules::secp256k1 as k1_rule;

fn k1_key(seed: u8) -> k256::ecdsa::SigningKey {
    let mut secret = [0u8; 32];
    secret[31] = seed;
    secret[0] = 0x22;
    k256::ecdsa::SigningKey::from_bytes(&secret.into()).unwrap()
}

fn k1_public(key: &k256::ecdsa::SigningKey) -> SignerKey {
    let point = key.verifying_key().to_encoded_point(false);
    let mut xy = [0u8; 64];
    xy.copy_from_slice(&point.as_bytes()[1..]);
    SignerKey::Secp256k1(xy)
}

fn k1_sign(key: &k256::ecdsa::SigningKey, builder: &EntryBuilder) -> Vec<u8> {
    use k256::ecdsa::signature::Signer as _;
    builder.build(&k1_public(key).id(), |message| {
        let signature: k256::ecdsa::Signature = key.sign(message);
        k1_rule::normalize_s(&signature.to_bytes().into())
    })
}

#[test]
fn secp256k1_signer_rejects_forgeries_and_high_s() {
    // Catches: accepting (r, n - s); verifying under the wrong key; the
    // P-256 key ID or curve standing in for secp256k1 on the same 64 bytes.
    let (wallet, other) = (k1_key(1), k1_key(2));
    let policy =
        only(|p| p.signer = Some(SignerRule::new(vec![k1_public(&wallet), k1_public(&other)])));
    let builder = EntryBuilder::new(origin(), 1, 3).field(TAG_MEMO, b"pay 5 BTC".to_vec());
    let good = k1_sign(&wallet, &builder);
    let at = good.len() - 64;
    assert!(run(
        &policy,
        State::default(),
        Window::ANY,
        std::slice::from_ref(&good)
    )
    .is_ok());

    let signature: [u8; 64] = good[at..].try_into().unwrap();
    let mut high_s = good.clone();
    high_s[at..].copy_from_slice(&k1_rule::negate_s(&signature));
    let mut flipped_body = good.clone();
    flipped_body[at - 1] ^= 1;
    let mut flipped_s = good.clone();
    flipped_s[at + 63] ^= 1;
    let mut swapped = builder.message(&k1_public(&other).id());
    swapped.extend_from_slice(&good[at..]);
    let mut zero_r = good.clone();
    zero_r[at..at + 32].fill(0);
    for forged in [high_s, flipped_body, flipped_s, swapped, zero_r] {
        assert_eq!(
            run(&policy, State::default(), Window::ANY, &[forged]).unwrap_err(),
            Violation::SignatureInvalid
        );
    }

    // The same x || y bytes allowlisted as a P-256 key do not accept it:
    // the ID differs, so the entry's signer is not on that list.
    let SignerKey::Secp256k1(xy) = k1_public(&wallet) else {
        unreachable!()
    };
    let as_p256 = only(|p| p.signer = Some(SignerRule::new(vec![SignerKey::P256(xy)])));
    assert_eq!(
        run(&as_p256, State::default(), Window::ANY, &[good]).unwrap_err(),
        Violation::SignerNotAllowed
    );
}

#[test]
fn secp256k1_rejects_off_curve_keys() {
    // Catches: skipping the on-curve check, which admits invalid-curve keys.
    let wallet = k1_key(1);
    let SignerKey::Secp256k1(mut xy) = k1_public(&wallet) else {
        unreachable!()
    };
    xy[63] ^= 1;
    let bad = SignerKey::Secp256k1(xy);
    let policy = only(|p| p.signer = Some(SignerRule::new(vec![bad])));
    let entry = EntryBuilder::new(origin(), 1, 1)
        .field(TAG_MEMO, b"x".to_vec())
        .build(&bad.id(), |_| [1; 64]);
    assert_eq!(
        run(&policy, State::default(), Window::ANY, &[entry]).unwrap_err(),
        Violation::SignerKeyInvalid
    );
}
