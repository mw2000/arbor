//! Replay regressions for signed envelope v2 (findings F1 and F3 in
//! docs/soundness.md). Each test names the wrong implementation it catches.
//!
//! F1: a signed ledger transfer appended twice is a double payment. Every
//! signed message (entry or manifest) carries its signer's sequence number,
//! which must exceed the last one in the committed state.
//!
//! F3: a signed entry or manifest copied from one log into another. Every
//! signed message carries the log's origin ID, which must be the policy's.

use arbor_core::{commit_entry, CommittedEntry};
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::{
    build_manifest, check_batch, open_for_batch, Checker, EntryBuilder, LedgerRule, ManifestRule,
    OriginId, PartialState, Policy, PolicyState, Rejection, SignerKey, SignerRule, State,
    StateError, Violation, Window, STATE_SIGNERS_MAX,
};
use ed25519_dalek::{Signer, SigningKey};

const TAG_POSTINGS: u16 = 2;
const ISSUER: u64 = 0;
const LOG_A: &str = "example.com/bank-a";
const LOG_B: &str = "example.com/bank-b";
const NONCE: [u8; 32] = [3; 32];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn id(seed: u8) -> [u8; 32] {
    key(seed).verifying_key().to_bytes()
}

/// A ledger with signers 1 through 4, signed manifests, and no time rule, so
/// nothing but the sequence number stops a replay.
fn ledger(origin: &str) -> Policy {
    Policy {
        signer: Some(SignerRule::new(
            (1..=4).map(|s| SignerKey::Ed25519(id(s))).collect(),
        )),
        ledger: Some(LedgerRule {
            postings_tag: TAG_POSTINGS,
            issuers: vec![ISSUER],
        }),
        manifest: Some(ManifestRule { entries_max: 4 }),
        ..Policy::new(origin)
    }
}

/// `from` pays `to` `amount`, as `signer`'s `seq`th message in log `origin`.
fn pay(origin: &str, signer: u8, seq: u64, from: u64, to: u64, amount: u64) -> Vec<u8> {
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
    let key = key(signer);
    EntryBuilder::new(OriginId::of(origin), seq, 1)
        .field(TAG_POSTINGS, postings)
        .build(&id(signer), |m| key.sign(m).to_bytes())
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

fn run(policy: &Policy, state: State, leaves: &[Vec<u8>]) -> Result<State, (u32, Violation)> {
    let leaves = committed(leaves);
    match check_batch(
        &policy.encode(),
        state,
        &[1; 32],
        &[2; 32],
        Window::ANY,
        &leaves,
    ) {
        Ok((_, state)) => Ok(state),
        Err(Rejection::Entry { index, violation }) => Err((index, violation)),
        Err(other) => panic!("unexpected rejection {other:?}"),
    }
}

/// Account 1 funded with 100.
fn funded(policy: &Policy) -> State {
    run(
        policy,
        State::default(),
        &[pay(&policy.origin, 1, 1, ISSUER, 1, 100)],
    )
    .unwrap()
}

#[test]
fn a_signed_transfer_cannot_be_appended_twice() {
    // F1. Catches: no sequence check (the second copy pays again), and a
    // check against the batch only, not the committed state.
    let policy = ledger(LOG_A);
    let transfer = pay(LOG_A, 2, 1, 1, 7, 40);
    let state = run(&policy, funded(&policy), std::slice::from_ref(&transfer)).unwrap();
    assert_eq!(state.balance(7), 40);
    // In the same batch.
    assert_eq!(
        run(
            &policy,
            funded(&policy),
            &[transfer.clone(), transfer.clone()]
        ),
        Err((1, Violation::EntrySequence))
    );
    // In a later batch, from the carried state.
    assert_eq!(
        run(&policy, state.clone(), std::slice::from_ref(&transfer)),
        Err((0, Violation::EntrySequence))
    );
    // Through admission, too.
    let mut checker = Checker::new(&policy.encode(), Window::ANY).unwrap();
    let mut admitted = state;
    assert_eq!(
        checker.apply(&mut admitted, &transfer),
        Err(Violation::EntrySequence)
    );
}

#[test]
fn a_partial_state_cannot_hide_a_signers_last_number() {
    // F1 in the guest, which checks a partial state. Catches a partial state
    // that reads an unopened signer as absent (sequence number 0), which
    // would let a prover replay a transfer by leaving its signer out, and a
    // signer opening that the commitment does not bind.
    let policy = ledger(LOG_A);
    let transfer = pay(LOG_A, 2, 1, 1, 7, 40);
    let state = run(&policy, funded(&policy), std::slice::from_ref(&transfer)).unwrap();
    let replay = committed(std::slice::from_ref(&transfer));
    let check = |partial: PartialState| {
        check_batch(
            &policy.encode(),
            partial,
            &[1; 32],
            &[2; 32],
            Window::ANY,
            &replay,
        )
        .map(|(statement, _)| statement)
    };
    // The honest opening includes the signer, and the replay fails.
    let honest = open_for_batch(&policy.encode(), &state, Window::ANY, &replay);
    assert_eq!(
        honest.map(|_| ()),
        Err(Rejection::Entry {
            index: 0,
            violation: Violation::EntrySequence
        })
    );
    let accounts_only = PartialState::open(&state, &[1, 7]);
    assert_eq!(
        check(PartialState::decode(&accounts_only.encode()).unwrap()),
        Err(Rejection::StateMissing {
            index: 0,
            error: StateError::SignerNotOpened { signer: id(2) }
        })
    );
    // Opening the signer of an empty state instead: the replay passes, but
    // its statement starts from another commitment than the chain's.
    let mut empty = State::default();
    for account in [ISSUER, 1, 7] {
        empty.set_balance(account, state.balance(account)).unwrap();
    }
    let forged = PartialState::open_with(&empty, &[ISSUER, 1, 7], &[id(2)]);
    let statement = check(PartialState::decode(&forged.encode()).unwrap()).unwrap();
    assert_ne!(
        statement.state_before,
        PolicyState::commit(&state, &[1; 32])
    );
}

#[test]
fn entry_sequence_numbers_strictly_increase() {
    // Catches `>=` for `>` (the same number twice is a replay), a counter
    // that starts at 0, and a rule that refuses gaps: admission is exact, so
    // after a rejected entry the signer's later ones carry higher numbers.
    let policy = ledger(LOG_A);
    let state = funded(&policy);
    let at = |seq| pay(LOG_A, 2, seq, 1, 7, 1);
    assert_eq!(
        run(&policy, state.clone(), &[at(0)]),
        Err((0, Violation::EntrySequence))
    );
    assert_eq!(
        run(&policy, state.clone(), &[at(1), at(1)]),
        Err((1, Violation::EntrySequence))
    );
    assert_eq!(
        run(&policy, state.clone(), &[at(2), at(1)]),
        Err((1, Violation::EntrySequence))
    );
    let after = run(&policy, state, &[at(2), at(5), at(6)]).unwrap();
    assert_eq!(after.seq(&id(2)), 6);
    assert_eq!(
        run(&policy, after.clone(), &[at(4)]),
        Err((0, Violation::EntrySequence))
    );
    // Signers count independently.
    assert_eq!(after.seq(&id(1)), 1);
}

#[test]
fn manifests_and_entries_share_one_increasing_counter() {
    // Catches a manifest counter separate from the entry counter (a manifest
    // could reuse a number an entry took) and a manifest rule that refuses
    // gaps. The signer's last entry took 3.
    let policy = ledger(LOG_A);
    let state = run(&policy, funded(&policy), &[pay(LOG_A, 2, 3, 1, 7, 1)]).unwrap();
    let body = [EntryBuilder::new(OriginId::of(LOG_A), 0, 1)
        .field(
            TAG_POSTINGS,
            encode_postings(&[
                Posting {
                    account: ISSUER,
                    side: Side::Debit,
                    amount: 1,
                },
                Posting {
                    account: 7,
                    side: Side::Credit,
                    amount: 1,
                },
            ]),
        )
        .build(&id(2), |_| [0; 64])];
    let commitments: Vec<_> = body.iter().map(|e| commit_entry(&NONCE, e)).collect();
    let group = |seq| {
        let mut leaves = vec![build_manifest(
            &policy.origin_id(),
            &policy.id(),
            &id(2),
            seq,
            9,
            &commitments,
            |m| key(2).sign(m).to_bytes(),
        )];
        leaves.extend(body.iter().cloned());
        leaves
    };
    for seq in [2, 3] {
        assert_eq!(
            run(&policy, state.clone(), &group(seq)),
            Err((0, Violation::ManifestSequence)),
            "seq {seq}"
        );
    }
    for seq in [4, 9] {
        let after = run(&policy, state.clone(), &group(seq)).unwrap();
        assert_eq!(after.seq(&id(2)), seq);
        // An entry then needs a number above the manifest's.
        assert_eq!(
            run(&policy, after.clone(), &[pay(LOG_A, 2, seq, 1, 7, 1)]),
            Err((0, Violation::EntrySequence))
        );
        assert!(run(&policy, after, &[pay(LOG_A, 2, seq + 1, 1, 7, 1)]).is_ok());
    }
}

#[test]
fn a_rejected_entry_does_not_use_its_sequence_number() {
    // Catches: bumping the sequence number before a later rule rejects the
    // same entry, or an undo that misses it. The overdraft's signature and
    // sequence number are valid; the next entry must reuse its number.
    let policy = ledger(LOG_A);
    let state = funded(&policy);
    let overdraft = pay(LOG_A, 2, 1, 1, 7, 101);
    let fits = pay(LOG_A, 2, 1, 1, 7, 100);
    assert_eq!(
        run(&policy, state.clone(), std::slice::from_ref(&overdraft)),
        Err((0, Violation::Overdraft { account: 1 }))
    );
    let mut checker = Checker::new(&policy.encode(), Window::ANY).unwrap();
    let mut admitted = state.clone();
    assert_eq!(
        checker.apply(&mut admitted, &overdraft),
        Err(Violation::Overdraft { account: 1 })
    );
    assert_eq!(admitted, state);
    assert_eq!(checker.apply(&mut admitted, &fits), Ok(()));
    assert_eq!(admitted.seq(&id(2)), 1);
    // apply_all rolls back a bump made by an earlier leaf of the submission.
    let mut all = state.clone();
    assert_eq!(
        checker.apply_all(&mut all, &[pay(LOG_A, 3, 1, 1, 8, 1), overdraft]),
        Err((1, Violation::Overdraft { account: 1 }))
    );
    assert_eq!(all, state);
}

#[test]
fn a_signers_sequence_splits_across_batches_at_every_point() {
    // Catches a sequence number kept per batch instead of in the state.
    let policy = ledger(LOG_A);
    let leaves: Vec<Vec<u8>> = (1..=6).map(|seq| pay(LOG_A, 2, seq, 1, 7, 1)).collect();
    let whole = run(&policy, funded(&policy), &leaves).unwrap();
    assert_eq!(whole.seq(&id(2)), 6);
    for cut in 0..=leaves.len() {
        let first = run(&policy, funded(&policy), &leaves[..cut]).unwrap();
        let second = run(&policy, first, &leaves[cut..]).unwrap();
        assert_eq!(second, whole, "cut at {cut}");
    }
}

#[test]
fn signed_messages_do_not_cross_logs() {
    // F3. Catches: an origin left out of the signed bytes or not compared
    // with the policy's. Both logs allowlist the same keys.
    let (a, b) = (ledger(LOG_A), ledger(LOG_B));
    let for_a = pay(LOG_A, 1, 1, ISSUER, 7, 5);
    assert!(run(&a, State::default(), std::slice::from_ref(&for_a)).is_ok());
    assert_eq!(
        run(&b, State::default(), &[for_a]),
        Err((0, Violation::OriginMismatch))
    );

    // A manifest and its body, signed for log A.
    let body: Vec<Vec<u8>> = (0..2)
        .map(|i| {
            EntryBuilder::new(OriginId::of(LOG_A), 0, i)
                .field(
                    TAG_POSTINGS,
                    encode_postings(&[
                        Posting {
                            account: ISSUER,
                            side: Side::Debit,
                            amount: 1,
                        },
                        Posting {
                            account: 7,
                            side: Side::Credit,
                            amount: 1,
                        },
                    ]),
                )
                .build(&id(2), |_| [0; 64])
        })
        .collect();
    let commitments: Vec<_> = body.iter().map(|e| commit_entry(&NONCE, e)).collect();
    let manifest_for = |policy: &Policy| {
        build_manifest(
            &OriginId::of(LOG_A),
            &policy.id(),
            &id(2),
            1,
            9,
            &commitments,
            |m| key(2).sign(m).to_bytes(),
        )
    };
    let mut in_a = vec![manifest_for(&a)];
    in_a.extend(body.iter().cloned());
    assert!(run(&a, State::default(), &in_a).is_ok());
    // Copied into B, even re-signed for B's policy ID, it still names log A.
    let mut in_b = vec![manifest_for(&b)];
    in_b.extend(body);
    assert_eq!(
        run(&b, State::default(), &in_b),
        Err((0, Violation::OriginMismatch))
    );
}

#[test]
fn version_1_envelopes_are_refused() {
    // Catches a decoder that still accepts "arbor/e1" or "arbor/m2", which
    // carry no origin or entry sequence number.
    let policy = ledger(LOG_A);
    let mut v1 = pay(LOG_A, 1, 1, ISSUER, 7, 5);
    v1[..8].copy_from_slice(b"arbor/e1");
    assert!(matches!(
        run(&policy, State::default(), &[v1]),
        Err((0, Violation::EntryMalformed(_)))
    ));
}

#[test]
fn a_full_state_refuses_new_signers_and_keeps_old_ones() {
    // Sequence records are never evicted, since dropping one would let its
    // signer's old messages replay. Catches: a limit off by one, a panic
    // instead of a violation, and refusing signers that already have a record.
    let policy = ledger(LOG_A);
    let mut state = State::default();
    for i in 0..STATE_SIGNERS_MAX - 2 {
        let mut signer = [0xEE; 32];
        signer[..4].copy_from_slice(&i.to_le_bytes());
        state.set_seq(&signer, 1).unwrap();
    }
    // Signer 1 is record STATE_SIGNERS_MAX - 1.
    let state = run(&policy, state, &[pay(LOG_A, 1, 1, ISSUER, 7, 5)]).unwrap();
    // Signer 2 is exactly STATE_SIGNERS_MAX.
    let state = run(&policy, state, &[pay(LOG_A, 2, 1, ISSUER, 7, 5)]).unwrap();
    // Signer 3 would be one past STATE_SIGNERS_MAX.
    assert_eq!(
        run(&policy, state.clone(), &[pay(LOG_A, 3, 1, ISSUER, 7, 5)]),
        Err((0, Violation::SignersTooMany))
    );
    // Signers with a record keep signing.
    assert!(run(&policy, state, &[pay(LOG_A, 1, 2, ISSUER, 7, 5)]).is_ok());
}
