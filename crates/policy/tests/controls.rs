//! Adversarial tests for the controls pack: the two-person rule, per-signer
//! limits, and the counterparty allowlist. Each test names the wrong
//! implementation it is built to catch.

use arbor_core::{commit_entry, CommittedEntry};
use arbor_policy::rules::controls::encode_onboarding;
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::{
    build_manifest, check_batch, ApprovalRule, Checker, CounterpartyRule, EntryBuilder, LedgerRule,
    LimitRule, ManifestRule, OriginId, Policy, Rejection, SignerKey, SignerRule, State, TimeRule,
    Violation, Window, STATE_ACCOUNTS_MAX,
};
use ed25519_dalek::{Signer, SigningKey};

const TAG_MEMO: u16 = 1;
const TAG_POSTINGS: u16 = 2;
const TAG_ONBOARDING: u16 = 3;
const TAG_APPROVAL: u16 = 9;
const ISSUER: u64 = 0;
const ORIGIN: &str = "example.com/controls";

fn origin() -> OriginId {
    OriginId::of(ORIGIN)
}
const THRESHOLD: u64 = 1_000;
const WINDOW: Window = Window {
    not_before: 0,
    not_after: 1_000_000,
};

/// Initiators 1 and 2, approvers 2 and 3, admin 4. Signer 2 holds both
/// roles, so segregation of duties has to be checked per entry.
fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn id(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
}

fn sorted(keys: &[u8]) -> Vec<[u8; 32]> {
    let mut ids: Vec<[u8; 32]> = keys.iter().map(|&seed| id(&key(seed))).collect();
    ids.sort();
    ids
}

fn base() -> Policy {
    Policy {
        signer: Some(SignerRule::new(
            (1..=4)
                .map(|seed| SignerKey::Ed25519(id(&key(seed))))
                .collect(),
        )),
        time: Some(TimeRule { strict: false }),
        ledger: Some(LedgerRule {
            postings_tag: TAG_POSTINGS,
            issuers: vec![ISSUER],
        }),
        ..Policy::new(ORIGIN)
    }
}

fn approval_policy() -> Policy {
    Policy {
        approval: Some(ApprovalRule {
            threshold: THRESHOLD,
            approval_tag: TAG_APPROVAL,
            approvers: sorted(&[2, 3]),
        }),
        ..base()
    }
}

fn limit_policy(entry_max: u64, period: u64, period_max: u64) -> Policy {
    Policy {
        limit: Some(LimitRule {
            entry_max,
            period,
            period_max,
        }),
        ..base()
    }
}

fn counterparty_policy() -> Policy {
    Policy {
        counterparty: Some(CounterpartyRule {
            onboarding_tag: TAG_ONBOARDING,
            admins: sorted(&[4]),
        }),
        ..base()
    }
}

fn posting(account: u64, side: Side, amount: u64) -> Posting {
    Posting {
        account,
        side,
        amount,
    }
}

/// Moves `amount` from `from` to `to`.
fn tx(timestamp: u64, from: u64, to: u64, amount: u64) -> EntryBuilder {
    postings(
        timestamp,
        &[
            posting(from, Side::Debit, amount),
            posting(to, Side::Credit, amount),
        ],
    )
}

fn postings(timestamp: u64, postings: &[Posting]) -> EntryBuilder {
    EntryBuilder::new(origin(), 1, timestamp)
        .field(TAG_MEMO, b"tx".to_vec())
        .field(TAG_POSTINGS, encode_postings(postings))
}

fn sign(signer: u8, builder: &EntryBuilder) -> Vec<u8> {
    let key = key(signer);
    builder.build(&id(&key), |message| key.sign(message).to_bytes())
}

/// `builder` initiated by `signer` and approved by `approver`.
fn approved(signer: u8, approver: u8, builder: EntryBuilder) -> Vec<u8> {
    let approver_key = key(approver);
    let builder = builder.approve(
        TAG_APPROVAL,
        &id(&key(signer)),
        &id(&approver_key),
        |message| approver_key.sign(message).to_bytes(),
    );
    sign(signer, &builder)
}

fn run(policy: &Policy, state: State, entries: &[Vec<u8>]) -> Result<State, (u32, Violation)> {
    match check_batch(&policy.encode(), state, &[1; 32], &[2; 32], WINDOW, entries) {
        Ok((_, state)) => Ok(state),
        Err(Rejection::Entry { index, violation }) => Err((index, violation)),
        Err(other) => panic!("unexpected rejection {other:?}"),
    }
}

fn first(policy: &Policy, entries: &[Vec<u8>]) -> Result<State, Violation> {
    run(policy, State::default(), entries).map_err(|(_, violation)| violation)
}

// ---- Two-person rule ------------------------------------------------------

#[test]
fn threshold_is_inclusive_and_needs_approval_one_above() {
    // Catches `>=` for `>` and a threshold read per posting instead of per
    // transaction.
    let policy = approval_policy();
    assert!(first(&policy, &[sign(1, &tx(1, ISSUER, 7, THRESHOLD))]).is_ok());
    assert_eq!(
        first(&policy, &[sign(1, &tx(1, ISSUER, 7, THRESHOLD + 1))]),
        Err(Violation::ApprovalMissing)
    );
    // Split across postings each below the threshold: the debits still sum above it.
    let split = postings(
        1,
        &[
            posting(ISSUER, Side::Debit, 600),
            posting(ISSUER, Side::Debit, 600),
            posting(7, Side::Credit, 1_200),
        ],
    );
    assert_eq!(
        first(&policy, &[sign(1, &split)]),
        Err(Violation::ApprovalMissing)
    );
    assert!(first(&policy, &[approved(1, 2, split)]).is_ok());
}

#[test]
fn approver_must_be_listed_and_not_the_initiator() {
    let policy = approval_policy();
    let big = || tx(1, ISSUER, 7, 5_000);
    assert!(first(&policy, &[approved(1, 2, big())]).is_ok());
    assert!(first(&policy, &[approved(1, 3, big())]).is_ok());
    // Signer 2 is an approver, but never of its own transaction.
    assert_eq!(
        first(&policy, &[approved(2, 2, big())]),
        Err(Violation::ApprovalSelf)
    );
    assert!(first(&policy, &[approved(2, 3, big())]).is_ok());
    // Signer 4 is allowlisted to sign entries, but not to approve.
    assert_eq!(
        first(&policy, &[approved(1, 4, big())]),
        Err(Violation::ApprovalNotAllowed)
    );
    // Signer 1 is not an approver at all.
    assert_eq!(
        first(&policy, &[approved(2, 1, big())]),
        Err(Violation::ApprovalNotAllowed)
    );
}

#[test]
fn approval_binds_the_whole_transaction() {
    // Catches an approval over the postings only, or over nothing: moving a
    // valid approval to another transaction must fail.
    let policy = approval_policy();
    let good = approved(1, 2, tx(1, ISSUER, 7, 5_000));
    assert!(first(&policy, std::slice::from_ref(&good)).is_ok());
    let value = good[good.len() - 64 - 96..good.len() - 64].to_vec();
    let with = |builder: EntryBuilder, value: Vec<u8>| builder.field(TAG_APPROVAL, value);
    // Another amount, another timestamp, another initiator.
    for (signer, builder) in [
        (1, tx(1, ISSUER, 7, 5_001)),
        (1, tx(2, ISSUER, 7, 5_000)),
        (3, tx(1, ISSUER, 7, 5_000)),
    ] {
        assert_eq!(
            first(&policy, &[sign(signer, &with(builder, value.clone()))]),
            Err(Violation::ApprovalSignatureInvalid)
        );
    }
    // A flipped signature bit.
    let mut flipped = value.clone();
    flipped[40] ^= 1;
    assert_eq!(
        first(&policy, &[sign(1, &with(tx(1, ISSUER, 7, 5_000), flipped))]),
        Err(Violation::ApprovalSignatureInvalid)
    );
    // The approver signing the entry message without the approval domain.
    let approver = key(2);
    let builder = tx(1, ISSUER, 7, 5_000);
    let plain = approver.sign(&builder.message(&id(&key(1)))).to_bytes();
    let mut value = id(&approver).to_vec();
    value.extend_from_slice(&plain);
    assert_eq!(
        first(&policy, &[sign(1, &with(builder, value))]),
        Err(Violation::ApprovalSignatureInvalid)
    );
}

#[test]
fn approvals_are_checked_even_below_the_threshold() {
    // Catches skipping verification when no approval is needed: an entry
    // must never carry an approval nobody checked.
    let policy = approval_policy();
    let mut value = id(&key(2)).to_vec();
    value.extend_from_slice(&[7; 64]);
    let builder = tx(1, ISSUER, 7, 10).field(TAG_APPROVAL, value);
    assert_eq!(
        first(&policy, &[sign(1, &builder)]),
        Err(Violation::ApprovalSignatureInvalid)
    );
}

#[test]
fn approval_must_be_the_last_field_and_96_bytes() {
    let policy = approval_policy();
    let short = tx(1, ISSUER, 7, 5_000).field(TAG_APPROVAL, vec![0; 95]);
    assert_eq!(
        first(&policy, &[sign(1, &short)]),
        Err(Violation::ApprovalMalformed)
    );
    // A field after the approval would be outside what the approver signed.
    let good = approved(1, 2, tx(1, ISSUER, 7, 5_000));
    let value = good[good.len() - 64 - 96..good.len() - 64].to_vec();
    let after = tx(1, ISSUER, 7, 5_000)
        .field(TAG_APPROVAL, value)
        .field(TAG_APPROVAL + 1, b"x".to_vec());
    assert_eq!(
        first(&policy, &[sign(1, &after)]),
        Err(Violation::ApprovalMalformed)
    );
}

#[test]
fn manifest_signer_is_the_initiator() {
    // Entries under a manifest carry no signature; the manifest signer
    // initiated them and cannot approve them.
    let policy = Policy {
        manifest: Some(ManifestRule { entries_max: 4 }),
        ..approval_policy()
    };
    let nonce = [9; 32];
    let manifest = |approver: u8| -> Vec<CommittedEntry> {
        let initiator = key(2);
        let approver_key = key(approver);
        // Covered: no sequence number or signature of its own.
        let body = tx(1, ISSUER, 7, 5_000)
            .with_seq(0)
            .approve(TAG_APPROVAL, &id(&initiator), &id(&approver_key), |m| {
                approver_key.sign(m).to_bytes()
            })
            .build(&id(&initiator), |_| [0; 64]);
        let leaf = build_manifest(
            &policy.origin_id(),
            &policy.id(),
            &id(&initiator),
            1,
            2,
            &[commit_entry(&nonce, &body)],
            |m| initiator.sign(m).to_bytes(),
        );
        [leaf, body]
            .into_iter()
            .map(|entry| CommittedEntry { nonce, entry })
            .collect()
    };
    let check = |leaves: &[CommittedEntry]| {
        check_batch(
            &policy.encode(),
            State::default(),
            &[1; 32],
            &[2; 32],
            WINDOW,
            leaves,
        )
        .map(|_| ())
    };
    assert_eq!(check(&manifest(3)), Ok(()));
    assert_eq!(
        check(&manifest(2)),
        Err(Rejection::Entry {
            index: 1,
            violation: Violation::ApprovalSelf
        })
    );
}

// ---- Per-signer limits ----------------------------------------------------

#[test]
fn per_entry_limit_is_inclusive() {
    let policy = limit_policy(500, 100, 10_000);
    assert!(first(&policy, &[sign(1, &tx(1, ISSUER, 7, 500))]).is_ok());
    assert_eq!(
        first(&policy, &[sign(1, &tx(1, ISSUER, 7, 501))]),
        Err(Violation::LimitPerEntry)
    );
}

#[test]
fn period_limit_sums_per_signer_and_resets_at_the_boundary() {
    // Period 100: timestamps 100..=199 share a period, 200 starts the next.
    let policy = limit_policy(600, 100, 1_000);
    let entry = |signer, seq, t, amount| sign(signer, &tx(t, ISSUER, 7, amount).with_seq(seq));
    // Exactly the period maximum.
    assert!(first(&policy, &[entry(1, 1, 100, 600), entry(1, 2, 199, 400)]).is_ok());
    // One over, at the last timestamp of the period (catches `period + 1` math).
    assert_eq!(
        run(
            &policy,
            State::default(),
            &[entry(1, 1, 100, 600), entry(1, 2, 199, 401)]
        ),
        Err((1, Violation::LimitPerPeriod))
    );
    // The next period starts fresh.
    assert!(first(&policy, &[entry(1, 1, 100, 600), entry(1, 2, 200, 600)]).is_ok());
    // Another signer has its own allowance (catches one shared counter).
    assert!(first(&policy, &[entry(1, 1, 100, 600), entry(2, 1, 150, 600)]).is_ok());
}

#[test]
fn spend_carries_across_batches_and_rejections_spend_nothing() {
    let policy = limit_policy(600, 100, 1_000);
    let entry = |seq, t, amount| sign(1, &tx(t, ISSUER, 7, amount).with_seq(seq));
    // Splitting a period across batches does not reset it.
    let state = run(&policy, State::default(), &[entry(1, 100, 600)]).unwrap();
    assert_eq!(
        run(&policy, state.clone(), &[entry(2, 120, 401)]),
        Err((0, Violation::LimitPerPeriod))
    );
    // A rejected transaction leaves the spend and the sequence number as they
    // were, so a smaller one fits under the same number.
    let mut checker = Checker::new(&policy.encode(), WINDOW).unwrap();
    let mut state = state;
    assert_eq!(
        checker.apply(&mut state, &entry(2, 120, 401)),
        Err(Violation::LimitPerPeriod)
    );
    assert_eq!(checker.apply(&mut state, &entry(2, 121, 400)), Ok(()));
    // apply_all undoes the spend of the leaves before the failing one.
    let mut fresh = State::default();
    assert_eq!(
        checker.apply_all(&mut fresh, &[entry(1, 100, 600), entry(2, 101, 500)]),
        Err((1, Violation::LimitPerPeriod))
    );
    assert_eq!(fresh, State::default());
}

#[test]
fn limits_count_the_transaction_total_without_wrapping() {
    // Debits of u64::MAX and 1 sum to 2^64, which a u64 sum wraps to 0. The
    // issuer's u64::MAX debit is cancelled by a credit, so its net is only -1.
    let policy = limit_policy(u64::MAX, 100, u64::MAX);
    let wide = postings(
        1,
        &[
            posting(ISSUER, Side::Debit, u64::MAX),
            posting(ISSUER, Side::Credit, u64::MAX),
            posting(ISSUER, Side::Debit, 1),
            posting(7, Side::Credit, 1),
        ],
    );
    assert_eq!(
        first(&policy, &[sign(1, &wide)]),
        Err(Violation::LimitPerEntry)
    );
}

// ---- Counterparty allowlist -----------------------------------------------

fn onboard(signer: u8, seq: u64, t: u64, changes: &[(u64, bool)]) -> Vec<u8> {
    sign(
        signer,
        &EntryBuilder::new(origin(), seq, t)
            .field(TAG_MEMO, b"kyc".to_vec())
            .field(TAG_ONBOARDING, encode_onboarding(changes)),
    )
}

#[test]
fn postings_need_onboarded_accounts_on_both_sides() {
    let policy = counterparty_policy();
    // Issuers are exempt; account 7 is not onboarded.
    assert_eq!(
        first(&policy, &[sign(1, &tx(1, ISSUER, 7, 5))]),
        Err(Violation::CounterpartyNotOnboarded { account: 7 })
    );
    let state = run(
        &policy,
        State::default(),
        &[
            onboard(4, 1, 1, &[(7, true)]),
            sign(1, &tx(2, ISSUER, 7, 5)),
        ],
    )
    .unwrap();
    // The debit side too: 7 pays 8, which is not onboarded.
    assert_eq!(
        run(
            &policy,
            state.clone(),
            &[sign(1, &tx(3, 7, 8, 5).with_seq(2))]
        ),
        Err((0, Violation::CounterpartyNotOnboarded { account: 8 }))
    );
    // Every posting is checked, whatever its position.
    let credit_first = postings(
        3,
        &[posting(9, Side::Credit, 5), posting(ISSUER, Side::Debit, 5)],
    );
    assert_eq!(
        run(
            &policy,
            state.clone(),
            &[sign(1, &credit_first.with_seq(2))]
        ),
        Err((0, Violation::CounterpartyNotOnboarded { account: 9 }))
    );
    // Offboarding 7 keeps its balance but blocks further postings.
    let state = run(&policy, state, &[onboard(4, 2, 4, &[(7, false)])]).unwrap();
    assert_eq!(state.balance(7), 5);
    assert!(!state.counterparty(7));
    assert_eq!(
        run(&policy, state, &[sign(1, &tx(5, ISSUER, 7, 1).with_seq(2))]),
        Err((0, Violation::CounterpartyNotOnboarded { account: 7 }))
    );
}

#[test]
fn only_admins_onboard_and_onboarding_moves_no_money() {
    let policy = counterparty_policy();
    assert_eq!(
        first(&policy, &[onboard(1, 1, 1, &[(7, true)])]),
        Err(Violation::OnboardingNotAdmin)
    );
    let both = EntryBuilder::new(origin(), 1, 1)
        .field(TAG_MEMO, b"kyc".to_vec())
        .field(TAG_ONBOARDING, encode_onboarding(&[(7, true)]))
        .field(
            TAG_POSTINGS,
            encode_postings(&[posting(ISSUER, Side::Debit, 5), posting(7, Side::Credit, 5)]),
        );
    assert_eq!(
        first(&policy, &[sign(4, &both)]),
        Err(Violation::OnboardingWithPostings)
    );
}

#[test]
fn onboarding_fields_have_one_encoding() {
    let policy = counterparty_policy();
    let raw = |value: Vec<u8>| {
        sign(
            4,
            &EntryBuilder::new(origin(), 1, 1)
                .field(TAG_MEMO, b"kyc".to_vec())
                .field(TAG_ONBOARDING, value),
        )
    };
    let change = |account: u64, flag: u8| {
        let mut out = account.to_le_bytes().to_vec();
        out.push(flag);
        out
    };
    let list = |changes: &[Vec<u8>]| {
        let mut out = vec![changes.len() as u8];
        for c in changes {
            out.extend_from_slice(c);
        }
        out
    };
    for bad in [
        vec![0],                             // no changes
        list(&[change(7, 2)]),               // flag not 0 or 1
        list(&[change(8, 1), change(7, 1)]), // unsorted
        list(&[change(7, 1), change(7, 0)]), // repeated
        {
            let mut v = list(&[change(7, 1)]);
            v.push(0);
            v
        }, // trailing byte
        list(&vec![change(1, 1); 17]),       // over ONBOARDING_ACCOUNTS_MAX
    ] {
        assert_eq!(
            first(&policy, &[raw(bad.clone())]),
            Err(Violation::OnboardingMalformed),
            "{bad:?}"
        );
    }
    let sixteen: Vec<Vec<u8>> = (1..=16).map(|a| change(a, 1)).collect();
    assert!(first(&policy, &[raw(list(&sixteen))]).is_ok());
}

#[test]
fn onboarded_accounts_are_leaves_and_rollback_restores_flags() {
    let policy = counterparty_policy();
    let mut checker = Checker::new(&policy.encode(), WINDOW).unwrap();
    let mut state = State::default();
    assert_eq!(
        checker.apply_all(
            &mut state,
            &[
                onboard(4, 1, 1, &[(7, true), (8, true)]),
                sign(1, &tx(2, ISSUER, 9, 1))
            ],
        ),
        Err((1, Violation::CounterpartyNotOnboarded { account: 9 }))
    );
    assert_eq!(state, State::default());
    checker
        .apply(&mut state, &onboard(4, 1, 1, &[(7, true), (8, true)]))
        .unwrap();
    // Two leaves with zero balances.
    assert_eq!(state.account_count(), 2);
    assert_eq!(state.counterparty_count(), 2);
    // Funding and draining 7 keeps it a leaf: it is still onboarded.
    checker
        .apply(&mut state, &sign(1, &tx(2, ISSUER, 7, 5)))
        .unwrap();
    checker
        .apply(&mut state, &sign(1, &tx(3, 7, ISSUER, 5).with_seq(2)))
        .unwrap();
    assert_eq!(state.balance(7), 0);
    assert_eq!(state.account_count(), 2);
}

#[test]
fn funding_an_onboarded_account_adds_no_leaf_at_the_account_cap() {
    // Catches counting a funded onboarded account as a new leaf: at exactly
    // STATE_ACCOUNTS_MAX leaves it would be refused as AccountsTooMany.
    let policy = counterparty_policy();
    let max = STATE_ACCOUNTS_MAX as u64;
    let mut state = State::default();
    state.set_balance(ISSUER, -(max as i64 - 3)).unwrap();
    for account in 100..100 + max - 3 {
        state.set_balance(account, 1).unwrap();
    }
    state.set_counterparty(7, true).unwrap();
    state.set_counterparty(8, true).unwrap();
    assert_eq!(state.account_count(), STATE_ACCOUNTS_MAX as usize);
    let state = run(&policy, state, &[sign(1, &tx(1, ISSUER, 7, 5))]).unwrap();
    assert_eq!(state.account_count(), STATE_ACCOUNTS_MAX as usize);
    // A fresh account would be a new leaf; onboarding it is refused.
    assert_eq!(
        run(&policy, state, &[onboard(4, 1, 2, &[(9, true)])]),
        Err((0, Violation::AccountsTooMany))
    );
}
