//! Adversarial tests for signed policy transitions. Each test names the wrong
//! implementation it is built to catch.

use arbor_core::{commit_entry, CommittedEntry};
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::transition::{build_transition, AdminSignature};
use arbor_policy::{
    build_manifest, check_batch, Checker, EntryBuilder, GovernanceRule, LedgerRule, LimitRule,
    ManifestRule, OriginId, PendingPolicy, Policy, Rejection, SignerKey, SignerRule, State,
    Statement, TimeRule, Violation, Window,
};
use ed25519_dalek::{Signer, SigningKey};

const TAG_POSTINGS: u16 = 2;
const ISSUER: u64 = 0;
const DELAY: u64 = 100;
const WINDOW: Window = Window {
    not_before: 0,
    not_after: 1_000_000,
};
const NONCE: [u8; 32] = [6; 32];
const ORIGIN: &str = "example.com/transitions";

/// Entry signers 1 and 2; governance admins 10, 11, 12.
fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn id(seed: u8) -> [u8; 32] {
    key(seed).verifying_key().to_bytes()
}

fn policy(signers: &[u8], period_max: u64, delay: u64) -> Policy {
    Policy {
        signer: Some(SignerRule::new(
            signers.iter().map(|&s| SignerKey::Ed25519(id(s))).collect(),
        )),
        time: Some(TimeRule { strict: true }),
        ledger: Some(LedgerRule {
            postings_tag: TAG_POSTINGS,
            issuers: vec![ISSUER],
        }),
        manifest: Some(ManifestRule { entries_max: 4 }),
        limit: Some(LimitRule {
            entry_max: period_max,
            period: 1_000_000,
            period_max,
        }),
        governance: Some(GovernanceRule {
            admins: {
                let mut admins: Vec<SignerKey> = [10, 11, 12]
                    .iter()
                    .map(|&s| SignerKey::Ed25519(id(s)))
                    .collect();
                admins.sort_by_key(SignerKey::id);
                admins
            },
            quorum: 2,
            delay,
        }),
        ..Policy::new(ORIGIN)
    }
}

/// The policy in force at genesis: signers 1 and 2, limit 1,000.
fn base() -> Policy {
    policy(&[1, 2], 1_000, DELAY)
}

/// `signer`'s first signed message.
fn tx(signer: u8, t: u64, amount: u64) -> Vec<u8> {
    tx_seq(signer, 1, t, amount)
}

fn tx_seq(signer: u8, seq: u64, t: u64, amount: u64) -> Vec<u8> {
    let postings = encode_postings(&[
        Posting {
            account: ISSUER,
            side: Side::Debit,
            amount,
        },
        Posting {
            account: 7,
            side: Side::Credit,
            amount,
        },
    ]);
    let key = key(signer);
    EntryBuilder::new(OriginId::of(ORIGIN), seq, t)
        .field(TAG_POSTINGS, postings)
        .build(&id(signer), |m| key.sign(m).to_bytes())
}

fn signatures(admins: &[u8]) -> impl FnOnce(&[u8]) -> Vec<AdminSignature> + '_ {
    move |message| {
        admins
            .iter()
            .map(|&a| (id(a), key(a).sign(message).to_bytes()))
            .collect()
    }
}

/// A transition from `old` to `new` at `t`, effective at `effective`, signed by `admins`.
fn transition(t: u64, old: &Policy, new: &Policy, effective: u64, admins: &[u8]) -> Vec<u8> {
    build_transition(
        &old.origin_id(),
        t,
        &old.id(),
        &new.encode(),
        effective,
        signatures(admins),
    )
}

fn run(policy: &Policy, state: State, leaves: &[Vec<u8>]) -> Result<(Statement, State), Rejection> {
    let opened: Vec<CommittedEntry> = leaves
        .iter()
        .map(|entry| CommittedEntry {
            nonce: NONCE,
            entry: entry.clone(),
        })
        .collect();
    check_batch(&policy.encode(), state, &[1; 32], &[2; 32], WINDOW, &opened)
}

fn violation(policy: &Policy, leaves: &[Vec<u8>]) -> (u32, Violation) {
    match run(policy, State::default(), leaves) {
        Err(Rejection::Entry { index, violation }) => (index, violation),
        other => panic!("expected a violation, got {other:?}"),
    }
}

#[test]
fn revocation_takes_effect_at_its_leaf() {
    // Catches: switching after the batch instead of at the leaf, or applying
    // the new policy to the transition's own predecessors.
    let old = base();
    let new = policy(&[1], 1_000, DELAY);
    let revoke = transition(3, &old, &new, 3, &[10, 11]);
    // Signer 2 is fine before the revocation...
    let (statement, state) = run(
        &old,
        State::default(),
        &[tx(2, 1, 5), revoke.clone(), tx(1, 4, 5)],
    )
    .unwrap();
    assert_eq!(statement.policy_id, old.id());
    assert_eq!(statement.policy_id_after, new.id());
    assert_eq!(statement.transition_index, Some(1));
    assert_eq!(statement.pending, None);
    // The state carries over: both transactions credited account 7.
    assert_eq!(state.balance(7), 10);
    // ...and refused at the very next leaf.
    assert_eq!(
        violation(&old, &[tx(2, 1, 5), revoke, tx(2, 4, 5)]),
        (2, Violation::SignerNotAllowed)
    );
}

#[test]
fn quorum_counts_distinct_admins_with_valid_signatures() {
    let old = base();
    let new = policy(&[1], 1_000, DELAY);
    assert_eq!(
        violation(&old, &[transition(3, &old, &new, 3, &[10])]),
        (0, Violation::TransitionQuorum)
    );
    // An entry signer is not an admin, even with a valid signature.
    assert_eq!(
        violation(&old, &[transition(3, &old, &new, 3, &[1, 10])]),
        (0, Violation::TransitionSignerNotAdmin)
    );
    // The same admin twice does not make two (and is not canonical).
    let twice = build_transition(&old.origin_id(), 3, &old.id(), &new.encode(), 3, |m| {
        let s = (id(10), key(10).sign(m).to_bytes());
        vec![s, s]
    });
    assert!(matches!(
        violation(&old, &[twice]).1,
        Violation::TransitionMalformed(_)
    ));
    // A flipped signature bit.
    let mut flipped = transition(3, &old, &new, 3, &[10, 11]);
    let n = flipped.len();
    flipped[n - 10] ^= 1;
    assert_eq!(
        violation(&old, &[flipped]),
        (0, Violation::TransitionSignatureInvalid)
    );
    // Signatures for one policy moved onto another.
    let other = policy(&[2], 1_000, DELAY);
    let good = transition(3, &old, &new, 3, &[10, 11]);
    let mut moved = transition(3, &old, &other, 3, &[]);
    moved.pop(); // sig_count 0
    moved.extend_from_slice(&good[good.len() - 1 - 2 * 96..]);
    assert_eq!(
        violation(&old, &[moved]),
        (0, Violation::TransitionSignatureInvalid)
    );
}

#[test]
fn loosening_needs_the_delay_exactly() {
    // Catches `>` for `>=` at the delay boundary, and an immediate loosening.
    let old = base();
    let raised = policy(&[1, 2], 5_000, DELAY);
    assert_eq!(
        violation(&old, &[transition(3, &old, &raised, 3, &[10, 11])]),
        (0, Violation::TransitionTooEarly)
    );
    assert_eq!(
        violation(
            &old,
            &[transition(3, &old, &raised, 3 + DELAY - 1, &[10, 11])]
        ),
        (0, Violation::TransitionTooEarly)
    );
    let announce = transition(3, &old, &raised, 3 + DELAY, &[10, 11]);
    let (statement, state) = run(&old, State::default(), &[announce]).unwrap();
    // Announced, not in force: the old limit still holds and auditors see it.
    assert_eq!(statement.policy_id_after, old.id());
    assert_eq!(statement.transition_index, None);
    let pending = PendingPolicy {
        policy_id: raised.id().0,
        effective_time: 3 + DELAY,
    };
    assert_eq!(statement.pending, Some(pending));
    assert_eq!(state.pending, Some(pending));
    assert_eq!(
        run(&old, state.clone(), &[tx(1, 4, 2_000)]).unwrap_err(),
        Rejection::Entry {
            index: 0,
            violation: Violation::LimitPerEntry
        }
    );

    // Activation: anyone, no signatures, at or after the effective time.
    let activate = |t| transition(t, &old, &raised, 3 + DELAY, &[]);
    assert_eq!(
        run(&old, state.clone(), &[activate(3 + DELAY - 1)]).unwrap_err(),
        Rejection::Entry {
            index: 0,
            violation: Violation::TransitionTooEarly
        }
    );
    let (statement, after) = run(
        &old,
        state.clone(),
        &[activate(3 + DELAY), tx(1, 200, 2_000)],
    )
    .unwrap();
    assert_eq!(statement.policy_id_after, raised.id());
    assert_eq!(statement.transition_index, Some(0));
    assert_eq!(statement.pending, None);
    assert_eq!(after.pending, None);
    // An activation naming another policy or time is refused.
    let other = policy(&[1, 2], 9_000, DELAY);
    assert_eq!(
        run(
            &old,
            state.clone(),
            &[transition(200, &old, &other, 3 + DELAY, &[])]
        )
        .unwrap_err(),
        Rejection::Entry {
            index: 0,
            violation: Violation::TransitionNotPending
        }
    );
    assert_eq!(
        run(
            &old,
            state,
            &[transition(200, &old, &raised, 4 + DELAY, &[])]
        )
        .unwrap_err(),
        Rejection::Entry {
            index: 0,
            violation: Violation::TransitionNotPending
        }
    );
    // Nothing announced, nothing to activate.
    assert_eq!(
        violation(&old, &[transition(200, &old, &raised, 3 + DELAY, &[])]),
        (0, Violation::TransitionNotPending)
    );
}

#[test]
fn a_huge_delay_cannot_wrap_to_now() {
    let old = policy(&[1, 2], 1_000, u64::MAX);
    let raised = policy(&[1, 2], 5_000, u64::MAX);
    // time + delay wraps to 2 in u64; effective_time 5 would pass a wrapping check.
    assert_eq!(
        violation(&old, &[transition(3, &old, &raised, 5, &[10, 11])]),
        (0, Violation::TransitionTooEarly)
    );
    assert_eq!(
        violation(&old, &[transition(3, &old, &raised, u64::MAX, &[10, 11])]),
        (0, Violation::TransitionTooEarly)
    );
}

#[test]
fn revocation_cancels_an_announced_loosening() {
    // A compromised quorum announces a loosening; the honest quorum revokes.
    // The announcement must not survive the switch.
    let old = base();
    let raised = policy(&[1, 2], 5_000, DELAY);
    let revoked = policy(&[1], 1_000, DELAY);
    let (_, state) = run(
        &old,
        State::default(),
        &[
            transition(3, &old, &raised, 3 + DELAY, &[10, 11]),
            transition(4, &old, &revoked, 4, &[11, 12]),
        ],
    )
    .unwrap();
    assert_eq!(state.pending, None);
    assert_eq!(
        run(
            &revoked,
            state,
            &[transition(200, &revoked, &raised, 3 + DELAY, &[])]
        )
        .unwrap_err(),
        Rejection::Entry {
            index: 0,
            violation: Violation::TransitionNotPending
        }
    );
}

#[test]
fn transitions_bind_their_old_policy_bytes_and_time() {
    let old = base();
    let new = policy(&[1], 1_000, DELAY);
    let other = policy(&[2], 1_000, DELAY);
    // Starting from a policy not in force.
    assert_eq!(
        violation(&old, &[transition(3, &other, &new, 3, &[10, 11])]),
        (0, Violation::TransitionPolicyMismatch)
    );
    // policy_id_new that is not the hash of the carried bytes, signed anyway.
    let mut forged = build_transition(&old.origin_id(), 3, &old.id(), &new.encode(), 3, |_| vec![]);
    forged.pop();
    // policy_id_new sits after magic, origin, time, and policy_id_old.
    forged[80..112].copy_from_slice(&other.id().0);
    let mut signed = forged.clone();
    let sigs = signatures(&[10, 11])(&forged);
    signed.push(2);
    let mut sigs = sigs;
    sigs.sort_by_key(|(i, _)| *i);
    for (i, s) in sigs {
        signed.extend_from_slice(&i);
        signed.extend_from_slice(&s);
    }
    assert_eq!(
        violation(&old, &[signed]),
        (0, Violation::TransitionPolicyInvalid)
    );
    // Outside the window, and not after the last timestamp (replay).
    let late = Window {
        not_before: 10,
        not_after: 20,
    };
    let leaf = transition(3, &old, &new, 3, &[10, 11]);
    let opened = [CommittedEntry {
        nonce: NONCE,
        entry: leaf,
    }];
    assert_eq!(
        check_batch(
            &old.encode(),
            State::default(),
            &[1; 32],
            &[2; 32],
            late,
            &opened
        )
        .unwrap_err(),
        Rejection::Entry {
            index: 0,
            violation: Violation::TransitionTimeOutsideWindow
        }
    );
    let raised = policy(&[1, 2], 5_000, DELAY);
    let announce = transition(3, &old, &raised, 3 + DELAY, &[10, 11]);
    assert_eq!(
        violation(&old, &[announce.clone(), announce]),
        (1, Violation::TransitionNotAfterLast)
    );
    assert_eq!(
        violation(
            &old,
            &[tx(1, 3, 5), transition(3, &old, &new, 3, &[10, 11])]
        ),
        (1, Violation::TransitionNotAfterLast)
    );
}

#[test]
fn no_transition_inside_an_open_manifest() {
    let old = base();
    let new = policy(&[1], 1_000, DELAY);
    let body: Vec<Vec<u8>> = (0..2)
        .map(|i| {
            let postings = encode_postings(&[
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
            ]);
            EntryBuilder::new(OriginId::of(ORIGIN), 0, 1 + i)
                .field(TAG_POSTINGS, postings)
                .build(&id(2), |_| [0; 64])
        })
        .collect();
    let commitments: Vec<_> = body.iter().map(|e| commit_entry(&NONCE, e)).collect();
    let manifest = build_manifest(
        &old.origin_id(),
        &old.id(),
        &id(2),
        1,
        2,
        &commitments,
        |m| key(2).sign(m).to_bytes(),
    );
    let leaves = vec![
        manifest,
        body[0].clone(),
        transition(3, &old, &new, 3, &[10, 11]),
        body[1].clone(),
    ];
    assert_eq!(
        violation(&old, &leaves),
        (2, Violation::TransitionManifestOpen)
    );
}

#[test]
fn transitions_stay_in_their_log_and_keep_its_origin() {
    // Catches: accepting a transition the same admins signed for another
    // log, and a transition that moves the log to another origin, which
    // would let entries signed for that origin in.
    let old = base();
    let new = policy(&[1], 1_000, DELAY);
    let foreign = build_transition(
        &OriginId::of("example.com/other"),
        3,
        &old.id(),
        &new.encode(),
        3,
        signatures(&[10, 11]),
    );
    assert_eq!(violation(&old, &[foreign]), (0, Violation::OriginMismatch));
    let moved = Policy {
        origin: "example.com/other".into(),
        ..new
    };
    assert_eq!(
        violation(&old, &[transition(3, &old, &moved, 3, &[10, 11])]),
        (0, Violation::TransitionOriginChanged)
    );
}

#[test]
fn policies_without_governance_never_change() {
    let mut old = base();
    old.governance = None;
    let new = policy(&[1], 1_000, DELAY);
    let leaf = build_transition(
        &old.origin_id(),
        3,
        &old.id(),
        &new.encode(),
        3,
        signatures(&[10, 11]),
    );
    assert!(matches!(
        violation(&old, &[leaf]).1,
        Violation::EntryMalformed(_)
    ));
}

#[test]
fn one_switch_per_batch_and_batches_compose_across_it() {
    // Two revocations: signers 1, 2, 3, then 1, 2, then 1.
    let old = policy(&[1, 2, 3], 1_000, DELAY);
    let mid = policy(&[1, 2], 1_000, DELAY);
    let last = policy(&[1], 1_000, DELAY);
    let leaves = vec![
        tx(2, 1, 5),
        transition(2, &old, &mid, 2, &[10, 11]),
        tx(1, 3, 5),
        transition(4, &mid, &last, 4, &[11, 12]),
        // Signer 1's second message, signed under one policy and appended
        // under the next: envelopes name the log, not the policy.
        tx_seq(1, 2, 5, 5),
    ];
    assert_eq!(
        run(&old, State::default(), &leaves).unwrap_err(),
        Rejection::TransitionsTooMany { index: 3 }
    );
    // Cut after each switch, each batch under the previous policy_id_after.
    let (one, state) = run(&old, State::default(), &leaves[..2]).unwrap();
    assert_eq!(one.policy_id_after, mid.id());
    let (two, state) = run(&mid, state, &leaves[2..4]).unwrap();
    assert_eq!((two.policy_id, two.policy_id_after), (mid.id(), last.id()));
    let (three, state) = run(&last, state, &leaves[4..]).unwrap();
    assert_eq!(three.policy_id_after, last.id());
    assert_eq!(state.balance(7), 15);
    // Checking batch 2 under the policy batch 1 replaced fails at the next switch.
    let (_, after_one) = run(&old, State::default(), &leaves[..2]).unwrap();
    assert_eq!(
        run(&old, after_one, &leaves[2..4]).unwrap_err(),
        Rejection::Entry {
            index: 1,
            violation: Violation::TransitionPolicyMismatch
        }
    );
}

#[test]
fn apply_all_restores_the_policy_on_rollback() {
    // Catches undoing the state but leaving the Checker on the new policy.
    let old = base();
    let new = policy(&[1], 1_000, DELAY);
    let mut checker = Checker::new(&old.encode(), WINDOW).unwrap();
    let mut state = State::default();
    let leaves = [
        transition(3, &old, &new, 3, &[10, 11]),
        tx(1, 4, 5_000), // over the limit: fails, rolls the switch back
    ];
    let opened: Vec<CommittedEntry> = leaves
        .iter()
        .map(|e| CommittedEntry {
            nonce: NONCE,
            entry: e.clone(),
        })
        .collect();
    assert_eq!(
        checker.apply_all(&mut state, &opened),
        Err((1, Violation::LimitPerEntry))
    );
    assert_eq!(state, State::default());
    assert_eq!(checker.policy_id(), old.id());
    // Signer 2 is still allowed: the revocation was undone.
    assert_eq!(checker.apply(&mut state, &tx(2, 5, 5)), Ok(()));
}

#[test]
fn every_governance_leaf_is_counted_including_announcements() {
    // Catches: counting only switches (an announcement has no transition_index,
    // so the count is the only public trace of it), counting a governance leaf
    // as an entry, or counting a rejected-and-rolled-back leaf.
    let old = base();
    let raised = policy(&[1, 2], 5_000, DELAY);
    let revoked = policy(&[1], 1_000, DELAY);
    let announce = transition(3, &old, &raised, 3 + DELAY, &[10, 11]);

    // Entries only: nothing counted.
    let (plain, _) = run(&old, State::default(), &[tx(1, 1, 5), tx(2, 2, 5)]).unwrap();
    assert_eq!((plain.entry_count, plain.transition_count), (2, 0));

    // An announcement between entries: counted, though nothing switched.
    let (one, state) = run(
        &old,
        State::default(),
        &[tx(1, 1, 5), announce.clone(), tx(2, 4, 5)],
    )
    .unwrap();
    assert_eq!(one.transition_index, None);
    assert_eq!((one.entry_count, one.transition_count), (3, 1));
    assert!(one.pending.is_some());

    // An announcement then a revocation in one batch: two governance leaves,
    // one switch, at the second.
    let revoke = transition(5, &old, &revoked, 5, &[11, 12]);
    let (two, _) = run(&old, State::default(), &[announce, tx(1, 4, 5), revoke]).unwrap();
    assert_eq!(two.transition_index, Some(2));
    assert_eq!((two.entry_count, two.transition_count), (3, 2));

    // The unsigned activation of the pending change counts too.
    let activate = transition(3 + DELAY, &old, &raised, 3 + DELAY, &[]);
    // Signer 1 used sequence number 1 in the first batch.
    let (three, _) = run(&old, state, &[activate, tx_seq(1, 2, 4 + DELAY, 5)]).unwrap();
    assert_eq!(three.transition_index, Some(0));
    assert_eq!((three.entry_count, three.transition_count), (2, 1));
    for statement in [plain, one, two, three] {
        assert!(statement.manifest_count + statement.transition_count <= statement.entry_count);
    }
}
