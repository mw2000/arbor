//! Chain planning and checking, natively (no proving). Statements come from
//! `arbor_guest::append_checked`, the exact computation the guest proves.

use arbor_chain::{
    check_links, plan_chunks, ChainErrorKind, ChainHead, ChainRules, PlanError, PolicyCarry,
    PolicyRequirement,
};
use arbor_core::{AppendStatement, CommittedEntry, CompactRange, EntriesNew, LeafMode};
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::{
    EntryBuilder, LedgerRule, OriginId, Policy, Rejection, SignerKey, SignerRule, State, TimeRule,
    Violation, Window,
};
use ed25519_dalek::{Signer, SigningKey};

const TAG_POSTINGS: u16 = 1;
const ISSUER: u64 = 0;

fn policy(key: &SigningKey) -> Policy {
    Policy {
        signer: Some(SignerRule::new(vec![SignerKey::Ed25519(
            key.verifying_key().to_bytes(),
        )])),
        schema: None,
        time: Some(TimeRule { strict: true }),
        ledger: Some(LedgerRule {
            postings_tag: TAG_POSTINGS,
            issuers: vec![ISSUER],
        }),
        manifest: None,
        ..Policy::new(ORIGIN)
    }
}

/// Entry i moves 10 from the issuer to account 1, then even entries move 5 on to account 2,
/// so later entries depend on balances earlier chunks created.
fn entries(key: &SigningKey, count: u64) -> EntriesNew {
    committed(raw_entries(key, count))
}

fn committed(entries: Vec<Vec<u8>>) -> EntriesNew {
    EntriesNew::Committed(
        entries
            .into_iter()
            .enumerate()
            .map(|(i, entry)| CommittedEntry {
                nonce: [i as u8 + 1; 32],
                entry,
            })
            .collect(),
    )
}

const ORIGIN: &str = "example.com/chain";

/// Entries 0 through `count - 1` by `key`, its first `count` signed messages.
fn raw_entries(key: &SigningKey, count: u64) -> Vec<Vec<u8>> {
    (0..count).map(|i| raw_entry(key, i, i + 1)).collect()
}

/// Entry `i`, signed by `key` as its `seq`th message.
fn raw_entry(key: &SigningKey, i: u64, seq: u64) -> Vec<u8> {
    let (from, to) = if i.is_multiple_of(2) {
        (ISSUER, 1)
    } else {
        (1, 2)
    };
    let posting = |account, side| Posting {
        account,
        side,
        amount: 10,
    };
    EntryBuilder::new(OriginId::of(ORIGIN), seq, 100 + i)
        .field(
            TAG_POSTINGS,
            encode_postings(&[posting(from, Side::Debit), posting(to, Side::Credit)]),
        )
        .build(&key.verifying_key().to_bytes(), |m| key.sign(m).to_bytes())
}

const WINDOW: Window = Window {
    not_before: 0,
    not_after: 10_000,
};

fn carry(policy: &Policy) -> PolicyCarry {
    PolicyCarry {
        policy_bytes: policy.encode(),
        state: State::default(),
        salt: [0; 32],
        window: WINDOW,
    }
}

/// Salts 1, 2, 3, ... so tests are deterministic.
fn salts() -> impl FnMut() -> [u8; 32] {
    let mut next = 0u8;
    move || {
        next += 1;
        [next; 32]
    }
}

fn statements(plan: &arbor_chain::ChunkPlan) -> Vec<AppendStatement> {
    plan.witnesses
        .iter()
        .map(|w| guest::append_checked(w).expect("planned chunks pass"))
        .collect()
}

fn requirement(policy: &Policy) -> PolicyRequirement {
    PolicyRequirement {
        policy_id: policy.id(),
        window: WINDOW,
    }
}

fn rules(policy: Option<PolicyRequirement>) -> ChainRules {
    ChainRules {
        leaf_mode: LeafMode::Committed,
        policy,
    }
}

#[test]
fn chunked_chain_equals_one_batch() {
    let key = SigningKey::from_bytes(&[1; 32]);
    let policy = policy(&key);
    let entries = entries(&key, 10);

    let chunked = plan_chunks(
        &CompactRange::new(),
        Some(carry(&policy)),
        &entries,
        3,
        salts(),
    )
    .unwrap();
    assert_eq!(
        chunked.witnesses.len(),
        4,
        "10 entries in chunks of 3: 3, 3, 3, 1"
    );
    let chain = statements(&chunked);
    let head = check_links(
        &ChainHead::genesis(),
        &rules(Some(requirement(&policy))),
        &chain,
    )
    .unwrap();

    let whole = plan_chunks(
        &CompactRange::new(),
        Some(carry(&policy)),
        &entries,
        64,
        salts(),
    )
    .unwrap();
    let one = statements(&whole);
    assert_eq!(head.root, one[0].root_new);
    assert_eq!(head.tree_size, 10);
    let carry_after = chunked.policy_after.unwrap();
    assert_eq!(carry_after.state, whole.policy_after.unwrap().state);
    assert_eq!(
        head.policy_state,
        Some(carry_after.state.commit(&carry_after.salt).0)
    );
    assert_eq!(chunked.tree_after.root(), head.root);
}

#[test]
fn broken_sequences_are_rejected_at_the_right_index() {
    let key = SigningKey::from_bytes(&[1; 32]);
    let policy = policy(&key);
    let plan = plan_chunks(
        &CompactRange::new(),
        Some(carry(&policy)),
        &entries(&key, 8),
        2,
        salts(),
    )
    .unwrap();
    let chain = statements(&plan);
    let required = requirement(&policy);
    let required = rules(Some(required));
    let check = |s: &[AppendStatement]| check_links(&ChainHead::genesis(), &required, s);
    let error = |s: &[AppendStatement]| {
        let e = check(s).unwrap_err();
        (e.index, e.kind)
    };

    let mut swapped = chain.clone();
    swapped.swap(1, 2);
    assert_eq!(error(&swapped), (1, ChainErrorKind::RootNotLinked));
    let dropped = [chain[0], chain[2], chain[3]];
    assert_eq!(error(&dropped), (1, ChainErrorKind::RootNotLinked));
    let replayed = [chain[0], chain[1], chain[1]];
    assert_eq!(error(&replayed), (2, ChainErrorKind::RootNotLinked));
    assert_eq!(error(&[]), (0, ChainErrorKind::Length));
    // A forked history of the same size: chunk 1 proven from a forged frontier.
    let mut forked = plan.witnesses[1].clone();
    forked.frontier_old[0][0] ^= 1;
    let forked = [chain[0], guest::append_checked(&forked).unwrap()];
    assert_eq!(forked[1].tree_size_old, chain[0].tree_size_new);
    assert_eq!(error(&forked), (1, ChainErrorKind::RootNotLinked));
    // Starting anywhere but the trusted head.
    assert_eq!(error(&chain[1..]), (0, ChainErrorKind::RootNotLinked));
}

#[test]
fn forked_policy_state_is_rejected_even_when_roots_link() {
    // Catches: checking only roots. The operator proves chunk 2 from a state
    // it chose (here: the right balances under a different salt, which an
    // auditor cannot tell from fake balances).
    let key = SigningKey::from_bytes(&[1; 32]);
    let policy = policy(&key);
    let entries = entries(&key, 4);
    let plan = plan_chunks(
        &CompactRange::new(),
        Some(carry(&policy)),
        &entries,
        2,
        salts(),
    )
    .unwrap();
    let mut forked = plan.witnesses.clone();
    forked[1].policy.as_mut().unwrap().salt_before = [99; 32];
    let chain: Vec<AppendStatement> = forked
        .iter()
        .map(|w| guest::append_checked(w).unwrap())
        .collect();
    assert_eq!(chain[1].root_old, chain[0].root_new);
    let error = check_links(
        &ChainHead::genesis(),
        &rules(Some(requirement(&policy))),
        &chain,
    )
    .unwrap_err();
    assert_eq!(
        (error.index, error.kind),
        (1, ChainErrorKind::StateNotLinked)
    );
}

#[test]
fn policy_window_and_presence_are_enforced() {
    let key = SigningKey::from_bytes(&[1; 32]);
    let policy = policy(&key);
    let plan = plan_chunks(
        &CompactRange::new(),
        Some(carry(&policy)),
        &entries(&key, 2),
        2,
        salts(),
    )
    .unwrap();
    let chain = statements(&plan);
    let head = ChainHead::genesis();

    // A different expected policy.
    let mut other = policy.clone();
    other.time = Some(TimeRule { strict: false });
    let e = check_links(&head, &rules(Some(requirement(&other))), &chain).unwrap_err();
    assert_eq!(e.kind, ChainErrorKind::PolicyMismatch);

    // The proof's window [0, 10000] is wider than the auditor accepts, by one on each side.
    for window in [
        Window {
            not_before: 1,
            not_after: 10_000,
        },
        Window {
            not_before: 0,
            not_after: 9_999,
        },
    ] {
        let required = PolicyRequirement {
            policy_id: policy.id(),
            window,
        };
        let e = check_links(&head, &rules(Some(required)), &chain).unwrap_err();
        assert_eq!(e.kind, ChainErrorKind::WindowOutside);
    }

    // A statement with no policy, under a requirement.
    let unpoliced = plan_chunks(&CompactRange::new(), None, &entries(&key, 2), 2, salts()).unwrap();
    let e = check_links(
        &head,
        &rules(Some(requirement(&policy))),
        &statements(&unpoliced),
    )
    .unwrap_err();
    assert_eq!(e.kind, ChainErrorKind::PolicyMissing);
    // ...which is fine when no policy is required.
    assert!(check_links(&head, &rules(None), &statements(&unpoliced)).is_ok());

    // Plain leaves are readable by anyone: a private log rejects them even
    // when they carry a valid policy statement.
    let plain_entries = EntriesNew::Plain(raw_entries(&key, 2));
    let plain = plan_chunks(
        &CompactRange::new(),
        Some(carry(&policy)),
        &plain_entries,
        2,
        salts(),
    )
    .unwrap();
    let e = check_links(
        &head,
        &rules(Some(requirement(&policy))),
        &statements(&plain),
    )
    .unwrap_err();
    assert_eq!(e.kind, ChainErrorKind::LeafModeMismatch);

    // A claimed entry count that does not match the appended leaves.
    let mut miscounted = chain.clone();
    miscounted[0].policy.as_mut().unwrap().entry_count += 1;
    let e = check_links(&head, &rules(Some(requirement(&policy))), &miscounted).unwrap_err();
    assert_eq!(e.kind, ChainErrorKind::EntryCount);

    // More manifests than leaves: at the limit it links, one more does not.
    let mut manifests = chain.clone();
    let checked = manifests[0].policy.as_mut().unwrap();
    checked.manifest_count = checked.entry_count;
    assert!(check_links(&head, &rules(Some(requirement(&policy))), &manifests).is_ok());
    manifests[0].policy.as_mut().unwrap().manifest_count += 1;
    let e = check_links(&head, &rules(Some(requirement(&policy))), &manifests).unwrap_err();
    assert_eq!(e.kind, ChainErrorKind::EntryCount);
    // Manifests and transitions together fill the batch at most: an
    // independent check of each against entry_count would accept this.
    let mut governed = chain.clone();
    let checked = governed[0].policy.as_mut().unwrap();
    checked.manifest_count = checked.entry_count - 1;
    checked.transition_count = 1;
    assert!(check_links(&head, &rules(Some(requirement(&policy))), &governed).is_ok());
    governed[0].policy.as_mut().unwrap().transition_count = 2;
    let e = check_links(&head, &rules(Some(requirement(&policy))), &governed).unwrap_err();
    assert_eq!(e.kind, ChainErrorKind::EntryCount);
}

#[test]
fn plan_reports_violations_by_batch_index_across_chunk_boundaries() {
    // Catches: resetting the time or ledger state at each chunk. Entry 4 (in
    // chunk 2) repeats entry 3's timestamp, which only a carried state sees.
    let key = SigningKey::from_bytes(&[1; 32]);
    let policy = policy(&key);
    let mut raw = raw_entries(&key, 6);
    raw[4] = EntryBuilder::new(OriginId::of(ORIGIN), 5, 103)
        .field(
            TAG_POSTINGS,
            encode_postings(&[
                Posting {
                    account: ISSUER,
                    side: Side::Debit,
                    amount: 1,
                },
                Posting {
                    account: 3,
                    side: Side::Credit,
                    amount: 1,
                },
            ]),
        )
        .build(&key.verifying_key().to_bytes(), |m| key.sign(m).to_bytes());
    let entries = committed(raw);
    let result = plan_chunks(
        &CompactRange::new(),
        Some(carry(&policy)),
        &entries,
        4,
        salts(),
    );
    assert!(matches!(
        result,
        Err(PlanError::Policy {
            index: 4,
            rejection: Rejection::Entry {
                index: 0,
                violation: Violation::TimestampNotMonotonic
            }
        })
    ));
    assert!(matches!(
        plan_chunks(&CompactRange::new(), None, &entries, 0, salts()),
        Err(PlanError::ChunkSize)
    ));
}

#[test]
fn policy_switches_only_at_a_proven_transition() {
    // Catches: a chain accepting a new policy_id without a transition leaf,
    // a planner that keeps checking under the old policy after a switch, and
    // a history that reports the switch at the wrong leaf.
    use arbor_chain::policy_changes;
    use arbor_policy::transition::build_transition;
    use arbor_policy::GovernanceRule;

    let keys = [1u8, 2].map(|s| SigningKey::from_bytes(&[s; 32]));
    let admin = SigningKey::from_bytes(&[9; 32]);
    let governed = |signers: &[&SigningKey]| Policy {
        signer: Some(SignerRule::new(
            signers
                .iter()
                .map(|k| SignerKey::Ed25519(k.verifying_key().to_bytes()))
                .collect(),
        )),
        governance: Some(GovernanceRule {
            admins: vec![SignerKey::Ed25519(admin.verifying_key().to_bytes())],
            quorum: 1,
            delay: 1_000,
        }),
        ..policy(&keys[0])
    };
    let old = governed(&[&keys[0], &keys[1]]);
    let new = governed(&[&keys[0]]);

    // Entries 100..=102 by key 1, the revocation at 103, then 104..=105 by key 0.
    let mut raw = raw_entries(&keys[1], 3);
    raw.push(build_transition(
        &old.origin_id(),
        103,
        &old.id(),
        &new.encode(),
        103,
        |m| vec![(admin.verifying_key().to_bytes(), admin.sign(m).to_bytes())],
    ));
    // Key 0's first two signed messages.
    raw.extend((4..6).map(|i| raw_entry(&keys[0], i, i - 3)));
    let plan = plan_chunks(
        &CompactRange::new(),
        Some(carry(&old)),
        &committed(raw.clone()),
        5,
        salts(),
    )
    .unwrap();
    // Cut after the transition: 4 leaves, then 2.
    let sizes: Vec<usize> = plan.witnesses.iter().map(|w| w.entries_new.len()).collect();
    assert_eq!(sizes, [4, 2]);
    assert_eq!(
        plan.policy_after.as_ref().unwrap().policy_bytes,
        new.encode()
    );
    let chain = statements(&plan);
    let first = chain[0].policy.unwrap();
    assert_eq!(
        (first.policy_id, first.policy_id_after),
        (old.id().0, new.id().0)
    );
    assert_eq!(first.transition_index, Some(3));
    assert_eq!(chain[1].policy.unwrap().policy_id, new.id().0);

    let required = rules(Some(requirement(&old)));
    let head = check_links(&ChainHead::genesis(), &required, &chain).unwrap();
    assert_eq!(head.policy_id, Some(new.id().0));
    let changes = policy_changes(&chain);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].leaf_index, 3);
    assert_eq!((changes[0].from, changes[0].to), (old.id().0, new.id().0));

    // Key 1 is refused after the revocation, at its batch-wide index.
    let mut late = raw.clone();
    late[4] = raw_entries(&keys[1], 5).remove(4);
    let error = plan_chunks(
        &CompactRange::new(),
        Some(carry(&old)),
        &committed(late),
        5,
        salts(),
    )
    .err()
    .unwrap();
    assert_eq!(
        error,
        PlanError::Policy {
            index: 4,
            rejection: Rejection::Entry {
                index: 0,
                violation: Violation::SignerNotAllowed
            }
        }
    );

    // A switch claimed without a transition leaf.
    let mut forged = chain.clone();
    forged[0].policy.as_mut().unwrap().transition_index = None;
    let e = check_links(&ChainHead::genesis(), &required, &forged).unwrap_err();
    assert_eq!((e.index, e.kind), (0, ChainErrorKind::PolicyTransition));
    // A transition index outside the batch.
    let mut outside = chain.clone();
    outside[0].policy.as_mut().unwrap().transition_index = Some(4);
    let e = check_links(&ChainHead::genesis(), &required, &outside).unwrap_err();
    assert_eq!(e.kind, ChainErrorKind::PolicyTransition);
    // The next proof still claiming the old policy.
    let mut stale = chain.clone();
    stale[1].policy.as_mut().unwrap().policy_id = old.id().0;
    let e = check_links(&ChainHead::genesis(), &required, &stale).unwrap_err();
    assert_eq!((e.index, e.kind), (1, ChainErrorKind::PolicyMismatch));
}
