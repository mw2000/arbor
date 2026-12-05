use super::*;
use alloc::vec;
use alloc::vec::Vec;
use arbor_core::{CommittedEntry, CompactRange, LeafMode};
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::{EntryBuilder, LedgerRule, OriginId, Policy, Window};

const ORIGIN: &str = "example.com/disclosure";

const POSTINGS_TAG: u16 = 7;

/// Runs the guest computation under the unrestricted query policy.
fn disclose_open(witness: &DisclosureWitness) -> Result<DisclosureStatement, DisclosureError> {
    disclose(&open_input(witness.clone()))
}

fn open_input(witness: DisclosureWitness) -> DisclosureInput {
    DisclosureInput {
        query_policy: QueryPolicy::UNRESTRICTED.encode(),
        witness,
    }
}
const KIND_TAG: u16 = 3;
const ISSUER: u64 = 1;

fn transfer(timestamp: u64, from: u64, to: u64, amount: u64, kind: &[u8]) -> Vec<u8> {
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
    EntryBuilder::new(OriginId::of(ORIGIN), 0, timestamp)
        .field(KIND_TAG, kind.to_vec())
        .field(POSTINGS_TAG, postings)
        .build(&[0xAB; 32], |_| [0; 64])
}

fn entries() -> Vec<Vec<u8>> {
    vec![
        transfer(100, ISSUER, 10, 500, b"mint"),
        transfer(110, 10, 11, 120, b"pay"),
        transfer(120, 10, 12, 30, b"pay"),
        transfer(130, 11, 12, 20, b"pay"),
    ]
}

fn committed(entries: &[Vec<u8>]) -> EntriesNew {
    EntriesNew::Committed(
        entries
            .iter()
            .enumerate()
            .map(|(i, entry)| CommittedEntry {
                nonce: [i as u8 + 1; 32],
                entry: entry.clone(),
            })
            .collect(),
    )
}

/// A range over `entries` appended to a log that already holds 3 leaves.
fn range_witness(entries: &[Vec<u8>], filter: Filter) -> DisclosureWitness {
    let mut compact = CompactRange::new();
    for i in 0..3u8 {
        compact.append(&[i; 32]);
    }
    DisclosureWitness::Range(RangeWitness {
        range: AppendWitness {
            frontier_old: compact.frontier().to_vec(),
            tree_size_old: 3,
            entries_new: committed(entries),
            policy: None,
        },
        filter,
    })
}

fn range_claim(witness: &DisclosureWitness) -> RangeClaim {
    match disclose_open(witness).unwrap().claim {
        Claim::Range(claim) => claim,
        Claim::Balance(_) => panic!("range claim expected"),
    }
}

fn ledger_filter(account: Option<u64>) -> Filter {
    Filter {
        ledger: Some(LedgerMatch {
            postings_tag: POSTINGS_TAG,
            account,
        }),
        ..Filter::ANY
    }
}

/// The policy state after the ledger rule ran over `entries()`.
fn ledger_state() -> (State, Hash, arbor_policy::StateCommitment) {
    let policy = Policy {
        ledger: Some(LedgerRule {
            postings_tag: POSTINGS_TAG,
            issuers: vec![ISSUER],
        }),
        ..Policy::new(ORIGIN)
    };
    let salt_after = [0x5A; 32];
    let (statement, state) = arbor_policy::check_batch(
        &policy.encode(),
        State::default(),
        &[0; 32],
        &salt_after,
        Window::ANY,
        &entries(),
    )
    .unwrap();
    (state, salt_after, statement.state_after)
}

fn balance_witness(account: u64, bound: BalanceBound) -> DisclosureWitness {
    let (state, salt, _) = ledger_state();
    DisclosureWitness::Balance(BalanceWitness {
        state: state.encode(),
        salt,
        account,
        bound,
    })
}

#[test]
fn balance_claim_names_the_state_the_append_chain_proved() {
    let (_, _, state_after) = ledger_state();
    // Account 10: +500 - 120 - 30 = 350.
    let statement = disclose_open(&balance_witness(10, BalanceBound::Exact(350))).unwrap();
    assert_eq!(statement.version, DISCLOSURE_STATEMENT_VERSION);
    let Claim::Balance(claim) = statement.claim else {
        panic!("balance claim expected")
    };
    assert_eq!(claim.state, state_after.0);
    assert_eq!(claim.account, 10);

    assert!(disclose_open(&balance_witness(10, BalanceBound::AtLeast(350))).is_ok());
    assert!(disclose_open(&balance_witness(10, BalanceBound::AtLeast(-5))).is_ok());
    // An account never touched has balance 0.
    assert!(disclose_open(&balance_witness(99, BalanceBound::Exact(0))).is_ok());
}

#[test]
fn balance_claim_refuses_a_false_bound() {
    for bound in [
        BalanceBound::Exact(349),
        BalanceBound::Exact(351),
        BalanceBound::AtLeast(351),
    ] {
        assert_eq!(
            disclose_open(&balance_witness(10, bound)),
            Err(DisclosureError::BoundNotMet)
        );
    }
}

#[test]
fn forged_state_opens_a_different_commitment() {
    let (state, salt, state_after) = ledger_state();
    let mut forged = state.clone();
    forged.set_balance(10, 1_000_000).unwrap();
    let witness = DisclosureWitness::Balance(BalanceWitness {
        state: forged.encode(),
        salt,
        account: 10,
        bound: BalanceBound::AtLeast(1_000_000),
    });
    let Claim::Balance(claim) = disclose_open(&witness).unwrap().claim else {
        panic!("balance claim expected")
    };
    // The prover can prove facts about a state it made up, but the claim then
    // names that state's commitment, which no append statement contains.
    assert_ne!(claim.state, state_after.0);

    // Same for the real state under another salt.
    let resalted = DisclosureWitness::Balance(BalanceWitness {
        state: state.encode(),
        salt: [0; 32],
        account: 10,
        bound: BalanceBound::Exact(350),
    });
    let Claim::Balance(claim) = disclose_open(&resalted).unwrap().claim else {
        panic!("balance claim expected")
    };
    assert_ne!(claim.state, state_after.0);
}

#[test]
fn partial_opening_proves_the_same_claim_and_cannot_be_forged() {
    let (state, salt, state_after) = ledger_state();
    let witness = |bytes: Vec<u8>, account: u64| {
        DisclosureWitness::Balance(BalanceWitness {
            state: bytes,
            salt,
            account,
            bound: BalanceBound::AtLeast(350),
        })
    };
    let opening = PartialState::open(&state, &[10]).encode();
    let full = disclose_open(&witness(state.encode(), 10)).unwrap();
    assert_eq!(disclose_open(&witness(opening.clone(), 10)).unwrap(), full);
    let Claim::Balance(claim) = full.claim else {
        panic!("balance claim expected")
    };
    assert_eq!(claim.state, state_after.0);

    // Account 10's balance edited in the opening, with the honest multiproof.
    // Offsets: magic 8, meta, opened_count 4, then { account 8, balance 8 }.
    let balance_at = 8 + state.encode_meta().len() + 4 + 8;
    let mut forged = opening.clone();
    forged[balance_at..balance_at + 8].copy_from_slice(&1_000_000i64.to_le_bytes());
    let Claim::Balance(claim) = disclose_open(&witness(forged, 10)).unwrap().claim else {
        panic!("balance claim expected")
    };
    assert_ne!(claim.state, state_after.0);

    // An opening that leaves the account out proves nothing about it.
    assert!(matches!(
        disclose_open(&witness(opening, 11)),
        Err(DisclosureError::StateMalformed(_))
    ));
}

#[test]
fn non_canonical_state_is_rejected() {
    let (state, salt, _) = ledger_state();
    let mut bytes = state.encode();
    bytes.push(0);
    let witness = DisclosureWitness::Balance(BalanceWitness {
        state: bytes,
        salt,
        account: 10,
        bound: BalanceBound::AtLeast(0),
    });
    assert!(matches!(
        disclose_open(&witness),
        Err(DisclosureError::StateMalformed(_))
    ));
}

#[test]
fn range_roots_match_the_append_of_the_same_entries() {
    let witness = range_witness(&entries(), Filter::ANY);
    let claim = range_claim(&witness);
    let DisclosureWitness::Range(inner) = &witness else {
        unreachable!()
    };
    let append = apply_append(&inner.range).unwrap();
    assert_eq!(claim.root_old, append.root_old);
    assert_eq!(claim.root_new, append.root_new);
    assert_eq!((claim.tree_size_old, claim.tree_size_new), (3, 7));
    assert_eq!(claim.leaf_mode, LeafMode::Committed);
    assert_eq!(claim.totals.entries_matched, 4);
    assert_eq!(claim.totals.entries_unreadable, 0);
}

#[test]
fn volume_and_count_totals_follow_the_filter() {
    // Every posting: 500 + 120 + 30 + 20 on each side.
    let all = range_claim(&range_witness(&entries(), ledger_filter(None))).totals;
    assert_eq!(all.entries_matched, 4);
    assert_eq!((all.debits, all.credits), (670, 670));

    // Account 10's flows: credited 500, debited 120 + 30; not in entry 3.
    let account = range_claim(&range_witness(&entries(), ledger_filter(Some(10)))).totals;
    assert_eq!(account.entries_matched, 3);
    assert_eq!((account.debits, account.credits), (150, 500));

    // Time window [110, 120] and kind "pay".
    let filter = Filter {
        time_not_before: 110,
        time_not_after: 120,
        field: Some(FieldMatch {
            tag: KIND_TAG,
            value: b"pay".to_vec(),
        }),
        ..ledger_filter(None)
    };
    let windowed = range_claim(&range_witness(&entries(), filter)).totals;
    assert_eq!(windowed.entries_matched, 2);
    assert_eq!((windowed.debits, windowed.credits), (150, 150));
}

#[test]
fn membership_and_non_membership_of_an_entry_id() {
    let mut log = entries();
    log.push(
        EntryBuilder::new(OriginId::of(ORIGIN), 0, 140)
            .field(KIND_TAG, b"id-42".to_vec())
            .build(&[0xAB; 32], |_| [0; 64]),
    );
    let by_id = |id: &[u8]| Filter {
        field: Some(FieldMatch {
            tag: KIND_TAG,
            value: id.to_vec(),
        }),
        ..Filter::ANY
    };
    let present = range_claim(&range_witness(&log, by_id(b"id-42"))).totals;
    assert_eq!(present.entries_matched, 1);
    let absent = range_claim(&range_witness(&log, by_id(b"id-43"))).totals;
    assert_eq!(absent.entries_matched, 0);
    // Non-membership is sound only with nothing unreadable in the range.
    assert_eq!(absent.entries_unreadable, 0);
}

#[test]
fn unreadable_entries_are_counted_not_skipped() {
    let mut log = entries();
    log.push(b"not an envelope".to_vec());
    let totals = range_claim(&range_witness(&log, Filter::ANY)).totals;
    assert_eq!(totals.entries_matched, 4);
    assert_eq!(totals.entries_unreadable, 1);
}

#[test]
fn hiding_an_entry_changes_root_new() {
    let full = range_claim(&range_witness(&entries(), ledger_filter(None)));
    let mut fewer = entries();
    fewer.remove(1);
    let partial = range_claim(&range_witness(&fewer, ledger_filter(None)));
    assert_eq!(partial.root_old, full.root_old);
    // The smaller total is only claimable against a root the log never had.
    assert_ne!(partial.root_new, full.root_new);
    assert_ne!(partial.totals, full.totals);
}

#[test]
fn adjacent_ranges_concatenate() {
    let log = entries();
    let whole = range_claim(&range_witness(&log, ledger_filter(None)));
    let first = range_claim(&range_witness(&log[..2], ledger_filter(None)));
    let DisclosureWitness::Range(first_witness) = range_witness(&log[..2], ledger_filter(None))
    else {
        unreachable!()
    };
    let mut compact = CompactRange::from_parts(first_witness.range.frontier_old.clone(), 3);
    for entry in committed(&log[..2]).log_leaves() {
        compact.append(&entry);
    }
    let EntriesNew::Committed(rest) = committed(&log) else {
        unreachable!()
    };
    let second = range_claim(&DisclosureWitness::Range(RangeWitness {
        range: AppendWitness {
            frontier_old: compact.frontier().to_vec(),
            tree_size_old: 5,
            entries_new: EntriesNew::Committed(rest[2..].to_vec()),
            policy: None,
        },
        filter: ledger_filter(None),
    }));
    assert_eq!(first.concat(&second), Some(whole.clone()));
    // Not adjacent, or a different filter: refused.
    assert_eq!(second.concat(&first), None);
    let mut other_filter = second.clone();
    other_filter.filter = Filter::ANY;
    assert_eq!(first.concat(&other_filter), None);
}

#[test]
fn invalid_range_inputs_are_rejected() {
    let filter = Filter {
        time_not_before: 5,
        time_not_after: 4,
        ..Filter::ANY
    };
    assert_eq!(
        disclose_open(&range_witness(&entries(), filter)),
        Err(DisclosureError::FilterInvalid)
    );
    let long = Filter {
        field: Some(FieldMatch {
            tag: 1,
            value: vec![0; FILTER_VALUE_BYTES_MAX + 1],
        }),
        ..Filter::ANY
    };
    assert_eq!(
        disclose_open(&range_witness(&entries(), long)),
        Err(DisclosureError::FilterInvalid)
    );
    let DisclosureWitness::Range(mut bad) = range_witness(&entries(), Filter::ANY) else {
        unreachable!()
    };
    bad.range.tree_size_old = 4;
    assert_eq!(
        disclose_open(&DisclosureWitness::Range(bad)),
        Err(DisclosureError::Range(AppendError::FrontierShape))
    );
}

#[test]
fn statement_carries_no_entry_bytes() {
    let log = entries();
    let statement = disclose_open(&range_witness(&log, ledger_filter(None))).unwrap();
    let encoded = jolt::postcard::to_stdvec(&statement).unwrap();
    for entry in &log {
        // Signature-free prefix is unique per entry: magic, timestamp, signer.
        let needle = &entry[..48];
        assert!(!encoded.windows(needle.len()).any(|w| w == needle));
    }
    for nonce in 1..=4u8 {
        let needle = [nonce; 32];
        assert!(!encoded.windows(32).any(|w| w == needle));
    }
}

#[test]
#[should_panic(expected = "invalid disclosure witness")]
fn false_claim_panics_in_guest_function() {
    prove_disclosure(jolt::PrivateInput::new(open_input(balance_witness(
        10,
        BalanceBound::AtLeast(351),
    ))));
}

#[test]
fn manifest_leaves_are_counted_apart_and_do_not_block_absence() {
    let mut log = entries();
    let mut manifest = arbor_policy::MANIFEST_MAGIC.to_vec();
    manifest.resize(186, 0);
    log.insert(0, manifest);
    let totals = range_claim(&range_witness(&log, Filter::ANY)).totals;
    assert_eq!(totals.entries_matched, 4);
    assert_eq!(totals.leaves_manifest, 1);
    // A manifest is not unreadable: absence claims stay sound with one.
    assert_eq!(totals.entries_unreadable, 0);
}

fn guarded() -> QueryGuard<Vec<QueryRecord>> {
    let policy = QueryPolicy {
        balance_exact: false,
        requester_queries_max: 3,
        requester_window_ms: 1_000,
        account_queries_max: 2,
        amounts_matched_min: 3,
        ..QueryPolicy::UNRESTRICTED
    };
    QueryGuard::new(policy, Vec::new())
}

#[test]
fn guard_allows_proves_and_binds_its_policy() {
    let mut guard = guarded();
    let input = guard
        .check(
            "regulator",
            balance_witness(10, BalanceBound::AtLeast(300)),
            0,
        )
        .unwrap();
    let statement = disclose(&input).unwrap();
    assert_eq!(statement.query_policy_id, guard.policy().id());
    assert_ne!(statement.query_policy_id, QueryPolicy::UNRESTRICTED.id());
    let record = &guard.log()[0];
    assert_eq!(record.statement.as_ref(), Some(&statement));
    assert_eq!(record.refusal, None);
}

#[test]
fn guard_budgets_count_refusals_and_reset_after_the_window() {
    let mut guard = guarded();
    let at_least = |bound| balance_witness(10, BalanceBound::AtLeast(bound));
    // A false bound is refused, but it still answered "below 400".
    assert!(matches!(
        guard.check("r", at_least(400), 0),
        Err(QueryRefusal::Witness(DisclosureError::BoundNotMet))
    ));
    assert!(guard.check("r", at_least(300), 1).is_ok());
    // Two queries on account 10 already: the third is refused.
    assert_eq!(
        guard.check("r", at_least(200), 2),
        Err(QueryRefusal::AccountBudgetExhausted)
    );
    // Another account still fits the requester's budget of 3.
    assert!(guard
        .check("r", balance_witness(11, BalanceBound::AtLeast(0)), 3)
        .is_ok());
    assert_eq!(
        guard.check("r", balance_witness(12, BalanceBound::AtLeast(0)), 4),
        Err(QueryRefusal::BudgetExhausted)
    );
    // Budgets are per requester.
    assert!(guard.check("other", at_least(300), 5).is_ok());
    // After the window, the requester starts over.
    assert!(guard.check("r", at_least(300), 1_002).is_ok());
    assert_eq!(
        guard.check("r", at_least(300), 1_001),
        Err(QueryRefusal::TimeNotMonotonic)
    );
    // Every decision was logged, refusals included.
    assert_eq!(guard.log().len(), 8);
    assert_eq!(
        guard.log().iter().filter(|r| r.refusal.is_some()).count(),
        4
    );
}

#[test]
fn guard_refuses_forbidden_claims_and_small_groups() {
    let mut guard = guarded();
    assert_eq!(
        guard.check("r", balance_witness(10, BalanceBound::Exact(350)), 0),
        Err(QueryRefusal::Claim(ClaimRefusal::BalanceExactNotAllowed))
    );
    // Account 11's postings appear in 2 entries, under the minimum of 3.
    assert_eq!(
        guard.check("r2", range_witness(&entries(), ledger_filter(Some(11))), 0),
        Err(QueryRefusal::Claim(ClaimRefusal::GroupTooSmall))
    );
    assert!(guard
        .check("r3", range_witness(&entries(), ledger_filter(Some(10))), 0)
        .is_ok());
    assert_eq!(
        guard.check("", balance_witness(10, BalanceBound::AtLeast(0)), 0),
        Err(QueryRefusal::RequesterInvalid)
    );
}

#[test]
#[should_panic(expected = "invalid disclosure witness")]
fn forbidden_claim_panics_in_guest_function() {
    // The guest enforces the claim rules itself, not only the guard.
    let input = DisclosureInput {
        query_policy: QueryPolicy {
            balance_exact: false,
            ..QueryPolicy::UNRESTRICTED
        }
        .encode(),
        witness: balance_witness(10, BalanceBound::Exact(350)),
    };
    prove_disclosure(jolt::PrivateInput::new(input));
}

#[test]
fn resumed_guard_keeps_budgets_across_runs() {
    let mut first = guarded();
    let at_least = |bound| balance_witness(10, BalanceBound::AtLeast(bound));
    assert!(first.check("r", at_least(400), 0).is_err());
    assert!(first.check("r", at_least(300), 1).is_ok());
    assert_eq!(
        first.check("r", at_least(200), 2),
        Err(QueryRefusal::AccountBudgetExhausted)
    );
    // The log survives a round trip through JSON with the crate's own types.
    let json = serde_json::to_string(first.log()).unwrap();
    let history: Vec<QueryRecord> = serde_json::from_str(&json).unwrap();
    assert_eq!(&history, first.log());

    let policy = *first.policy();
    let mut resumed = QueryGuard::resume(policy, history.clone(), Vec::new()).unwrap();
    assert!(resumed.log().is_empty());
    // Catches: resume counting only allowed queries; the refused AtLeast(400)
    // answered too, so account 10 is still exhausted.
    assert_eq!(
        resumed.check("r", at_least(100), 3),
        Err(QueryRefusal::AccountBudgetExhausted)
    );
    // Requester budget 3 minus 2 counted: one more on another account.
    assert!(resumed
        .check("r", balance_witness(11, BalanceBound::AtLeast(0)), 4)
        .is_ok());
    assert_eq!(
        resumed.check("r", balance_witness(12, BalanceBound::AtLeast(0)), 5),
        Err(QueryRefusal::BudgetExhausted)
    );
    // A clock that went backwards across runs is still refused.
    assert_eq!(
        resumed.check("other", at_least(0), 3),
        Err(QueryRefusal::TimeNotMonotonic)
    );

    // Edited histories do not resume.
    let mut dropped = history.clone();
    dropped.remove(0);
    // Without the refused first query, the third one fits the account
    // budget, but it was logged as refused.
    let mismatch = QueryGuard::resume(policy, dropped, Vec::new()).err();
    assert_eq!(mismatch.map(|m| m.index), Some(1));
    let mut reordered = history.clone();
    reordered.swap(0, 2);
    assert!(QueryGuard::resume(policy, reordered, Vec::new()).is_err());
    let other = QueryPolicy {
        account_queries_max: 1,
        ..policy
    };
    assert!(QueryGuard::resume(other, history, Vec::new()).is_err());
}
