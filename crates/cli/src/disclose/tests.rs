//! One test per `verify-disclosure` failure mode. The links run on real
//! `arbor_verify` link functions; the zero-knowledge step is faked
//! (`crates/verify/tests/disclosure.rs` proves and verifies with Jolt, and
//! `scripts/demo.sh` runs the real thing end to end).

use arbor_core::{PolicyStatement, APPEND_STATEMENT_VERSION};
use arbor_disclosure::Totals;

use super::*;

const DISCLOSURE_KEY: Hash = [0xD1; 32];
const APPEND_KEY: Hash = [0xA1; 32];

struct FakeCheck;

impl DisclosureCheck for FakeCheck {
    fn key_id(&self) -> Hash {
        DISCLOSURE_KEY
    }
    fn verify(&self, proof: &DisclosureProof) -> Result<bool, String> {
        match proof.proof_bytes.as_slice() {
            b"bad" => Ok(false),
            b"malformed" => Err("cannot decode".into()),
            _ => Ok(true),
        }
    }
}

/// Three linked batches: sizes 0 -> 3 -> 4 -> 6, states 1 -> 2 -> 3 -> 4.
fn chain() -> Vec<AppendStatement> {
    let sizes = [0, 3, 4, 6];
    (0..3)
        .map(|i| AppendStatement {
            version: APPEND_STATEMENT_VERSION,
            root_old: [i as u8 + 1; 32],
            root_new: [i as u8 + 2; 32],
            tree_size_old: sizes[i],
            tree_size_new: sizes[i + 1],
            leaf_mode: LeafMode::Committed,
            policy: Some(PolicyStatement {
                policy_id: [9; 32],
                state_before: [0x10 + i as u8; 32],
                state_after: [0x11 + i as u8; 32],
                window_not_before: 0,
                window_not_after: 10,
                entry_count: (sizes[i + 1] - sizes[i]) as u32,
                manifest_count: 0,
                transition_count: 0,
                policy_id_after: [9; 32],
                transition_index: None,
                pending_policy_id: None,
                pending_effective_time: 0,
                entries_pending: 0,
            }),
        })
        .collect()
}

fn file(claim: Claim) -> DisclosureFile {
    DisclosureFile {
        statement: DisclosureStatement {
            version: DISCLOSURE_STATEMENT_VERSION,
            query_policy_id: arbor_disclosure::QueryPolicy::UNRESTRICTED.id(),
            claim,
        },
        disclosure_key_id: DISCLOSURE_KEY,
        append_key_id: APPEND_KEY,
        proof_bytes: b"proof".to_vec(),
    }
}

/// The balance after batch 2 (state 0x12).
fn balance() -> DisclosureFile {
    file(Claim::Balance(BalanceClaim {
        state: [0x12; 32],
        account: 1001,
        bound: BalanceBound::AtLeast(0),
    }))
}

/// Leaves [3, 6): batches 2 and 3.
fn range() -> DisclosureFile {
    file(Claim::Range(RangeClaim {
        root_old: [2; 32],
        root_new: [4; 32],
        tree_size_old: 3,
        tree_size_new: 6,
        leaf_mode: LeafMode::Committed,
        filter: Filter::ANY,
        totals: Totals::default(),
    }))
}

fn code(file: &DisclosureFile) -> &'static str {
    check_disclosure(file, &FakeCheck, &APPEND_KEY, None, &chain())
        .unwrap_err()
        .code()
}

fn range_claim(file: &mut DisclosureFile) -> &mut RangeClaim {
    match &mut file.statement.claim {
        Claim::Range(claim) => claim,
        Claim::Balance(_) => unreachable!(),
    }
}

#[test]
fn honest_disclosures_link_to_their_batches() {
    let chain = chain();
    assert_eq!(
        check_disclosure(&balance(), &FakeCheck, &APPEND_KEY, None, &chain),
        Ok(vec![1])
    );
    assert_eq!(
        check_disclosure(&range(), &FakeCheck, &APPEND_KEY, None, &chain),
        Ok(vec![1, 2])
    );
}

#[test]
fn every_failure_is_caught_by_its_check() {
    type Mutation = fn(&mut DisclosureFile);
    let cases: Vec<(&str, fn() -> DisclosureFile, Mutation)> = vec![
        ("disclosure_key_mismatch", balance, |f| {
            f.disclosure_key_id = [1; 32]
        }),
        ("disclosure_chain_key_mismatch", balance, |f| {
            f.append_key_id = [1; 32]
        }),
        ("disclosure_version", balance, |f| f.statement.version = 9),
        ("disclosure_proof_invalid", balance, |f| {
            f.proof_bytes = b"bad".to_vec()
        }),
        ("disclosure_proof_malformed", range, |f| {
            f.proof_bytes = b"malformed".to_vec()
        }),
        // A balance in a state no audited batch left (a made-up state).
        ("disclosure_not_linked", balance, |f| {
            f.statement.claim = Claim::Balance(BalanceClaim {
                state: [0x77; 32],
                account: 1001,
                bound: BalanceBound::AtLeast(0),
            })
        }),
        // A state_before is not a state the chain ended a batch in.
        ("disclosure_not_linked", balance, |f| {
            f.statement.claim = Claim::Balance(BalanceClaim {
                state: [0x10; 32],
                account: 1001,
                bound: BalanceBound::Exact(5),
            })
        }),
        // A range that starts mid-batch, or at an unaudited root.
        ("disclosure_not_linked", range, |f| {
            range_claim(f).tree_size_old = 2
        }),
        ("disclosure_not_linked", range, |f| {
            range_claim(f).root_old = [0xEE; 32]
        }),
        // A range that ends somewhere the chain did not, or leaves out the last batch.
        ("disclosure_not_linked", range, |f| {
            range_claim(f).root_new = [0xEE; 32]
        }),
        // Ends before it starts: batch 3's start, batch 2's end.
        ("disclosure_not_linked", range, |f| {
            let claim = range_claim(f);
            claim.tree_size_new = 4;
            claim.root_new = [3; 32];
            claim.root_old = [3; 32];
            claim.tree_size_old = 4;
        }),
        // A committed log read as plain: every count would be zero.
        ("disclosure_not_linked", range, |f| {
            range_claim(f).leaf_mode = LeafMode::Plain
        }),
    ];
    for (expected, base, mutate) in cases {
        let mut file = base();
        mutate(&mut file);
        assert_eq!(code(&file), expected, "{:?}", file.statement);
    }
}

#[test]
fn a_pinned_query_policy_rejects_any_other() {
    let file = balance();
    let published = file.statement.query_policy_id;
    let chain = chain();
    let check =
        |expected: &Hash| check_disclosure(&file, &FakeCheck, &APPEND_KEY, Some(expected), &chain);
    assert_eq!(check(&published), Ok(vec![1]));
    let other = [published[0] ^ 1; 32];
    assert_eq!(
        check(&other).unwrap_err().code(),
        "disclosure_query_policy_mismatch"
    );
}

#[test]
fn a_query_the_policy_forbids_is_refused_and_logged() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("queries.jsonl");
    let witness = || {
        DisclosureWitness::Balance(BalanceWitness {
            state: arbor_policy::State::default().encode(),
            salt: [0; 32],
            account: 1001,
            bound: BalanceBound::Exact(0),
        })
    };
    let no_exact = QueryPolicy {
        balance_exact: false,
        ..QueryPolicy::UNRESTRICTED
    };
    let refused = admit(
        witness(),
        no_exact,
        "regulator",
        Some(log.clone()),
        &chain(),
    )
    .unwrap_err();
    assert!(refused.contains("BalanceExactNotAllowed"), "{refused}");
    // The unrestricted policy allows the claim; it then fails only on the
    // link, because the fixture chain never left this state.
    // The unrestricted policy allows the claim; it then fails only on the
    // link, because the fixture chain never left this state. It needs its
    // own log: one log holds one policy's decisions.
    let log_open = dir.path().join("open.jsonl");
    let unlinked = admit(
        witness(),
        QueryPolicy::UNRESTRICTED,
        "regulator",
        Some(log_open.clone()),
        &chain(),
    )
    .unwrap_err();
    assert!(unlinked.contains("state"), "{unlinked}");
    let mixed = admit(
        witness(),
        QueryPolicy::UNRESTRICTED,
        "regulator",
        Some(log.clone()),
        &chain(),
    )
    .unwrap_err();
    assert!(mixed.contains("one log per query policy"), "{mixed}");
    let lines = |path: &std::path::Path| -> Vec<serde_json::Value> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    };
    let refusals = lines(&log);
    assert_eq!(refusals.len(), 1);
    assert_eq!(refusals[0]["query_policy_id"], hex(&no_exact.id()));
    // The record is the guard's own type, so later runs read it back exactly.
    let record: QueryRecord = serde_json::from_value(refusals[0]["record"].clone()).unwrap();
    assert_eq!(record.requester, "regulator");
    assert_eq!(record.account, Some(1001));
    assert_eq!(
        record.refusal,
        Some(QueryRefusal::Claim(
            arbor_disclosure::ClaimRefusal::BalanceExactNotAllowed
        ))
    );
    assert!(record.statement.is_none());
    let allowed = lines(&log_open);
    assert_eq!(allowed.len(), 1);
    assert!(allowed[0]["record"]["refusal"].is_null());
    assert!(!allowed[0]["record"]["statement"].is_null());
}

#[test]
fn query_budgets_span_runs_through_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("queries.jsonl");
    let balance = |account: u64| {
        DisclosureWitness::Balance(BalanceWitness {
            state: arbor_policy::State::default().encode(),
            salt: [0; 32],
            account,
            bound: BalanceBound::Exact(0),
        })
    };
    // Two queries per requester per day, one per account; exact balances
    // refused, and a refusal still spends the budget.
    let policy = QueryPolicy {
        balance_exact: false,
        requester_queries_max: 2,
        requester_window_ms: 86_400_000,
        account_queries_max: 1,
        ..QueryPolicy::UNRESTRICTED
    };
    let ask = |requester: &str, account: u64| {
        admit(
            balance(account),
            policy,
            requester,
            Some(log.clone()),
            &chain(),
        )
        .unwrap_err()
    };
    // Each call is a separate run: a fresh guard rebuilt from the log.
    assert!(ask("regulator", 1001).contains("BalanceExactNotAllowed"));
    assert!(ask("regulator", 1001).contains("AccountBudgetExhausted"));
    assert!(ask("regulator", 2002).contains("BalanceExactNotAllowed"));
    assert!(ask("regulator", 3003).contains("BudgetExhausted"));
    // Budgets are per requester.
    assert!(ask("auditor", 1001).contains("BalanceExactNotAllowed"));
    let text = std::fs::read_to_string(&log).unwrap();
    assert_eq!(text.lines().count(), 5);

    // Deleting a counted refusal makes a later uncounted one replay
    // differently, so the edit is caught.
    let edited: Vec<&str> = text.lines().skip(1).collect();
    std::fs::write(&log, edited.join("\n") + "\n").unwrap();
    let error = ask("regulator", 4004);
    assert!(error.contains("line 1 does not replay"), "{error}");
    assert!(error.contains("edited"), "{error}");
}
