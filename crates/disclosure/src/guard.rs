//! The operator-side query guard: runs before proving, enforces the budgets a
//! single proof cannot, and logs every decision.
//!
//! Every query that reaches evaluation counts against the budgets, refused
//! ones included: a refused `AtLeast` query tells the requester the balance
//! is below the bound, so refusals are answers too. For the same reason the
//! operator should tell requesters only "refused", never the
//! [`QueryRefusal`], which stays in the log.

use std::collections::VecDeque;
use std::string::{String, ToString};
use std::vec::Vec;

use crate::query::{ClaimRefusal, QueryPolicy};
use crate::{disclose, DisclosureError, DisclosureInput, DisclosureStatement, DisclosureWitness};

/// Most attempts the guard remembers across all requesters within one
/// window. When full, new queries are refused until old ones expire.
pub const GUARD_ATTEMPTS_MAX: usize = 1 << 16;
/// Longest requester identifier, in bytes.
pub const REQUESTER_BYTES_MAX: usize = 256;

/// Why the guard refuses a query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryRefusal {
    /// The requester ID is empty or longer than `REQUESTER_BYTES_MAX`.
    RequesterInvalid,
    /// `GUARD_ATTEMPTS_MAX` attempts are already in the window.
    GuardFull,
    /// `time_ms` is before an earlier attempt's; budgets need a clock that
    /// does not go back.
    TimeNotMonotonic,
    /// The requester used `requester_queries_max` queries in the window.
    BudgetExhausted,
    /// The requester used `account_queries_max` queries on this account.
    AccountBudgetExhausted,
    /// The query policy forbids the claim (also enforced in the guest).
    Claim(ClaimRefusal),
    /// The witness does not support the claim, or is malformed.
    Witness(DisclosureError),
}

/// One logged decision. Holds only public data: the requester, the time,
/// the account asked about, and the statement that would be proven.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryRecord {
    pub time_ms: u64,
    pub requester: String,
    /// The account a balance claim or an account filter names.
    pub account: Option<u64>,
    /// Set when the query was allowed.
    pub statement: Option<DisclosureStatement>,
    /// Set when the query was refused.
    pub refusal: Option<QueryRefusal>,
}

/// Where the guard writes its decisions. Persist them durably: they are the
/// evidence that the declared budgets were respected.
pub trait QueryLog {
    fn record(&mut self, record: &QueryRecord);
}

impl QueryLog for Vec<QueryRecord> {
    fn record(&mut self, record: &QueryRecord) {
        self.push(record.clone());
    }
}

struct Attempt {
    time_ms: u64,
    requester: String,
    account: Option<u64>,
}

/// Checks queries against a [`QueryPolicy`] before anything is proven.
pub struct QueryGuard<L: QueryLog> {
    policy: QueryPolicy,
    policy_bytes: Vec<u8>,
    /// Attempts inside the window, oldest first.
    attempts: VecDeque<Attempt>,
    log: L,
}

impl<L: QueryLog> QueryGuard<L> {
    pub fn new(policy: QueryPolicy, log: L) -> Self {
        assert!(policy.is_valid());
        let policy_bytes = policy.encode();
        Self {
            policy,
            policy_bytes,
            attempts: VecDeque::new(),
            log,
        }
    }

    pub fn policy(&self) -> &QueryPolicy {
        &self.policy
    }

    pub fn log(&self) -> &L {
        &self.log
    }

    /// Decide on one query at `time_ms` and log the decision. On success
    /// returns the guest input, bound to this guard's policy, ready to prove.
    pub fn check(
        &mut self,
        requester: &str,
        witness: DisclosureWitness,
        time_ms: u64,
    ) -> Result<DisclosureInput, QueryRefusal> {
        let account = account_of(&witness);
        let result = self.evaluate(requester, witness, time_ms, account);
        let record = QueryRecord {
            time_ms,
            requester: requester.to_string(),
            account,
            statement: result.as_ref().ok().map(|(_, s)| s.clone()),
            refusal: result.as_ref().err().copied(),
        };
        assert!(record.statement.is_some() != record.refusal.is_some());
        self.log.record(&record);
        result.map(|(input, _)| input)
    }

    fn evaluate(
        &mut self,
        requester: &str,
        witness: DisclosureWitness,
        time_ms: u64,
        account: Option<u64>,
    ) -> Result<(DisclosureInput, DisclosureStatement), QueryRefusal> {
        if requester.is_empty() || requester.len() > REQUESTER_BYTES_MAX {
            return Err(QueryRefusal::RequesterInvalid);
        }
        if self
            .attempts
            .back()
            .is_some_and(|last| last.time_ms > time_ms)
        {
            return Err(QueryRefusal::TimeNotMonotonic);
        }
        self.expire(time_ms);
        if self.attempts.len() >= GUARD_ATTEMPTS_MAX {
            return Err(QueryRefusal::GuardFull);
        }
        let (requester_count, account_count) = self.counts(requester, account);
        if requester_count >= u64::from(self.policy.requester_queries_max) {
            return Err(QueryRefusal::BudgetExhausted);
        }
        if account.is_some() && account_count >= u64::from(self.policy.account_queries_max) {
            return Err(QueryRefusal::AccountBudgetExhausted);
        }
        // Counts from here on, whatever the outcome.
        self.attempts.push_back(Attempt {
            time_ms,
            requester: requester.to_string(),
            account,
        });
        assert!(self.attempts.len() <= GUARD_ATTEMPTS_MAX);

        let input = DisclosureInput {
            query_policy: self.policy_bytes.clone(),
            witness,
        };
        match disclose(&input) {
            Ok(statement) => Ok((input, statement)),
            Err(DisclosureError::Refused(refusal)) => Err(QueryRefusal::Claim(refusal)),
            Err(error) => Err(QueryRefusal::Witness(error)),
        }
    }

    /// Drops attempts older than the window. Bounded by the queue length.
    fn expire(&mut self, time_ms: u64) {
        // Before a whole window has passed, nothing has expired.
        let Some(cutoff) = time_ms.checked_sub(self.policy.requester_window_ms) else {
            return;
        };
        while self.attempts.front().is_some_and(|a| a.time_ms <= cutoff) {
            self.attempts.pop_front();
        }
        assert!(self.attempts.iter().all(|a| a.time_ms > cutoff));
    }

    /// The requester's attempts in the window, and those about `account`.
    fn counts(&self, requester: &str, account: Option<u64>) -> (u64, u64) {
        let mine = self.attempts.iter().filter(|a| a.requester == requester);
        let (mut total, mut on_account) = (0u64, 0u64);
        for attempt in mine {
            total += 1;
            if account.is_some() && attempt.account == account {
                on_account += 1;
            }
        }
        assert!(on_account <= total);
        (total, on_account)
    }
}

/// The account a query singles out: a balance claim's account, or a range
/// filter on one account's postings.
fn account_of(witness: &DisclosureWitness) -> Option<u64> {
    match witness {
        DisclosureWitness::Balance(balance) => Some(balance.account),
        DisclosureWitness::Range(range) => range.filter.ledger.and_then(|ledger| ledger.account),
    }
}
