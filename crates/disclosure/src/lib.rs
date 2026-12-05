#![cfg_attr(feature = "guest", no_std)]

//! Jolt guest program for private disclosures: zero-knowledge proofs of facts
//! about a committed Arbor log that reveal the fact and nothing else.
//!
//! An append proof says the log grew and every entry followed the policy. A
//! disclosure proof answers a question an auditor or regulator asks about the
//! same data, bound to something the append chain already proved:
//!
//! - **Balance** ([`BalanceClaim`]): "in the policy state committed to by `S`,
//!   account `A`'s balance is exactly `B`" or "is at least `B`". `S` is the
//!   `state_after` of a verified append statement, so the balance is the one
//!   the ledger rule computed at that checkpoint. The guest opens `S` with the
//!   private state encoding and salt.
//! - **Range** ([`RangeClaim`]): "of the leaves between checkpoints
//!   `(root_old, tree_size_old)` and `(root_new, tree_size_new)`, the ones the
//!   filter matches number `n` and their postings total `d` debits and `c`
//!   credits". The guest opens every leaf in the range and recomputes both
//!   roots, so no entry can be left out or invented. Event counts by kind,
//!   volume in a time window, an account's flows, and membership or
//!   non-membership of an entry ID are all range claims with different
//!   filters. Adjacent ranges combine with [`RangeClaim::concat`].
//!
//! The witness is a Jolt `PrivateInput` and hosts enable `jolt-sdk`'s `zk`
//! feature, exactly as for `arbor-guest`. This program is separate from the
//! append guest, so it has its own verifier key; `append_checked` is unchanged.

extern crate alloc;
// Registers the P-256 inlines on hosts; see Cargo.toml.
#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
extern crate jolt_inlines_blake3;
#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
extern crate jolt_inlines_p256;

#[cfg(not(feature = "guest"))]
mod guard;
mod query;
mod range;
mod statement;

use core::fmt;
use serde::{Deserialize, Serialize};

use arbor_core::{apply_append, AppendError, AppendWitness, EntriesNew, Hash};
use arbor_policy::{DecodeError, PartialState, PolicyState, State, PARTIAL_MAGIC};

#[cfg(not(feature = "guest"))]
pub use guard::{
    HistoryMismatch, QueryGuard, QueryLog, QueryRecord, QueryRefusal, GUARD_ATTEMPTS_MAX,
    REQUESTER_BYTES_MAX,
};
pub use query::{
    ClaimRefusal, QueryPolicy, QueryPolicyError, QUERY_POLICY_BYTES, QUERY_POLICY_MAGIC,
};
pub use statement::{
    BalanceBound, BalanceClaim, Claim, DisclosureProof, DisclosureStatement, FieldMatch, Filter,
    LedgerMatch, RangeClaim, Totals, DISCLOSURE_STATEMENT_VERSION, FILTER_VALUE_BYTES_MAX,
};

/// Bytes the private witness may occupy (postcard encoding): a range of about
/// 4,000 entries of 256 bytes, or a state of about 65,000 accounts.
pub const WITNESS_BYTES_MAX: u64 = 1 << 21;

/// Private input of a balance disclosure.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BalanceWitness {
    /// An `arbor_policy::PartialState` that opens `account`
    /// (`PartialState::open(&state, &[account]).encode()`, cost logarithmic in
    /// the number of accounts), or a canonical full `State` encoding.
    #[serde(with = "serde_bytes")]
    pub state: alloc::vec::Vec<u8>,
    /// The salt the state was committed under.
    pub salt: Hash,
    /// Public: the account and the bound to prove.
    pub account: u64,
    pub bound: BalanceBound,
}

/// Private input of a range disclosure: an append witness that rebuilds the
/// range (old frontier and every entry in it), and the public filter.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RangeWitness {
    /// Must carry no policy; the range is read, not re-policed.
    pub range: AppendWitness,
    pub filter: Filter,
}

/// The guest's private input. Built once per proof, so the unboxed range
/// variant costs nothing worth an indirection.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DisclosureWitness {
    Balance(BalanceWitness),
    Range(RangeWitness),
}

impl fmt::Debug for DisclosureWitness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DisclosureWitness::Balance(witness) => f
                .debug_struct("BalanceWitness")
                .field("state_len", &witness.state.len())
                .field("account", &witness.account)
                .finish(),
            DisclosureWitness::Range(witness) => f
                .debug_struct("RangeWitness")
                .field("range", &witness.range)
                .field("filter", &witness.filter)
                .finish(),
        }
    }
}

/// The guest's whole input: the query policy to enforce and the witness.
/// Build it with `QueryGuard::check`, which also enforces the budgets.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DisclosureInput {
    /// Canonical `QueryPolicy` encoding; its ID goes in the statement.
    #[serde(with = "serde_bytes")]
    pub query_policy: alloc::vec::Vec<u8>,
    pub witness: DisclosureWitness,
}

/// Why the guest refuses to prove a disclosure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisclosureError {
    /// The state bytes are not a canonical `arbor_policy::State`.
    StateMalformed(arbor_policy::DecodeError),
    /// The account's balance does not meet the bound.
    BoundNotMet,
    /// The range witness does not rebuild a tree.
    Range(AppendError),
    /// The range witness carries a policy.
    RangePolicyPresent,
    /// The filter's window is empty or its field value too long.
    FilterInvalid,
    /// The query policy bytes are not a canonical `QueryPolicy`.
    QueryPolicy(QueryPolicyError),
    /// The query policy forbids the claim.
    Refused(ClaimRefusal),
}

/// The guest's whole computation, also callable natively.
/// Computes the claim, then refuses it unless the query policy allows it.
pub fn disclose(input: &DisclosureInput) -> Result<DisclosureStatement, DisclosureError> {
    let policy = QueryPolicy::decode(&input.query_policy).map_err(DisclosureError::QueryPolicy)?;
    let claim = match &input.witness {
        DisclosureWitness::Balance(witness) => Claim::Balance(disclose_balance(witness)?),
        DisclosureWitness::Range(witness) => Claim::Range(disclose_range(witness)?),
    };
    policy
        .check_claim(&claim)
        .map_err(DisclosureError::Refused)?;
    assert!(policy.is_valid());
    Ok(DisclosureStatement {
        version: DISCLOSURE_STATEMENT_VERSION,
        query_policy_id: policy.id(),
        claim,
    })
}

/// Opens the state commitment and checks the bound. The commitment is
/// recomputed from the opened bytes, so the claim names the state the bytes
/// really are (barring a SHA-256 collision).
fn disclose_balance(witness: &BalanceWitness) -> Result<BalanceClaim, DisclosureError> {
    // A partial state opening the account costs a tree path; a full state
    // costs a hash per account.
    let (state_commitment, balance) = if witness.state.starts_with(&PARTIAL_MAGIC) {
        let state =
            PartialState::decode(&witness.state).map_err(DisclosureError::StateMalformed)?;
        let balance = PolicyState::balance(&state, witness.account)
            .map_err(|_| DisclosureError::StateMalformed(DecodeError::Invalid))?;
        (PolicyState::commit(&state, &witness.salt), balance)
    } else {
        let state = State::decode(&witness.state).map_err(DisclosureError::StateMalformed)?;
        (state.commit(&witness.salt), state.balance(witness.account))
    };
    if !witness.bound.holds(balance) {
        return Err(DisclosureError::BoundNotMet);
    }
    assert!(witness.bound.holds(balance));
    Ok(BalanceClaim {
        state: state_commitment.0,
        account: witness.account,
        bound: witness.bound,
    })
}

/// Rebuilds the range from its frontier and entries, so the claim's roots
/// bind every entry the filter read, then tallies the matches.
fn disclose_range(witness: &RangeWitness) -> Result<RangeClaim, DisclosureError> {
    if witness.range.policy.is_some() {
        return Err(DisclosureError::RangePolicyPresent);
    }
    if !witness.filter.is_valid() {
        return Err(DisclosureError::FilterInvalid);
    }
    let tree = apply_append(&witness.range).map_err(DisclosureError::Range)?;
    let totals = match &witness.range.entries_new {
        EntriesNew::Committed(entries) => range::tally(&witness.filter, entries),
        EntriesNew::Plain(leaves) => range::tally(&witness.filter, leaves),
    };
    assert!(tree.policy.is_none());
    assert!(
        totals.entries_matched + totals.entries_unreadable + totals.leaves_manifest
            <= tree.leaves_appended_count()
    );
    Ok(RangeClaim {
        root_old: tree.root_old,
        root_new: tree.root_new,
        tree_size_old: tree.tree_size_old,
        tree_size_new: tree.tree_size_new,
        leaf_mode: tree.leaf_mode,
        filter: witness.filter.clone(),
        totals,
    })
}

/// Prove that the disclosed claim holds for the private witness and that the
/// query policy allows it.
///
/// A witness that does not support its claim, or a claim the policy forbids, panics, and no valid proof
/// exists for a panicking run.
#[jolt::provable(
    max_input_size = 4096,
    max_output_size = 4096,
    max_untrusted_advice_size = 2097152,
    stack_size = 65536,
    heap_size = 8388608,
    max_trace_length = 16777216
)]
fn prove_disclosure(input: jolt::PrivateInput<DisclosureInput>) -> DisclosureStatement {
    match disclose(&input) {
        Ok(statement) => statement,
        // The panic message is not public, but keep it free of private data.
        Err(_) => panic!("invalid disclosure witness"),
    }
}

#[cfg(test)]
mod tests;
