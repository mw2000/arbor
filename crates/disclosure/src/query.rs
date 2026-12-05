//! Disclosure query policy: the guardrails an operator declares for which
//! questions it answers.
//!
//! Aggregates can single out individuals: a total over one entry is that
//! entry's amount, and repeated `AtLeast` queries binary-search a balance. A
//! [`QueryPolicy`] limits this in two layers:
//!
//! - **Proven, in the guest** ([`QueryPolicy::check_claim`]): which claim
//!   kinds and filters are allowed, and the minimum number of entries behind
//!   any disclosed amount. The guest refuses to prove a claim the policy
//!   forbids and puts the policy's ID in the public statement, so an auditor
//!   knows these rules held for every disclosure carrying that ID.
//! - **Declared, enforced by the operator** (`QueryGuard`): per-requester and
//!   per-account query budgets. They need history across proofs, which no
//!   single proof sees, so the proof binds their values (they are part of the
//!   encoding the ID hashes) but cannot show they were respected. The
//!   operator's query log is the evidence for those.
//!
//! - **Range alignment, in the guest**: with `range_epoch_leaves = E`, a
//!   range claim must start and end at tree sizes that are multiples of E;
//!   with `time_bucket = B`, its time filter must cover whole buckets
//!   `[kB, mB - 1]`. Two allowed ranges then differ by whole epochs and
//!   buckets, never by one hand-picked entry, which bounds what differencing
//!   aggregates reveals.
//!
//! Layout, all integers little-endian, 45 bytes:
//!
//! ```text
//! magic                  8 bytes  "arbor/q2" ("arbor/q1", 29 bytes, had no alignment)
//! claims                 u8       bit 0 balance exact, 1 balance at-least, 2 range counts,
//!                                 3 range amounts, 4 account filter, 5 signer filter
//! amounts_matched_min    u32      >= 1
//! requester_queries_max  u32      >= 1
//! requester_window_ms    u64      >= 1
//! account_queries_max    u32      >= 1
//! range_epoch_leaves     u64      0 = any tree size
//! time_bucket            u64      0 = any time window
//! ```

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use arbor_policy::{sha256, Hash};

use crate::statement::{BalanceBound, Claim, RangeClaim};

/// First bytes of every query policy encoding.
pub const QUERY_POLICY_MAGIC: [u8; 8] = *b"arbor/q2";
/// Bytes of a query policy encoding.
pub const QUERY_POLICY_BYTES: usize = 8 + 1 + 4 + 4 + 8 + 4 + 8 + 8;
const QUERY_POLICY_ID_DOMAIN: &[u8] = b"arbor/query-policy/v1";

const CLAIM_BALANCE_EXACT: u8 = 1 << 0;
const CLAIM_BALANCE_AT_LEAST: u8 = 1 << 1;
const CLAIM_RANGE_COUNTS: u8 = 1 << 2;
const CLAIM_RANGE_AMOUNTS: u8 = 1 << 3;
const FILTER_ACCOUNT: u8 = 1 << 4;
const FILTER_SIGNER: u8 = 1 << 5;
const CLAIM_BITS_ALL: u8 = (1 << 6) - 1;

/// Which questions the operator answers, and how often.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryPolicy {
    /// Balance claims with `BalanceBound::Exact`.
    pub balance_exact: bool,
    /// Balance claims with `BalanceBound::AtLeast`.
    pub balance_at_least: bool,
    /// Range claims without a ledger filter: counts only (event counts,
    /// membership and non-membership).
    pub range_counts: bool,
    /// Range claims with a ledger filter: debit and credit totals.
    pub range_amounts: bool,
    /// Range filters on one account's postings.
    pub filter_account: bool,
    /// Range filters on one signer.
    pub filter_signer: bool,
    /// A range claim that discloses amounts must cover zero entries or at
    /// least this many. Proven in the guest.
    pub amounts_matched_min: u32,
    /// Queries one requester may make per window, refused ones included.
    /// Enforced by the operator.
    pub requester_queries_max: u32,
    pub requester_window_ms: u64,
    /// Queries one requester may make about one account per window.
    /// Enforced by the operator.
    pub account_queries_max: u32,
    /// Range claims must start and end at tree sizes that are multiples of
    /// this many leaves (epoch checkpoints). 0: any tree size. Proven.
    pub range_epoch_leaves: u64,
    /// Range time filters must start at a multiple of this and end just
    /// before one (or at `u64::MAX`). 0: any window. Proven.
    pub time_bucket: u64,
}

/// Why a query policy encoding is rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QueryPolicyError {
    Length,
    BadHeader,
    /// Unknown claim bits, or a limit of zero.
    NotCanonical,
}

/// Why the query policy forbids a claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClaimRefusal {
    BalanceExactNotAllowed,
    BalanceAtLeastNotAllowed,
    RangeCountsNotAllowed,
    RangeAmountsNotAllowed,
    FilterAccountNotAllowed,
    FilterSignerNotAllowed,
    /// Amounts over fewer than `amounts_matched_min` entries (but not zero).
    GroupTooSmall,
    /// A range endpoint is not a multiple of `range_epoch_leaves`.
    RangeNotAligned,
    /// The time filter does not cover whole `time_bucket`s.
    TimeNotAligned,
}

impl QueryPolicy {
    /// Allows every claim, with no group minimum and no practical budget.
    /// For tests and for logs whose data is not about individuals.
    pub const UNRESTRICTED: QueryPolicy = QueryPolicy {
        balance_exact: true,
        balance_at_least: true,
        range_counts: true,
        range_amounts: true,
        filter_account: true,
        filter_signer: true,
        amounts_matched_min: 1,
        requester_queries_max: u32::MAX,
        requester_window_ms: 1,
        account_queries_max: u32::MAX,
        range_epoch_leaves: 0,
        time_bucket: 0,
    };

    pub fn encode(&self) -> Vec<u8> {
        assert!(self.is_valid());
        let mut out = Vec::with_capacity(QUERY_POLICY_BYTES);
        out.extend_from_slice(&QUERY_POLICY_MAGIC);
        out.push(self.claim_bits());
        out.extend_from_slice(&self.amounts_matched_min.to_le_bytes());
        out.extend_from_slice(&self.requester_queries_max.to_le_bytes());
        out.extend_from_slice(&self.requester_window_ms.to_le_bytes());
        out.extend_from_slice(&self.account_queries_max.to_le_bytes());
        out.extend_from_slice(&self.range_epoch_leaves.to_le_bytes());
        out.extend_from_slice(&self.time_bucket.to_le_bytes());
        assert_eq!(out.len(), QUERY_POLICY_BYTES);
        out
    }

    /// Decodes a canonical encoding; each policy has exactly one.
    pub fn decode(bytes: &[u8]) -> Result<Self, QueryPolicyError> {
        if bytes.len() != QUERY_POLICY_BYTES {
            return Err(QueryPolicyError::Length);
        }
        if bytes[..8] != QUERY_POLICY_MAGIC {
            return Err(QueryPolicyError::BadHeader);
        }
        let bits = bytes[8];
        if bits & !CLAIM_BITS_ALL != 0 {
            return Err(QueryPolicyError::NotCanonical);
        }
        let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"));
        let u64_at = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
        let policy = QueryPolicy {
            balance_exact: bits & CLAIM_BALANCE_EXACT != 0,
            balance_at_least: bits & CLAIM_BALANCE_AT_LEAST != 0,
            range_counts: bits & CLAIM_RANGE_COUNTS != 0,
            range_amounts: bits & CLAIM_RANGE_AMOUNTS != 0,
            filter_account: bits & FILTER_ACCOUNT != 0,
            filter_signer: bits & FILTER_SIGNER != 0,
            amounts_matched_min: u32_at(9),
            requester_queries_max: u32_at(13),
            requester_window_ms: u64_at(17),
            account_queries_max: u32_at(25),
            range_epoch_leaves: u64_at(29),
            time_bucket: u64_at(37),
        };
        if !policy.is_valid() {
            return Err(QueryPolicyError::NotCanonical);
        }
        assert_eq!(policy.claim_bits(), bits);
        Ok(policy)
    }

    /// Every limit is at least 1.
    pub fn is_valid(&self) -> bool {
        self.amounts_matched_min >= 1
            && self.requester_queries_max >= 1
            && self.requester_window_ms >= 1
            && self.account_queries_max >= 1
    }

    /// `SHA-256("arbor/query-policy/v1" || encoding)`: what disclosure
    /// statements carry as `query_policy_id`.
    pub fn id(&self) -> Hash {
        sha256(&[QUERY_POLICY_ID_DOMAIN, &self.encode()])
    }

    /// Checks the rules a single proof can show: claim kinds, filters, and
    /// the group minimum for disclosed amounts.
    pub fn check_claim(&self, claim: &Claim) -> Result<(), ClaimRefusal> {
        assert!(self.is_valid());
        match claim {
            Claim::Balance(balance) => match balance.bound {
                BalanceBound::Exact(_) if !self.balance_exact => {
                    Err(ClaimRefusal::BalanceExactNotAllowed)
                }
                BalanceBound::AtLeast(_) if !self.balance_at_least => {
                    Err(ClaimRefusal::BalanceAtLeastNotAllowed)
                }
                _ => Ok(()),
            },
            Claim::Range(range) => self.check_range(range),
        }
    }

    fn check_range(&self, range: &RangeClaim) -> Result<(), ClaimRefusal> {
        let ledger = range.filter.ledger.as_ref();
        if ledger.is_none() && !self.range_counts {
            return Err(ClaimRefusal::RangeCountsNotAllowed);
        }
        if ledger.is_some() && !self.range_amounts {
            return Err(ClaimRefusal::RangeAmountsNotAllowed);
        }
        if ledger.is_some_and(|l| l.account.is_some()) && !self.filter_account {
            return Err(ClaimRefusal::FilterAccountNotAllowed);
        }
        if range.filter.signer.is_some() && !self.filter_signer {
            return Err(ClaimRefusal::FilterSignerNotAllowed);
        }
        if !self.range_aligned(range) {
            return Err(ClaimRefusal::RangeNotAligned);
        }
        if !self.time_aligned(range) {
            return Err(ClaimRefusal::TimeNotAligned);
        }
        let matched = range.totals.entries_matched;
        if ledger.is_some() && matched != 0 && matched < u64::from(self.amounts_matched_min) {
            return Err(ClaimRefusal::GroupTooSmall);
        }
        Ok(())
    }

    fn range_aligned(&self, range: &RangeClaim) -> bool {
        let epoch = self.range_epoch_leaves;
        epoch == 0
            || (range.tree_size_old.is_multiple_of(epoch)
                && range.tree_size_new.is_multiple_of(epoch))
    }

    /// `[time_not_before, time_not_after]` is a union of whole buckets; an
    /// open end (`u64::MAX`) counts as a bucket boundary.
    fn time_aligned(&self, range: &RangeClaim) -> bool {
        let bucket = self.time_bucket;
        if bucket == 0 {
            return true;
        }
        let start = range.filter.time_not_before.is_multiple_of(bucket);
        let end = range.filter.time_not_after == u64::MAX
            || (range.filter.time_not_after + 1).is_multiple_of(bucket);
        start && end
    }

    fn claim_bits(&self) -> u8 {
        let flags = [
            (self.balance_exact, CLAIM_BALANCE_EXACT),
            (self.balance_at_least, CLAIM_BALANCE_AT_LEAST),
            (self.range_counts, CLAIM_RANGE_COUNTS),
            (self.range_amounts, CLAIM_RANGE_AMOUNTS),
            (self.filter_account, FILTER_ACCOUNT),
            (self.filter_signer, FILTER_SIGNER),
        ];
        let bits = flags
            .iter()
            .filter(|(on, _)| *on)
            .fold(0u8, |acc, (_, bit)| acc | bit);
        assert_eq!(bits & !CLAIM_BITS_ALL, 0);
        bits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statement::{BalanceClaim, Filter, LedgerMatch, Totals};
    use arbor_core::LeafMode;

    fn strict() -> QueryPolicy {
        QueryPolicy {
            balance_exact: false,
            balance_at_least: true,
            range_counts: true,
            range_amounts: true,
            filter_account: false,
            filter_signer: false,
            amounts_matched_min: 5,
            requester_queries_max: 10,
            requester_window_ms: 86_400_000,
            account_queries_max: 2,
            range_epoch_leaves: 0,
            time_bucket: 0,
        }
    }

    fn range(ledger: Option<LedgerMatch>, matched: u64) -> Claim {
        Claim::Range(RangeClaim {
            root_old: [0; 32],
            root_new: [1; 32],
            tree_size_old: 0,
            tree_size_new: 100,
            leaf_mode: LeafMode::Committed,
            filter: Filter {
                ledger,
                ..Filter::ANY
            },
            totals: Totals {
                entries_matched: matched,
                ..Totals::default()
            },
        })
    }

    #[test]
    fn encoding_round_trips_and_is_canonical() {
        let policy = strict();
        let bytes = policy.encode();
        assert_eq!(QueryPolicy::decode(&bytes), Ok(policy));
        assert_ne!(policy.id(), QueryPolicy::UNRESTRICTED.id());
        // Every field changes the ID.
        let mut other = policy;
        other.account_queries_max = 3;
        assert_ne!(other.id(), policy.id());

        let mut unknown_bit = bytes.clone();
        unknown_bit[8] |= 1 << 6;
        assert_eq!(
            QueryPolicy::decode(&unknown_bit),
            Err(QueryPolicyError::NotCanonical)
        );
        let mut zero_min = bytes.clone();
        zero_min[9..13].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            QueryPolicy::decode(&zero_min),
            Err(QueryPolicyError::NotCanonical)
        );
        assert_eq!(
            QueryPolicy::decode(&bytes[..QUERY_POLICY_BYTES - 1]),
            Err(QueryPolicyError::Length)
        );
    }

    #[test]
    fn claim_kinds_and_filters_follow_the_policy() {
        let policy = strict();
        let balance = |bound| {
            Claim::Balance(BalanceClaim {
                state: [0; 32],
                account: 7,
                bound,
            })
        };
        assert_eq!(
            policy.check_claim(&balance(BalanceBound::Exact(1))),
            Err(ClaimRefusal::BalanceExactNotAllowed)
        );
        assert_eq!(
            policy.check_claim(&balance(BalanceBound::AtLeast(1))),
            Ok(())
        );

        let one_account = Some(LedgerMatch {
            postings_tag: 3,
            account: Some(7),
        });
        assert_eq!(
            policy.check_claim(&range(one_account, 50)),
            Err(ClaimRefusal::FilterAccountNotAllowed)
        );
        assert_eq!(policy.check_claim(&range(None, 1)), Ok(()));
    }

    #[test]
    fn amounts_need_a_large_enough_group_counts_do_not() {
        let policy = strict();
        let all = Some(LedgerMatch {
            postings_tag: 3,
            account: None,
        });
        // Both sides of the boundary, and zero, which reveals no amount.
        assert_eq!(
            policy.check_claim(&range(all, 4)),
            Err(ClaimRefusal::GroupTooSmall)
        );
        assert_eq!(policy.check_claim(&range(all, 5)), Ok(()));
        assert_eq!(policy.check_claim(&range(all, 0)), Ok(()));
        // A count of one is membership, which the group minimum allows.
        assert_eq!(policy.check_claim(&range(None, 1)), Ok(()));
    }
}

#[cfg(test)]
mod alignment_tests {
    use super::*;
    use crate::statement::{Filter, Totals};
    use arbor_core::LeafMode;

    fn range(sizes: (u64, u64), time: (u64, u64)) -> Claim {
        Claim::Range(RangeClaim {
            root_old: [0; 32],
            root_new: [1; 32],
            tree_size_old: sizes.0,
            tree_size_new: sizes.1,
            leaf_mode: LeafMode::Committed,
            filter: Filter {
                time_not_before: time.0,
                time_not_after: time.1,
                ..Filter::ANY
            },
            totals: Totals::default(),
        })
    }

    #[test]
    fn ranges_must_end_on_epochs_and_whole_time_buckets() {
        let policy = QueryPolicy {
            range_epoch_leaves: 100,
            time_bucket: 3_600,
            ..QueryPolicy::UNRESTRICTED
        };
        assert_eq!(QueryPolicy::decode(&policy.encode()), Ok(policy));
        assert_ne!(policy.id(), QueryPolicy::UNRESTRICTED.id());
        let open = (0, u64::MAX);
        assert_eq!(policy.check_claim(&range((100, 300), open)), Ok(()));
        // One leaf past an epoch on either side: the differencing attack.
        assert_eq!(
            policy.check_claim(&range((100, 301), open)),
            Err(ClaimRefusal::RangeNotAligned)
        );
        assert_eq!(
            policy.check_claim(&range((99, 300), open)),
            Err(ClaimRefusal::RangeNotAligned)
        );
        assert_eq!(policy.check_claim(&range((0, 0), (7_200, 10_799))), Ok(()));
        assert_eq!(
            policy.check_claim(&range((0, 0), (7_200, 10_800))),
            Err(ClaimRefusal::TimeNotAligned)
        );
        assert_eq!(
            policy.check_claim(&range((0, 0), (7_201, 10_799))),
            Err(ClaimRefusal::TimeNotAligned)
        );
        assert_eq!(
            policy.check_claim(&range((0, 0), (3_600, u64::MAX))),
            Ok(())
        );
        // Unrestricted accepts any endpoints.
        assert_eq!(
            QueryPolicy::UNRESTRICTED.check_claim(&range((99, 301), (1, 2))),
            Ok(())
        );
    }
}
