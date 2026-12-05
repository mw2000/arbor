//! Public disclosure statements: what a verifier of a disclosure proof learns.

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use arbor_core::{Hash, LeafMode};

/// Version of [`DisclosureStatement`] and its proof bundle. Version 1 had no
/// `query_policy_id`; version 3 opens leaf v2 commitments (BLAKE3 keyed,
/// `arbor_core::commit_entry`) where version 2 opened leaf v1.
pub const DISCLOSURE_STATEMENT_VERSION: u32 = 3;

/// Longest field value a [`FieldMatch`] compares against, in bytes.
pub const FILTER_VALUE_BYTES_MAX: usize = 64;

/// What the guest proves about one account's balance.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BalanceBound {
    /// The balance is exactly this value.
    Exact(i64),
    /// The balance is at least this value; the exact value stays private.
    AtLeast(i64),
}

impl BalanceBound {
    /// Whether `balance` satisfies the bound.
    pub fn holds(&self, balance: i64) -> bool {
        match *self {
            BalanceBound::Exact(value) => balance == value,
            BalanceBound::AtLeast(value) => balance >= value,
        }
    }
}

/// "In the policy state committed to by `state`, `account`'s balance meets
/// `bound`." The commitment is an `arbor_policy::StateCommitment`; an auditor
/// links it to the log by finding it as some verified batch's `state_after`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BalanceClaim {
    pub state: Hash,
    pub account: u64,
    pub bound: BalanceBound,
}

/// Entries whose field `tag` holds exactly `value`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FieldMatch {
    pub tag: u16,
    /// At most [`FILTER_VALUE_BYTES_MAX`] bytes.
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
}

/// Ledger transactions, read from field `postings_tag` exactly as the
/// `arbor-policy` ledger rule reads them.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LedgerMatch {
    pub postings_tag: u16,
    /// Only transactions with a posting on this account, and only that
    /// account's postings count toward the totals. `None`: every posting.
    pub account: Option<u64>,
}

/// Which entries a range claim counts. Public: the auditor chooses it.
///
/// An entry matches when it is a canonical `arbor-policy` entry envelope, its
/// timestamp is in `[time_not_before, time_not_after]`, and every filter that
/// is set matches.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    pub time_not_before: u64,
    pub time_not_after: u64,
    /// Signer key ID (`SignerKey::id`).
    pub signer: Option<[u8; 32]>,
    pub field: Option<FieldMatch>,
    pub ledger: Option<LedgerMatch>,
}

impl Filter {
    /// Matches every readable entry.
    pub const ANY: Filter = Filter {
        time_not_before: 0,
        time_not_after: u64::MAX,
        signer: None,
        field: None,
        ledger: None,
    };

    /// Whether the filter is well formed: a non-empty time window and a
    /// bounded field value.
    pub fn is_valid(&self) -> bool {
        let value_fits = self
            .field
            .as_ref()
            .is_none_or(|field| field.value.len() <= FILTER_VALUE_BYTES_MAX);
        self.time_not_before <= self.time_not_after && value_fits
    }
}

/// What a range claim counts. Sums are exact: a range holds at most
/// `APPEND_BATCH_LEAVES_MAX` entries of at most 16 `u64` postings.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Totals {
    /// Entries that matched the filter.
    pub entries_matched: u64,
    /// Entries the filter could not read, so neither matched nor ruled out:
    /// not a canonical envelope, or (with a ledger filter) an entry that
    /// passed every other filter but whose postings field is missing or
    /// malformed. Zero for any log whose policy enforces the ledger rule.
    pub entries_unreadable: u64,
    /// Signed batch manifests (`arbor_policy::MANIFEST_MAGIC`) in the range:
    /// leaves that are not entries, so neither matched nor unreadable.
    pub leaves_manifest: u64,
    /// Sum of debit amounts of the counted postings.
    pub debits: u128,
    /// Sum of credit amounts of the counted postings.
    pub credits: u128,
}

impl Totals {
    /// The totals of two adjacent ranges, or `None` on overflow.
    pub fn checked_add(&self, other: &Totals) -> Option<Totals> {
        Some(Totals {
            entries_matched: self.entries_matched.checked_add(other.entries_matched)?,
            entries_unreadable: self
                .entries_unreadable
                .checked_add(other.entries_unreadable)?,
            leaves_manifest: self.leaves_manifest.checked_add(other.leaves_manifest)?,
            debits: self.debits.checked_add(other.debits)?,
            credits: self.credits.checked_add(other.credits)?,
        })
    }
}

/// "Of the leaves between checkpoint `(root_old, tree_size_old)` and
/// checkpoint `(root_new, tree_size_new)`, the ones `filter` matches add up to
/// `totals`." Every leaf in the range is opened in the guest, so the totals are
/// complete for it: no entry can be left out.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RangeClaim {
    pub root_old: Hash,
    pub root_new: Hash,
    pub tree_size_old: u64,
    pub tree_size_new: u64,
    pub leaf_mode: LeafMode,
    pub filter: Filter,
    pub totals: Totals,
}

impl RangeClaim {
    /// The claim for this range followed by `next`, or `None` unless `next`
    /// starts at the checkpoint this one ends at, with the same filter and
    /// leaf mode. Lets an auditor total a window that spans several proofs.
    pub fn concat(&self, next: &RangeClaim) -> Option<RangeClaim> {
        if self.root_new != next.root_old || self.tree_size_new != next.tree_size_old {
            return None;
        }
        if self.filter != next.filter || self.leaf_mode != next.leaf_mode {
            return None;
        }
        let totals = self.totals.checked_add(&next.totals)?;
        assert!(self.tree_size_old <= next.tree_size_new);
        Some(RangeClaim {
            root_old: self.root_old,
            root_new: next.root_new,
            tree_size_old: self.tree_size_old,
            tree_size_new: next.tree_size_new,
            leaf_mode: self.leaf_mode,
            filter: self.filter.clone(),
            totals,
        })
    }
}

/// One disclosed fact. One per statement, so boxing the larger variant
/// would save nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Claim {
    Balance(BalanceClaim),
    Range(RangeClaim),
}

/// The public statement a disclosure proof attests to: a version, the query
/// policy the guest enforced, and one claim. This is everything the verifier
/// learns.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DisclosureStatement {
    /// Always [`DISCLOSURE_STATEMENT_VERSION`] for statements this crate builds.
    pub version: u32,
    /// `QueryPolicy::id` of the guardrails the claim passed. An auditor
    /// compares it with the policy the operator published.
    pub query_policy_id: Hash,
    pub claim: Claim,
}

/// What a verifier receives: the statement and the serialized
/// zero-knowledge Jolt proof. Verify with `arbor_verify::DisclosureVerifier`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DisclosureProof {
    pub statement: DisclosureStatement,
    /// Jolt proof, encoded with `jolt_sdk::serialize_verifier_object`.
    pub proof_bytes: Vec<u8>,
}
