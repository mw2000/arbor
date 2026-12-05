//! Policy proofs for Arbor: rules that every entry in a batch must satisfy.
//!
//! A plain Merkle log proves only that it grew. This crate adds the other half
//! of an audit: the operator proves, inside the Jolt guest, that every entry it
//! appended followed a declared policy, without revealing the entries.
//!
//! The pieces:
//!
//! - [`Entry`]: the signed envelope every policed leaf uses (log origin,
//!   signer sequence number, timestamp, signer, tagged fields, signature). The leaf bytes appended to the log are exactly
//!   the envelope bytes, so the rules and the Merkle tree see the same data.
//! - [`Policy`]: a small, fixed rule set (signer allowlist, schema, timestamps,
//!   ledger balance) with one canonical byte encoding. Its [`PolicyId`] is a
//!   hash of that encoding and goes in the public statement, so a verifier knows
//!   exactly which rules were proven.
//! - [`State`]: the private state that rules carry between batches (the last
//!   timestamp and ledger balances). Proofs expose only salted commitments to
//!   it, and verifiers chain them from batch to batch.
//! - [`manifest`]: signed batch manifests, where one signature covers up to
//!   `MANIFEST_ENTRIES_MAX` entries instead of one signature per entry.
//! - [`Checker`]: applies a policy one leaf at a time, for admission control.
//! - [`check_batch`]: evaluates a policy over a batch and returns the public
//!   [`Statement`], or the first [`Violation`]. It is `Checker` over each leaf,
//!   so batches compose at any split point.
//!
//! The crate is `no_std` and allocation-light so it runs unchanged in the guest.
//! Every input is bounded by the limits below; nothing loops on unbounded data.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod accounts_tree;
mod balances;
mod batch;
mod codec;
mod entry;
mod hash;
pub mod manifest;
mod partial;
mod policy;
pub mod rules;
mod state;
pub mod transition;

pub use accounts_tree::{SignerLeaf, TreeLeaf};
pub use balances::{Halt, PolicyState, StateError};
pub use batch::{
    check_batch, check_batch_metered, Checker, CommittedLeaf, Leaf, Meter, NoMeter, Rejection,
    Statement, Window,
};
pub use codec::DecodeError;
pub use entry::{Entry, EntryBuilder, Field, ENTRY_HEADER_BYTES};
pub use hash::{sha256, Digest, Hash};
pub use manifest::{build_manifest, Manifest, MANIFEST_MAGIC};
pub use partial::{open_for_batch, PartialState, TreeItem, PARTIAL_MAGIC};
pub use policy::{
    origin_valid, trillian_origin, ApprovalRule, CounterpartyRule, FieldKind, FieldRule,
    GovernanceRule, LedgerRule, LimitRule, ManifestRule, OriginId, Policy, PolicyId, SchemaRule,
    SignerKey, SignerRule, TimeRule,
};
pub use rules::Violation;
pub use state::{
    OpenManifest, PendingPolicy, Salt, Spend, State, StateCommitment, ACCOUNT_FLAG_ONBOARDED,
    OPEN_ROLE_APPROVER, OPEN_ROLE_SIGNER, STATE_MAGIC,
};

/// Longest log origin a policy may name, in bytes, as in tlog checkpoints.
pub const ORIGIN_BYTES_MAX: u32 = 255;
/// Largest entry envelope, in bytes. Bounds guest memory per entry.
pub const ENTRY_BYTES_MAX: u32 = 16 * 1024;
/// Most tagged fields in one entry.
pub const ENTRY_FIELDS_MAX: u32 = 32;
/// Most entries in one batch. The guest trace length is the real limit; this
/// keeps a malformed input from requesting unbounded work.
pub const BATCH_ENTRIES_MAX: u32 = 4096;
/// Most keys in a signer allowlist.
pub const SIGNER_KEYS_MAX: u32 = 256;
/// Most field rules in a schema.
pub const SCHEMA_FIELDS_MAX: u32 = ENTRY_FIELDS_MAX;
/// Most postings in one ledger transaction.
pub const LEDGER_POSTINGS_MAX: u32 = 16;
/// Most accounts allowed to hold a negative balance (issuers, external).
pub const LEDGER_ISSUERS_MAX: u32 = 16;
/// Most accounts with a non-zero balance in the committed state.
pub const STATE_ACCOUNTS_MAX: u32 = 65_536;
/// Most entries one signed manifest may cover.
pub const MANIFEST_ENTRIES_MAX: u32 = 1024;
/// Most signers with a manifest sequence number, and most with spending
/// tracked by a limit rule, in the committed state. The meta's `u16`
/// `signer_count` bounds it; at this limit a signed transfer costs 180k
/// cycles above one signer, 1.1% of a 2^24 trace (`crates/policy/README.md`).
pub const STATE_SIGNERS_MAX: u32 = 65_535;
/// Most open manifests in the state: one per role (signer manifest, and the
/// approval manifest reserved for later).
pub const OPEN_MANIFESTS_MAX: u32 = 2;
/// Most governance admins, and so most signatures on one policy transition.
pub const GOVERNANCE_ADMINS_MAX: u32 = 16;
/// Largest policy encoding a transition may carry.
pub const POLICY_BYTES_MAX: u32 = 64 * 1024;
/// Most policy transitions that take effect in one batch: the statement names
/// the leaf of the switch, so the prover cuts a batch after each one.
pub const BATCH_TRANSITIONS_MAX: u32 = 1;
/// Most accounts one onboarding entry changes.
pub const ONBOARDING_ACCOUNTS_MAX: u32 = 16;
