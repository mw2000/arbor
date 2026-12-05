//! The rules. Each module checks one rule against one entry.
//!
//! Rules are evaluated in a fixed order (signer or manifest coverage, schema,
//! time, ledger) by [`crate::Checker`]. They are public so benchmarks can time each one.

pub mod controls;
mod ecdsa;
pub mod ledger;
pub mod p256;
pub mod schema;
pub mod secp256k1;
pub mod signer;
pub mod time;

use crate::codec::DecodeError;

/// Why an entry, or the batch, fails its policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    /// The entry envelope is malformed.
    EntryMalformed(DecodeError),
    /// An entry, manifest, or transition was made for another log: its
    /// origin ID is not the policy's.
    OriginMismatch,
    /// A signed entry's sequence number is not above its signer's last one:
    /// a replayed or reordered entry.
    EntrySequence,
    /// The signer's key is not on the allowlist.
    SignerNotAllowed,
    /// An allowlisted key is not a valid public key.
    SignerKeyInvalid,
    /// The signature does not verify under the signer's key.
    SignatureInvalid,
    /// The envelope is larger than the schema allows.
    EntryTooLarge,
    /// A required field is absent.
    FieldMissing { tag: u16 },
    /// A field has no rule and the schema forbids unknown fields.
    FieldUnknown { tag: u16 },
    /// A field's length is outside its bounds.
    FieldLength { tag: u16 },
    /// A field's bytes do not match its kind.
    FieldKind { tag: u16 },
    /// A timestamp is outside the batch window.
    TimestampOutsideWindow,
    /// A timestamp went backwards (or repeated, under a strict rule).
    TimestampNotMonotonic,
    /// The ledger postings field is missing or malformed.
    PostingsMalformed,
    /// Debits and credits differ.
    Unbalanced,
    /// A non-issuer account would go negative.
    Overdraft { account: u64 },
    /// A balance would leave the `i64` range.
    BalanceOverflow { account: u64 },
    /// The state would exceed `STATE_ACCOUNTS_MAX` accounts.
    AccountsTooMany,
    /// A manifest leaf is malformed.
    ManifestMalformed(DecodeError),
    /// A manifest was signed for another policy, or an open manifest's
    /// entries arrive under another policy.
    ManifestPolicyMismatch,
    /// A manifest covers no entries or more than the policy's `entries_max`.
    ManifestCount,
    /// A manifest's sequence number is not above its signer's previous one.
    ManifestSequence,
    /// A manifest's time is outside the batch window.
    ManifestTimeOutsideWindow,
    /// A covered entry names a signer other than its manifest's.
    ManifestSignerMismatch,
    /// A covered entry carries a signature or a sequence number of its own;
    /// covered entries carry zeros.
    ManifestEntrySigned,
    /// A covered entry is timestamped after its manifest was signed.
    ManifestEntryLate,
    /// The covered entries do not hash to the manifest's digest.
    ManifestDigest,
    /// An entry under a manifest came without its leaf commitment (a plain log).
    ManifestNeedsCommitment,
    /// The state is full: a new signer would exceed `STATE_SIGNERS_MAX`
    /// signers with a sequence number or tracked spending. Records are never
    /// evicted, since dropping a sequence number would let its signer's old
    /// messages be replayed.
    SignersTooMany,
    /// A transaction above the two-person threshold carries no approval.
    ApprovalMissing,
    /// The approval field is not the last field or is not 96 bytes.
    ApprovalMalformed,
    /// The approver is not on the approval rule's list.
    ApprovalNotAllowed,
    /// The approver is the initiator: segregation of duties.
    ApprovalSelf,
    /// The approver's signature does not verify.
    ApprovalSignatureInvalid,
    /// One transaction moves more than the signer's per-entry limit.
    LimitPerEntry,
    /// The signer's transactions in this period would exceed its period limit.
    LimitPerPeriod,
    /// A posting touches an account that is not onboarded (and not an issuer).
    CounterpartyNotOnboarded { account: u64 },
    /// An onboarding field is malformed.
    OnboardingMalformed,
    /// An onboarding entry is not signed by an admin.
    OnboardingNotAdmin,
    /// An onboarding entry also carries postings.
    OnboardingWithPostings,
    /// A policy transition, but the policy in force has no governance rule.
    TransitionNotAllowed,
    /// A transition leaf is malformed.
    TransitionMalformed(DecodeError),
    /// The transition starts from a policy other than the one in force.
    TransitionPolicyMismatch,
    /// The new policy names another log origin. A log keeps its origin.
    TransitionOriginChanged,
    /// The new policy is not canonical, or does not hash to `policy_id_new`.
    TransitionPolicyInvalid,
    /// The transition's time is outside the batch window.
    TransitionTimeOutsideWindow,
    /// The transition's time is not after the last timestamp (a replay).
    TransitionNotAfterLast,
    /// A transition while a signed manifest is open.
    TransitionManifestOpen,
    /// Fewer distinct admin signatures than the quorum.
    TransitionQuorum,
    /// A signature is from a key that is not a governance admin.
    TransitionSignerNotAdmin,
    /// An admin's signature does not verify.
    TransitionSignatureInvalid,
    /// The change loosens the policy and comes sooner than the delay allows,
    /// or an activation comes before its effective time.
    TransitionTooEarly,
    /// An activation names no pending transition, or a different one.
    TransitionNotPending,
}
