//! Policies: a fixed set of rules with one canonical byte encoding.
//!
//! Layout, all integers little-endian:
//!
//! ```text
//! magic       8 bytes  "arbor/p2"
//! origin_len  u8       1 through ORIGIN_BYTES_MAX
//! origin      origin_len bytes, printable ASCII without spaces (0x21 through 0x7E)
//! rule_count  u8       at most 9
//! rules       rule_count x { kind: u8, body }, kinds strictly increasing
//!
//! kind 1, signer:  key_count u16, keys x { scheme u8, key }, key IDs strictly increasing
//!                  scheme 1 = Ed25519 (key 32 bytes), scheme 2 = ECDSA P-256 (key 64 bytes, x || y),
//!                  scheme 3 = ECDSA secp256k1 (key 64 bytes, x || y)
//! kind 2, schema:  max_entry_bytes u32, allow_unknown bool, field_count u8,
//!                  fields x { tag u16, required bool, kind u8, min_len u16, max_len u16 } (tags strictly increasing)
//! kind 3, time:    strict bool
//! kind 4, ledger:  postings_tag u16, issuer_count u8, issuers u64 x issuer_count (strictly increasing)
//! kind 5, manifest: entries_max u16 (1 through MANIFEST_ENTRIES_MAX); needs a signer rule
//! kind 6, approval: threshold u64, approval_tag u16, approver_count u16, approvers 32 bytes x count
//!                  (key IDs strictly increasing, each allowlisted); needs signer and ledger rules
//! kind 7, limit:   entry_max u64, period u64, period_max u64 (all non-zero); needs ledger and time rules
//! kind 8, counterparty: onboarding_tag u16, admin_count u16, admins 32 bytes x count
//!                  (key IDs strictly increasing, each allowlisted); needs signer and ledger rules
//! kind 9, governance: admins as in kind 1 (1 through GOVERNANCE_ADMINS_MAX keys),
//!                  quorum u8 (1 through the admin count), delay u64
//! ```
//!
//! Decoding accepts only canonical bytes, so `encode(decode(b)) == b` and the
//! policy ID, a hash of the bytes, names exactly one rule set.
//!
//! The origin names the one log the policy governs, as a tlog checkpoint's
//! origin line does. Every signed envelope (entry, manifest, transition, and
//! so approval) carries [`OriginId::of`] it, and the guest requires it to be
//! this policy's, so nothing signed for one log is accepted by another. It
//! is part of the policy ID, so policy IDs are per log too.

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::codec::{
    put_count_u8, put_u16, put_u32, put_u64, put_u8, strictly_increasing, DecodeError, Reader,
};
use crate::hash::{sha256, Hash};
use crate::{
    ENTRY_BYTES_MAX, GOVERNANCE_ADMINS_MAX, LEDGER_ISSUERS_MAX, MANIFEST_ENTRIES_MAX,
    ORIGIN_BYTES_MAX, SCHEMA_FIELDS_MAX, SIGNER_KEYS_MAX,
};

/// First bytes of every policy encoding.
pub const POLICY_MAGIC: [u8; 8] = *b"arbor/p2";
const POLICY_ID_DOMAIN: &[u8] = b"arbor/policy-id/v1";
const ORIGIN_ID_DOMAIN: &[u8] = b"arbor/origin/v1";

const KIND_SIGNER: u8 = 1;
const KIND_SCHEMA: u8 = 2;
const KIND_TIME: u8 = 3;
const KIND_LEDGER: u8 = 4;
const KIND_MANIFEST: u8 = 5;
const KIND_APPROVAL: u8 = 6;
const KIND_LIMIT: u8 = 7;
const KIND_COUNTERPARTY: u8 = 8;
const KIND_GOVERNANCE: u8 = 9;
const KIND_COUNT: u32 = 9;

/// The hash that names a policy in the public statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PolicyId(pub Hash);

/// The hash of a log origin that every signed envelope carries:
/// `SHA-256("arbor/origin/v1" || origin)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OriginId(pub Hash);

impl OriginId {
    /// The ID of `origin`, which should be a valid origin (see [`origin_valid`]).
    pub fn of(origin: &str) -> Self {
        Self(sha256(&[ORIGIN_ID_DOMAIN, origin.as_bytes()]))
    }
}

/// Whether `origin` may name a log: 1 through `ORIGIN_BYTES_MAX` bytes of
/// printable ASCII without spaces, like a tlog checkpoint origin.
pub fn origin_valid(origin: &str) -> bool {
    !origin.is_empty()
        && origin.len() <= ORIGIN_BYTES_MAX as usize
        && origin.bytes().all(|byte| (0x21..=0x7E).contains(&byte))
}

/// The origin of Trillian tree `tree_id`, as the service binds its store
/// (`trillian:<tree_id>`). Trillian signs no origin: a Trillian log root
/// names no log, so this origin is a convention that whoever anchors the
/// trusted start vouches for, not something the log attests.
pub fn trillian_origin(tree_id: i64) -> alloc::string::String {
    let origin = alloc::format!("trillian/{tree_id}");
    assert!(origin_valid(&origin));
    origin
}

const P256_KEY_ID_DOMAIN: &[u8] = b"arbor/p256-key/v1";
const SECP256K1_KEY_ID_DOMAIN: &[u8] = b"arbor/secp256k1-key/v1";

/// An allowlisted public key.
///
/// Entries name their signer by a 32-byte key ID: the public key itself for
/// Ed25519, `SHA-256("arbor/p256-key/v1" || x || y)` for P-256, and
/// `SHA-256("arbor/secp256k1-key/v1" || x || y)` for secp256k1. The domains
/// differ, so the same 64 bytes under two schemes are two distinct keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerKey {
    /// Ed25519 with strict verification (canonical `s`, no small-order keys or `R`).
    Ed25519([u8; 32]),
    /// ECDSA P-256 over SHA-256 with low `s`; the key is `x || y`, big-endian.
    P256([u8; 64]),
    /// ECDSA secp256k1 over SHA-256 with low `s`; the key is `x || y`, big-endian.
    Secp256k1([u8; 64]),
}

impl SignerKey {
    /// The ID entries carry in their signer field.
    pub fn id(&self) -> [u8; 32] {
        match self {
            SignerKey::Ed25519(key) => *key,
            SignerKey::P256(key) => sha256(&[P256_KEY_ID_DOMAIN, key]),
            SignerKey::Secp256k1(key) => sha256(&[SECP256K1_KEY_ID_DOMAIN, key]),
        }
    }
}

/// Every entry is signed by a key in `keys`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerRule {
    /// Allowed keys, strictly increasing by [`SignerKey::id`].
    pub keys: Vec<SignerKey>,
}

impl SignerRule {
    /// Builds a rule from keys in any order. Duplicates fail validation later.
    pub fn new(mut keys: Vec<SignerKey>) -> Self {
        keys.sort_by_key(SignerKey::id);
        Self { keys }
    }
}

/// How a field's bytes must look, beyond their length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldKind {
    /// Any bytes.
    Bytes,
    /// Printable ASCII, 0x20 through 0x7E.
    Ascii,
}

/// Constraints on one tagged field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldRule {
    pub tag: u16,
    pub required: bool,
    pub kind: FieldKind,
    /// Inclusive length bounds in bytes.
    pub min_len: u16,
    pub max_len: u16,
}

/// Every entry matches a declared schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaRule {
    /// Inclusive bound on the whole envelope, at most `ENTRY_BYTES_MAX`.
    pub max_entry_bytes: u32,
    /// Whether fields without a rule are allowed.
    pub allow_unknown: bool,
    /// Field rules, tags strictly increasing.
    pub fields: Vec<FieldRule>,
}

/// Timestamps lie inside the batch window and never go backwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeRule {
    /// Strictly increasing when true, non-decreasing when false.
    pub strict: bool,
}

/// Every entry is a balanced ledger transaction and no account overdraws.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerRule {
    /// The field that holds the postings.
    pub postings_tag: u16,
    /// Accounts allowed to go negative (issuance, external counterparties),
    /// strictly increasing.
    pub issuers: Vec<u64>,
}

/// Allowlisted signers may vouch for many entries with one signed manifest
/// instead of signing each entry. See [`crate::manifest`].
///
/// Entries outside any manifest still need their own signature, so a policy
/// with this rule accepts both forms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestRule {
    /// Most entries one manifest may cover, at most `MANIFEST_ENTRIES_MAX`.
    pub entries_max: u16,
}

/// Two-person rule: a transaction moving more than `threshold` needs a
/// second signature from an approver other than its initiator. See
/// [`crate::rules::controls`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRule {
    /// Transactions whose debits sum above this need an approval.
    pub threshold: u64,
    /// The field that carries `approver key ID || signature`, always last.
    pub approval_tag: u16,
    /// Key IDs that may approve, strictly increasing, each on the signer allowlist.
    pub approvers: Vec<[u8; 32]>,
}

/// Per-signer limits on what the initiating signer moves, per transaction and
/// per period of `period` time units (`timestamp / period` names the period).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitRule {
    pub entry_max: u64,
    pub period: u64,
    pub period_max: u64,
}

/// Postings may touch only onboarded accounts (and issuers). Admins onboard
/// and offboard accounts with onboarding entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CounterpartyRule {
    /// The field of an onboarding entry.
    pub onboarding_tag: u16,
    /// Key IDs that may sign onboarding entries, strictly increasing, each
    /// on the signer allowlist.
    pub admins: Vec<[u8; 32]>,
}

/// Who may change the policy, and how. See [`crate::transition`].
///
/// A quorum of `admins` signs a transition to a new policy. A transition that
/// only removes keys (an emergency revocation) or changes nothing takes effect
/// at once; any other change is announced and takes effect no sooner than
/// `delay` time units later, so auditors see it coming. Admins are their own
/// keys, not entry signers, so revoking a compromised signer never needs the
/// compromised key. Without this rule a policy can never change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovernanceRule {
    /// Strictly increasing by [`SignerKey::id`].
    pub admins: Vec<SignerKey>,
    /// Distinct admins that must sign a transition.
    pub quorum: u8,
    /// Least time between announcing a change that loosens the policy and
    /// its taking effect. 0 lets every change take effect at once.
    pub delay: u64,
}

/// A policy: the log it governs, and rules that are each optional and
/// appear at most once. Start from [`Policy::new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// The log this policy governs. See the module docs.
    pub origin: String,
    pub signer: Option<SignerRule>,
    pub schema: Option<SchemaRule>,
    pub time: Option<TimeRule>,
    pub ledger: Option<LedgerRule>,
    pub manifest: Option<ManifestRule>,
    pub approval: Option<ApprovalRule>,
    pub limit: Option<LimitRule>,
    pub counterparty: Option<CounterpartyRule>,
    pub governance: Option<GovernanceRule>,
}

impl PolicyId {
    /// The ID of canonical policy bytes. Equal to `Policy::id` for bytes that decode.
    pub fn of_bytes(bytes: &[u8]) -> Self {
        Self(sha256(&[POLICY_ID_DOMAIN, bytes]))
    }
}

impl Policy {
    /// A policy for the log `origin` with no rules.
    pub fn new(origin: &str) -> Self {
        Self {
            origin: origin.into(),
            signer: None,
            schema: None,
            time: None,
            ledger: None,
            manifest: None,
            approval: None,
            limit: None,
            counterparty: None,
            governance: None,
        }
    }

    /// The origin ID every signed envelope under this policy must carry.
    pub fn origin_id(&self) -> OriginId {
        OriginId::of(&self.origin)
    }

    /// The policy's ID: a hash of its canonical encoding.
    pub fn id(&self) -> PolicyId {
        PolicyId::of_bytes(&self.encode())
    }

    /// Canonical bytes. Panics if the policy breaks a limit or ordering rule;
    /// use [`Policy::validate`] first for untrusted values.
    pub fn encode(&self) -> Vec<u8> {
        self.validate().expect("policy must be valid to encode");
        let mut out = Vec::new();
        out.extend_from_slice(&POLICY_MAGIC);
        put_count_u8(&mut out, self.origin.len());
        out.extend_from_slice(self.origin.as_bytes());
        let rule_count = [
            self.signer.is_some(),
            self.schema.is_some(),
            self.time.is_some(),
            self.ledger.is_some(),
            self.manifest.is_some(),
            self.approval.is_some(),
            self.limit.is_some(),
            self.counterparty.is_some(),
            self.governance.is_some(),
        ]
        .iter()
        .filter(|present| **present)
        .count();
        put_count_u8(&mut out, rule_count);
        if let Some(rule) = &self.signer {
            put_u8(&mut out, KIND_SIGNER);
            encode_signer(&mut out, rule);
        }
        if let Some(rule) = &self.schema {
            put_u8(&mut out, KIND_SCHEMA);
            encode_schema(&mut out, rule);
        }
        if let Some(rule) = &self.time {
            put_u8(&mut out, KIND_TIME);
            put_u8(&mut out, u8::from(rule.strict));
        }
        if let Some(rule) = &self.ledger {
            put_u8(&mut out, KIND_LEDGER);
            put_u16(&mut out, rule.postings_tag);
            put_count_u8(&mut out, rule.issuers.len());
            for issuer in &rule.issuers {
                put_u64(&mut out, *issuer);
            }
        }
        if let Some(rule) = &self.manifest {
            put_u8(&mut out, KIND_MANIFEST);
            put_u16(&mut out, rule.entries_max);
        }
        if let Some(rule) = &self.approval {
            put_u8(&mut out, KIND_APPROVAL);
            put_u64(&mut out, rule.threshold);
            put_u16(&mut out, rule.approval_tag);
            put_ids(&mut out, &rule.approvers);
        }
        if let Some(rule) = &self.limit {
            put_u8(&mut out, KIND_LIMIT);
            put_u64(&mut out, rule.entry_max);
            put_u64(&mut out, rule.period);
            put_u64(&mut out, rule.period_max);
        }
        if let Some(rule) = &self.counterparty {
            put_u8(&mut out, KIND_COUNTERPARTY);
            put_u16(&mut out, rule.onboarding_tag);
            put_ids(&mut out, &rule.admins);
        }
        if let Some(rule) = &self.governance {
            put_u8(&mut out, KIND_GOVERNANCE);
            encode_signer(
                &mut out,
                &SignerRule {
                    keys: rule.admins.clone(),
                },
            );
            put_u8(&mut out, rule.quorum);
            put_u64(&mut out, rule.delay);
        }
        out
    }

    /// Decodes canonical policy bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut reader = Reader::new(bytes);
        if reader.array::<8>()? != POLICY_MAGIC {
            return Err(DecodeError::BadHeader);
        }
        let origin_len = reader.count_u8(ORIGIN_BYTES_MAX)?;
        let origin = core::str::from_utf8(reader.take(origin_len as usize)?)
            .map_err(|_| DecodeError::Invalid)?;
        let rule_count = reader.count_u8(KIND_COUNT)?;
        let mut policy = Policy::new(origin);
        let mut kind_previous = 0u8;
        for _ in 0..rule_count {
            let kind = reader.u8()?;
            if kind <= kind_previous {
                return Err(DecodeError::NotCanonical);
            }
            kind_previous = kind;
            match kind {
                KIND_SIGNER => policy.signer = Some(decode_signer(&mut reader)?),
                KIND_SCHEMA => policy.schema = Some(decode_schema(&mut reader)?),
                KIND_TIME => {
                    policy.time = Some(TimeRule {
                        strict: reader.bool()?,
                    })
                }
                KIND_LEDGER => policy.ledger = Some(decode_ledger(&mut reader)?),
                KIND_MANIFEST => {
                    policy.manifest = Some(ManifestRule {
                        entries_max: reader.u16()?,
                    })
                }
                KIND_APPROVAL => {
                    policy.approval = Some(ApprovalRule {
                        threshold: reader.u64()?,
                        approval_tag: reader.u16()?,
                        approvers: read_ids(&mut reader)?,
                    })
                }
                KIND_LIMIT => {
                    policy.limit = Some(LimitRule {
                        entry_max: reader.u64()?,
                        period: reader.u64()?,
                        period_max: reader.u64()?,
                    })
                }
                KIND_COUNTERPARTY => {
                    policy.counterparty = Some(CounterpartyRule {
                        onboarding_tag: reader.u16()?,
                        admins: read_ids(&mut reader)?,
                    })
                }
                KIND_GOVERNANCE => {
                    policy.governance = Some(GovernanceRule {
                        admins: decode_signer(&mut reader)?.keys,
                        quorum: reader.u8()?,
                        delay: reader.u64()?,
                    })
                }
                _ => return Err(DecodeError::BadTag),
            }
        }
        reader.finish()?;
        policy.validate()?;
        Ok(policy)
    }

    /// Checks limits and orderings that make the encoding canonical.
    pub fn validate(&self) -> Result<(), DecodeError> {
        if !origin_valid(&self.origin) {
            return Err(DecodeError::Invalid);
        }
        if let Some(rule) = &self.signer {
            check_list(&rule.keys, SIGNER_KEYS_MAX, SignerKey::id)?;
            if rule.keys.is_empty() {
                return Err(DecodeError::Invalid);
            }
        }
        if let Some(rule) = &self.schema {
            check_list(&rule.fields, SCHEMA_FIELDS_MAX, |field| field.tag)?;
            if rule.max_entry_bytes > ENTRY_BYTES_MAX {
                return Err(DecodeError::TooLarge);
            }
            if rule
                .fields
                .iter()
                .any(|field| field.min_len > field.max_len)
            {
                return Err(DecodeError::Invalid);
            }
        }
        if let Some(rule) = &self.ledger {
            check_list(&rule.issuers, LEDGER_ISSUERS_MAX, |issuer| *issuer)?;
        }
        if let Some(rule) = &self.manifest {
            if u32::from(rule.entries_max) > MANIFEST_ENTRIES_MAX {
                return Err(DecodeError::TooLarge);
            }
            // A manifest is verified against the signer allowlist, and one
            // that covers nothing is pointless.
            if self.signer.is_none() || rule.entries_max == 0 {
                return Err(DecodeError::Invalid);
            }
        }
        if let Some(rule) = &self.approval {
            self.check_role(&rule.approvers)?;
            if self.ledger.as_ref().map(|l| l.postings_tag) == Some(rule.approval_tag) {
                return Err(DecodeError::Invalid);
            }
        }
        if let Some(rule) = &self.limit {
            // Periods come from timestamps, so they must never go backwards.
            if self.ledger.is_none() || self.time.is_none() {
                return Err(DecodeError::Invalid);
            }
            if rule.entry_max == 0 || rule.period == 0 || rule.period_max == 0 {
                return Err(DecodeError::Invalid);
            }
        }
        if let Some(rule) = &self.counterparty {
            self.check_role(&rule.admins)?;
            let tag = Some(rule.onboarding_tag);
            if self.ledger.as_ref().map(|l| l.postings_tag) == tag
                || self.approval.as_ref().map(|a| a.approval_tag) == tag
            {
                return Err(DecodeError::Invalid);
            }
        }
        if let Some(rule) = &self.governance {
            check_list(&rule.admins, GOVERNANCE_ADMINS_MAX, SignerKey::id)?;
            if rule.quorum == 0 || usize::from(rule.quorum) > rule.admins.len() {
                return Err(DecodeError::Invalid);
            }
        }
        Ok(())
    }

    /// Whether `next` only takes powers away from `self`: it removes signer
    /// keys, approvers, or onboarding admins and changes nothing else. Such a
    /// transition (an emergency revocation) needs no delay. Equal policies
    /// count, so a quorum can cancel an announced change at once by
    /// "transitioning" to the policy already in force.
    pub fn only_restricts(&self, next: &Policy) -> bool {
        fn subset<T: PartialEq>(next: &[T], old: &[T]) -> bool {
            next.iter().all(|item| old.contains(item))
        }
        let signer = match (&self.signer, &next.signer) {
            (None, None) => true,
            (Some(old), Some(new)) => subset(&new.keys, &old.keys),
            _ => false,
        };
        let approval = match (&self.approval, &next.approval) {
            (None, None) => true,
            (Some(old), Some(new)) => {
                old.threshold == new.threshold
                    && old.approval_tag == new.approval_tag
                    && subset(&new.approvers, &old.approvers)
            }
            _ => false,
        };
        let counterparty = match (&self.counterparty, &next.counterparty) {
            (None, None) => true,
            (Some(old), Some(new)) => {
                old.onboarding_tag == new.onboarding_tag && subset(&new.admins, &old.admins)
            }
            _ => false,
        };
        signer
            && approval
            && counterparty
            && self.origin == next.origin
            && self.schema == next.schema
            && self.time == next.time
            && self.ledger == next.ledger
            && self.manifest == next.manifest
            && self.limit == next.limit
            && self.governance == next.governance
    }

    /// A role (approvers, admins): a non-empty, strictly increasing list of
    /// allowlisted key IDs, in a policy with signer and ledger rules.
    fn check_role(&self, ids: &[[u8; 32]]) -> Result<(), DecodeError> {
        check_list(ids, SIGNER_KEYS_MAX, |id| *id)?;
        let (Some(signer), Some(_)) = (&self.signer, &self.ledger) else {
            return Err(DecodeError::Invalid);
        };
        if ids.is_empty()
            || ids
                .iter()
                .any(|id| !signer.keys.iter().any(|k| k.id() == *id))
        {
            return Err(DecodeError::Invalid);
        }
        Ok(())
    }
}

fn check_list<T, K: Ord>(items: &[T], max: u32, key: impl Fn(&T) -> K) -> Result<(), DecodeError> {
    if items.len() > max as usize {
        return Err(DecodeError::TooLarge);
    }
    if !strictly_increasing(items, key) {
        return Err(DecodeError::NotCanonical);
    }
    Ok(())
}

const SCHEME_ED25519: u8 = 1;
const SCHEME_P256: u8 = 2;
const SCHEME_SECP256K1: u8 = 3;

fn encode_signer(out: &mut Vec<u8>, rule: &SignerRule) {
    let key_count = u16::try_from(rule.keys.len()).expect("bounded by SIGNER_KEYS_MAX");
    put_u16(out, key_count);
    for key in &rule.keys {
        match key {
            SignerKey::Ed25519(bytes) => {
                put_u8(out, SCHEME_ED25519);
                out.extend_from_slice(bytes);
            }
            SignerKey::P256(bytes) => {
                put_u8(out, SCHEME_P256);
                out.extend_from_slice(bytes);
            }
            SignerKey::Secp256k1(bytes) => {
                put_u8(out, SCHEME_SECP256K1);
                out.extend_from_slice(bytes);
            }
        }
    }
}

fn decode_signer(reader: &mut Reader<'_>) -> Result<SignerRule, DecodeError> {
    let key_count = u32::from(reader.u16()?);
    if key_count > SIGNER_KEYS_MAX {
        return Err(DecodeError::TooLarge);
    }
    let mut keys = Vec::with_capacity(key_count as usize);
    for _ in 0..key_count {
        let key = match reader.u8()? {
            SCHEME_ED25519 => SignerKey::Ed25519(reader.array()?),
            SCHEME_P256 => SignerKey::P256(reader.array()?),
            SCHEME_SECP256K1 => SignerKey::Secp256k1(reader.array()?),
            _ => return Err(DecodeError::BadTag),
        };
        keys.push(key);
    }
    Ok(SignerRule { keys })
}

fn encode_schema(out: &mut Vec<u8>, rule: &SchemaRule) {
    put_u32(out, rule.max_entry_bytes);
    put_u8(out, u8::from(rule.allow_unknown));
    put_count_u8(out, rule.fields.len());
    for field in &rule.fields {
        put_u16(out, field.tag);
        put_u8(out, u8::from(field.required));
        put_u8(
            out,
            match field.kind {
                FieldKind::Bytes => 0,
                FieldKind::Ascii => 1,
            },
        );
        put_u16(out, field.min_len);
        put_u16(out, field.max_len);
    }
}

fn decode_schema(reader: &mut Reader<'_>) -> Result<SchemaRule, DecodeError> {
    let max_entry_bytes = reader.u32()?;
    let allow_unknown = reader.bool()?;
    let field_count = reader.count_u8(SCHEMA_FIELDS_MAX)?;
    let mut fields = Vec::with_capacity(field_count as usize);
    for _ in 0..field_count {
        let tag = reader.u16()?;
        let required = reader.bool()?;
        let kind = match reader.u8()? {
            0 => FieldKind::Bytes,
            1 => FieldKind::Ascii,
            _ => return Err(DecodeError::BadTag),
        };
        let min_len = reader.u16()?;
        let max_len = reader.u16()?;
        fields.push(FieldRule {
            tag,
            required,
            kind,
            min_len,
            max_len,
        });
    }
    Ok(SchemaRule {
        max_entry_bytes,
        allow_unknown,
        fields,
    })
}

fn put_ids(out: &mut Vec<u8>, ids: &[[u8; 32]]) {
    put_u16(
        out,
        u16::try_from(ids.len()).expect("bounded by SIGNER_KEYS_MAX"),
    );
    for id in ids {
        out.extend_from_slice(id);
    }
}

fn read_ids(reader: &mut Reader<'_>) -> Result<Vec<[u8; 32]>, DecodeError> {
    let count = u32::from(reader.u16()?);
    if count > SIGNER_KEYS_MAX {
        return Err(DecodeError::TooLarge);
    }
    let mut ids = Vec::with_capacity(count as usize);
    for _ in 0..count {
        ids.push(reader.array()?);
    }
    Ok(ids)
}

fn decode_ledger(reader: &mut Reader<'_>) -> Result<LedgerRule, DecodeError> {
    let postings_tag = reader.u16()?;
    let issuer_count = reader.count_u8(LEDGER_ISSUERS_MAX)?;
    let mut issuers = Vec::with_capacity(issuer_count as usize);
    for _ in 0..issuer_count {
        issuers.push(reader.u64()?);
    }
    Ok(LedgerRule {
        postings_tag,
        issuers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    pub(crate) fn full_policy() -> Policy {
        Policy {
            signer: Some(SignerRule::new(vec![
                SignerKey::Ed25519([1; 32]),
                SignerKey::P256([2; 64]),
            ])),
            schema: Some(SchemaRule {
                max_entry_bytes: 1024,
                allow_unknown: false,
                fields: vec![
                    FieldRule {
                        tag: 1,
                        required: true,
                        kind: FieldKind::Ascii,
                        min_len: 1,
                        max_len: 32,
                    },
                    FieldRule {
                        tag: 2,
                        required: false,
                        kind: FieldKind::Bytes,
                        min_len: 0,
                        max_len: 64,
                    },
                ],
            }),
            time: Some(TimeRule { strict: true }),
            ledger: Some(LedgerRule {
                postings_tag: 2,
                issuers: vec![0],
            }),
            manifest: Some(ManifestRule { entries_max: 100 }),
            ..Policy::new("example.com/log")
        }
    }

    /// [`full_policy`] with the controls pack; Ed25519 `[1; 32]` approves and admins.
    fn controls_policy() -> Policy {
        Policy {
            approval: Some(ApprovalRule {
                threshold: 1_000,
                approval_tag: 9,
                approvers: vec![[1; 32]],
            }),
            limit: Some(LimitRule {
                entry_max: 5_000,
                period: 86_400,
                period_max: 20_000,
            }),
            counterparty: Some(CounterpartyRule {
                onboarding_tag: 8,
                admins: vec![[1; 32]],
            }),
            ..full_policy()
        }
    }

    #[test]
    fn controls_round_trip_and_every_field_changes_the_id() {
        let base = controls_policy();
        let bytes = base.encode();
        let decoded = Policy::decode(&bytes).unwrap();
        assert_eq!(decoded, base);
        assert_eq!(decoded.encode(), bytes);
        for len in 0..bytes.len() {
            assert!(Policy::decode(&bytes[..len]).is_err());
        }
        let p2 = SignerKey::P256([2; 64]).id();
        let mut both = vec![[1; 32], p2];
        both.sort();
        let variants: Vec<fn(&mut Policy, &[[u8; 32]])> = vec![
            |p, _| p.approval.as_mut().unwrap().threshold = 1_001,
            |p, _| p.approval.as_mut().unwrap().approval_tag = 10,
            |p, ids| p.approval.as_mut().unwrap().approvers = ids.to_vec(),
            |p, _| p.approval = None,
            |p, _| p.limit.as_mut().unwrap().entry_max = 5_001,
            |p, _| p.limit.as_mut().unwrap().period = 86_401,
            |p, _| p.limit.as_mut().unwrap().period_max = 20_001,
            |p, _| p.limit = None,
            |p, _| p.counterparty.as_mut().unwrap().onboarding_tag = 7,
            |p, ids| p.counterparty.as_mut().unwrap().admins = ids.to_vec(),
            |p, _| p.counterparty = None,
        ];
        for variant in variants {
            let mut p = base.clone();
            variant(&mut p, &both);
            assert_ne!(p.id(), base.id(), "{p:?}");
            assert_eq!(Policy::decode(&p.encode()).unwrap(), p);
        }
    }

    fn governance() -> GovernanceRule {
        GovernanceRule {
            admins: vec![SignerKey::Ed25519([4; 32]), SignerKey::Ed25519([5; 32])],
            quorum: 2,
            delay: 3_600,
        }
    }

    #[test]
    fn governance_round_trips_and_validates() {
        let base = Policy {
            governance: Some(governance()),
            ..controls_policy()
        };
        let bytes = base.encode();
        assert_eq!(Policy::decode(&bytes).unwrap(), base);
        for len in 0..bytes.len() {
            assert!(Policy::decode(&bytes[..len]).is_err());
        }
        for edit in [
            |g: &mut GovernanceRule| g.quorum = 1,
            |g: &mut GovernanceRule| g.delay = 3_601,
            |g: &mut GovernanceRule| g.admins.pop().map(|_| g.quorum = 1).unwrap(),
        ] {
            let mut p = base.clone();
            edit(p.governance.as_mut().unwrap());
            assert_ne!(p.id(), base.id());
        }
        let invalid = |edit: fn(&mut GovernanceRule)| {
            let mut p = base.clone();
            edit(p.governance.as_mut().unwrap());
            p.validate()
        };
        // Quorum 0 or above the admin count; duplicate or unsorted admins.
        assert_eq!(invalid(|g| g.quorum = 0), Err(DecodeError::Invalid));
        assert_eq!(invalid(|g| g.quorum = 3), Err(DecodeError::Invalid));
        assert_eq!(
            invalid(|g| g.admins.reverse()),
            Err(DecodeError::NotCanonical)
        );
        assert_eq!(
            invalid(|g| g.admins = vec![SignerKey::Ed25519([4; 32]); 2]),
            Err(DecodeError::NotCanonical)
        );
    }

    #[test]
    fn only_restricts_allows_removals_and_nothing_else() {
        let base = Policy {
            governance: Some(governance()),
            ..controls_policy()
        };
        assert!(base.only_restricts(&base));
        let mut revoked = base.clone();
        revoked.signer.as_mut().unwrap().keys.remove(0);
        assert!(base.only_restricts(&revoked));
        // The reverse adds a key back: a loosening.
        assert!(!revoked.only_restricts(&base));
        let loosen: Vec<fn(&mut Policy)> = vec![
            |p| p.limit.as_mut().unwrap().period_max += 1,
            // A lower limit is stricter, but only removals skip the delay.
            |p| p.limit.as_mut().unwrap().period_max -= 1,
            |p| p.approval.as_mut().unwrap().threshold += 1,
            |p| p.approval = None,
            |p| p.counterparty = None,
            |p| p.time = None,
            |p| p.schema = None,
            |p| p.governance.as_mut().unwrap().delay = 0,
            |p| p.governance.as_mut().unwrap().quorum = 1,
            |p| {
                p.signer
                    .as_mut()
                    .unwrap()
                    .keys
                    .push(SignerKey::Ed25519([9; 32]))
            },
        ];
        for edit in loosen {
            let mut p = base.clone();
            edit(&mut p);
            assert!(!base.only_restricts(&p), "{p:?}");
        }
    }

    #[test]
    fn controls_reject_unsound_configurations() {
        let invalid = |edit: fn(&mut Policy)| {
            let mut p = controls_policy();
            edit(&mut p);
            p.validate()
        };
        // Roles name allowlisted keys only, sorted, without repeats, never empty.
        assert_eq!(
            invalid(|p| p.approval.as_mut().unwrap().approvers = vec![[7; 32]]),
            Err(DecodeError::Invalid)
        );
        assert_eq!(
            invalid(|p| p.counterparty.as_mut().unwrap().admins = vec![[7; 32]]),
            Err(DecodeError::Invalid)
        );
        assert_eq!(
            invalid(|p| p.approval.as_mut().unwrap().approvers = vec![]),
            Err(DecodeError::Invalid)
        );
        assert_eq!(
            invalid(|p| p.counterparty.as_mut().unwrap().admins = vec![[1; 32], [1; 32]]),
            Err(DecodeError::NotCanonical)
        );
        // Every control needs the ledger; limits also need monotonic time.
        assert_eq!(invalid(|p| p.ledger = None), Err(DecodeError::Invalid));
        assert_eq!(invalid(|p| p.time = None), Err(DecodeError::Invalid));
        // Zero limits or a zero period are unusable.
        assert_eq!(
            invalid(|p| p.limit.as_mut().unwrap().period = 0),
            Err(DecodeError::Invalid)
        );
        assert_eq!(
            invalid(|p| p.limit.as_mut().unwrap().entry_max = 0),
            Err(DecodeError::Invalid)
        );
        // A field cannot be both postings and an approval or onboarding.
        assert_eq!(
            invalid(|p| p.approval.as_mut().unwrap().approval_tag = 2),
            Err(DecodeError::Invalid)
        );
        assert_eq!(
            invalid(|p| p.counterparty.as_mut().unwrap().onboarding_tag = 2),
            Err(DecodeError::Invalid)
        );
        assert_eq!(
            invalid(|p| p.counterparty.as_mut().unwrap().onboarding_tag = 9),
            Err(DecodeError::Invalid)
        );
    }

    #[test]
    fn origin_is_validated_and_names_the_policy() {
        // Catches: an unchecked origin (empty, spaces, control bytes, too
        // long) and an origin left out of the policy ID.
        let long = "a".repeat(ORIGIN_BYTES_MAX as usize);
        assert!(Policy::new(&long).validate().is_ok());
        for origin in ["", "a b", "a\nb", "\u{e9}", &long[..1].repeat(256)] {
            assert_eq!(
                Policy::new(origin).validate(),
                Err(DecodeError::Invalid),
                "{origin:?}"
            );
        }
        let (a, b) = (
            full_policy(),
            Policy {
                origin: "example.com/other".into(),
                ..full_policy()
            },
        );
        assert_ne!(a.id(), b.id());
        assert_ne!(a.origin_id(), b.origin_id());
        // Version 1 policies, which name no log, are refused.
        let mut bytes = a.encode();
        bytes[7] = b'1';
        assert_eq!(Policy::decode(&bytes), Err(DecodeError::BadHeader));
        // A non-UTF-8 or non-printable origin fails to decode.
        let mut bytes = a.encode();
        bytes[9] = 0x20;
        assert_eq!(Policy::decode(&bytes), Err(DecodeError::Invalid));
    }

    #[test]
    fn round_trips_canonically() {
        for policy in [full_policy(), Policy::new("o")] {
            let bytes = policy.encode();
            let decoded = Policy::decode(&bytes).unwrap();
            assert_eq!(decoded, policy);
            assert_eq!(decoded.encode(), bytes);
            assert_eq!(PolicyId::of_bytes(&bytes), policy.id());
        }
    }

    #[test]
    fn any_rule_change_changes_the_id() {
        let base = full_policy();
        let mut variants = vec![];
        let mut p = base.clone();
        p.signer.as_mut().unwrap().keys[0] = SignerKey::Ed25519([3; 32]);
        variants.push(p);
        // Same key bytes, different scheme.
        let mut p = base.clone();
        p.signer = Some(SignerRule::new(vec![SignerKey::Ed25519([2; 32])]));
        let mut q = base.clone();
        q.signer = Some(SignerRule::new(vec![SignerKey::P256([2; 64])]));
        assert_ne!(p.id(), q.id());
        let mut k = base.clone();
        k.signer = Some(SignerRule::new(vec![SignerKey::Secp256k1([2; 64])]));
        assert_ne!(k.id(), q.id());
        assert_ne!(
            SignerKey::Secp256k1([2; 64]).id(),
            SignerKey::P256([2; 64]).id()
        );
        variants.push(p);
        let mut p = base.clone();
        p.schema.as_mut().unwrap().fields[0].max_len = 33;
        variants.push(p);
        let mut p = base.clone();
        p.time = Some(TimeRule { strict: false });
        variants.push(p);
        let mut p = base.clone();
        p.ledger = None;
        variants.push(p);
        let mut p = base.clone();
        p.ledger.as_mut().unwrap().issuers = vec![];
        variants.push(p);
        let mut p = base.clone();
        p.manifest = Some(ManifestRule { entries_max: 101 });
        variants.push(p);
        let mut p = base.clone();
        p.manifest = None;
        variants.push(p);
        for variant in variants {
            assert_ne!(variant.id(), base.id());
        }
    }

    #[test]
    fn decode_rejects_non_canonical_forms() {
        let bytes = full_policy().encode();
        // Every truncation and any trailing byte.
        for len in 0..bytes.len() {
            assert!(Policy::decode(&bytes[..len]).is_err());
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(Policy::decode(&longer), Err(DecodeError::TrailingBytes));

        // Unsorted allowlist.
        let mut p = full_policy();
        p.signer.as_mut().unwrap().keys.reverse();
        assert_eq!(p.validate(), Err(DecodeError::NotCanonical));
        // The same key twice.
        let mut p = full_policy();
        p.signer = Some(SignerRule::new(vec![SignerKey::P256([2; 64]); 2]));
        assert_eq!(p.validate(), Err(DecodeError::NotCanonical));
        // Duplicate issuer.
        let mut p = full_policy();
        p.ledger.as_mut().unwrap().issuers = vec![5, 5];
        assert_eq!(p.validate(), Err(DecodeError::NotCanonical));
        // min_len above max_len.
        let mut p = full_policy();
        p.schema.as_mut().unwrap().fields[0].min_len = 33;
        assert_eq!(p.validate(), Err(DecodeError::Invalid));
        // An empty allowlist would make every batch fail; reject it up front.
        let mut p = full_policy();
        p.signer.as_mut().unwrap().keys.clear();
        assert_eq!(p.validate(), Err(DecodeError::Invalid));
        // Entry size above the hard limit.
        let mut p = full_policy();
        p.schema.as_mut().unwrap().max_entry_bytes = ENTRY_BYTES_MAX + 1;
        assert_eq!(p.validate(), Err(DecodeError::TooLarge));
        // Manifest bounds are inclusive at MANIFEST_ENTRIES_MAX and exclude 0.
        let mut p = full_policy();
        p.manifest = Some(ManifestRule {
            entries_max: MANIFEST_ENTRIES_MAX as u16,
        });
        assert_eq!(p.validate(), Ok(()));
        p.manifest = Some(ManifestRule {
            entries_max: MANIFEST_ENTRIES_MAX as u16 + 1,
        });
        assert_eq!(p.validate(), Err(DecodeError::TooLarge));
        p.manifest = Some(ManifestRule { entries_max: 0 });
        assert_eq!(p.validate(), Err(DecodeError::Invalid));
        // Manifests need an allowlist to verify against.
        let mut p = full_policy();
        p.signer = None;
        assert_eq!(p.validate(), Err(DecodeError::Invalid));
    }

    #[test]
    fn decode_rejects_repeated_or_unknown_rule_kinds() {
        // Magic and the one-byte origin "o".
        let header = [&POLICY_MAGIC[..], &[1, b'o']].concat();
        // Two time rules: kinds 3, 3.
        let mut bytes = header.clone();
        bytes.extend_from_slice(&[2, KIND_TIME, 1, KIND_TIME, 0]);
        assert_eq!(Policy::decode(&bytes), Err(DecodeError::NotCanonical));
        // Unknown kind 10.
        let mut bytes = header.clone();
        bytes.extend_from_slice(&[1, 10]);
        assert_eq!(Policy::decode(&bytes), Err(DecodeError::BadTag));
        // A boolean that is neither 0 nor 1.
        let mut bytes = header;
        bytes.extend_from_slice(&[1, KIND_TIME, 2]);
        assert_eq!(Policy::decode(&bytes), Err(DecodeError::BadTag));
    }
}
