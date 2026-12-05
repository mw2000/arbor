//! Policies: a fixed set of rules with one canonical byte encoding.
//!
//! Layout, all integers little-endian:
//!
//! ```text
//! magic       8 bytes  "arbor/p1"
//! rule_count  u8       at most 5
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
//! ```
//!
//! Decoding accepts only canonical bytes, so `encode(decode(b)) == b` and the
//! policy ID, a hash of the bytes, names exactly one rule set.

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::codec::{
    put_count_u8, put_u16, put_u32, put_u64, put_u8, strictly_increasing, DecodeError, Reader,
};
use crate::hash::{sha256, Hash};
use crate::{
    ENTRY_BYTES_MAX, LEDGER_ISSUERS_MAX, MANIFEST_ENTRIES_MAX, SCHEMA_FIELDS_MAX, SIGNER_KEYS_MAX,
};

/// First bytes of every policy encoding.
pub const POLICY_MAGIC: [u8; 8] = *b"arbor/p1";
const POLICY_ID_DOMAIN: &[u8] = b"arbor/policy-id/v1";

const KIND_SIGNER: u8 = 1;
const KIND_SCHEMA: u8 = 2;
const KIND_TIME: u8 = 3;
const KIND_LEDGER: u8 = 4;
const KIND_MANIFEST: u8 = 5;

/// The hash that names a policy in the public statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PolicyId(pub Hash);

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

/// A policy: each rule is optional and appears at most once.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    pub signer: Option<SignerRule>,
    pub schema: Option<SchemaRule>,
    pub time: Option<TimeRule>,
    pub ledger: Option<LedgerRule>,
    pub manifest: Option<ManifestRule>,
}

impl PolicyId {
    /// The ID of canonical policy bytes. Equal to `Policy::id` for bytes that decode.
    pub fn of_bytes(bytes: &[u8]) -> Self {
        Self(sha256(&[POLICY_ID_DOMAIN, bytes]))
    }
}

impl Policy {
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
        let rule_count = [
            self.signer.is_some(),
            self.schema.is_some(),
            self.time.is_some(),
            self.ledger.is_some(),
            self.manifest.is_some(),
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
        out
    }

    /// Decodes canonical policy bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut reader = Reader::new(bytes);
        if reader.array::<8>()? != POLICY_MAGIC {
            return Err(DecodeError::BadHeader);
        }
        let rule_count = reader.count_u8(5)?;
        let mut policy = Policy::default();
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
                _ => return Err(DecodeError::BadTag),
            }
        }
        reader.finish()?;
        policy.validate()?;
        Ok(policy)
    }

    /// Checks limits and orderings that make the encoding canonical.
    pub fn validate(&self) -> Result<(), DecodeError> {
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
        }
    }

    #[test]
    fn round_trips_canonically() {
        for policy in [full_policy(), Policy::default()] {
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
        // Two time rules: kinds 3, 3.
        let mut bytes = POLICY_MAGIC.to_vec();
        bytes.extend_from_slice(&[2, KIND_TIME, 1, KIND_TIME, 0]);
        assert_eq!(Policy::decode(&bytes), Err(DecodeError::NotCanonical));
        // Unknown kind 9.
        let mut bytes = POLICY_MAGIC.to_vec();
        bytes.extend_from_slice(&[1, 9]);
        assert_eq!(Policy::decode(&bytes), Err(DecodeError::BadTag));
        // A boolean that is neither 0 nor 1.
        let mut bytes = POLICY_MAGIC.to_vec();
        bytes.extend_from_slice(&[1, KIND_TIME, 2]);
        assert_eq!(Policy::decode(&bytes), Err(DecodeError::BadTag));
    }
}
