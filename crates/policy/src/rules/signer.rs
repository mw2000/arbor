//! Signer rule: every entry is signed by an allowlisted key.
//!
//! Two schemes:
//!
//! - Ed25519. Jolt has no Ed25519 or SHA-512 inline, so verification runs in
//!   software (`curve25519-dalek`'s 64-bit backend on RV64).
//! - ECDSA P-256 over SHA-256, using Jolt's P-256 and SHA-256 inlines in the
//!   guest. See [`super::p256`].
//!
//! Signature checks dominate the cost of a policy, so each allowlisted key is
//! parsed (decompressed or checked on-curve) at most once per batch, on first use.

use alloc::vec::Vec;
use ed25519_dalek::{Signature, VerifyingKey};

use super::p256;
use super::Violation;
use crate::entry::Entry;
use crate::policy::{SignerKey, SignerRule};

enum Parsed {
    Ed25519(VerifyingKey),
    P256(p256::Key),
}

/// An allowlist with key IDs computed once and keys parsed on first use.
pub struct SignerKeys<'a> {
    rule: &'a SignerRule,
    ids: Vec<[u8; 32]>,
    parsed: Vec<Option<Parsed>>,
}

impl<'a> SignerKeys<'a> {
    pub fn new(rule: &'a SignerRule) -> Self {
        assert!(!rule.keys.is_empty());
        let ids: Vec<[u8; 32]> = rule.keys.iter().map(SignerKey::id).collect();
        assert!(
            ids.windows(2).all(|pair| pair[0] < pair[1]),
            "validated policy"
        );
        let mut parsed = Vec::with_capacity(ids.len());
        parsed.resize_with(ids.len(), || None);
        Self { rule, ids, parsed }
    }

    fn parsed(&mut self, index: usize) -> Result<&Parsed, Violation> {
        assert!(index < self.parsed.len());
        if self.parsed[index].is_none() {
            let parsed = match &self.rule.keys[index] {
                SignerKey::Ed25519(bytes) => VerifyingKey::from_bytes(bytes)
                    .map(Parsed::Ed25519)
                    .map_err(|_| Violation::SignerKeyInvalid)?,
                SignerKey::P256(bytes) => p256::Key::parse(bytes)
                    .map(Parsed::P256)
                    .ok_or(Violation::SignerKeyInvalid)?,
            };
            self.parsed[index] = Some(parsed);
        }
        Ok(self.parsed[index].as_ref().expect("set above"))
    }
}

/// Checks that `entry.signer` names an allowlisted key and its signature verifies.
///
/// Ed25519 uses strict verification: it rejects non-canonical `s`,
/// small-order `R`, and small-order (weak) keys, so a signature cannot be
/// mauled into another valid one. P-256 rejects high `s` for the same reason.
pub fn check(keys: &mut SignerKeys<'_>, entry: &Entry<'_>) -> Result<(), Violation> {
    let index = keys
        .ids
        .binary_search(&entry.signer)
        .map_err(|_| Violation::SignerNotAllowed)?;
    assert_eq!(keys.ids[index], entry.signer);

    let valid = match keys.parsed(index)? {
        Parsed::Ed25519(key) => {
            let signature = Signature::from_bytes(&entry.signature);
            key.verify_strict(entry.signed_message(), &signature)
                .is_ok()
        }
        Parsed::P256(key) => {
            p256::s_is_low(&entry.signature) && key.verify(entry.signed_message(), &entry.signature)
        }
    };
    if valid {
        Ok(())
    } else {
        Err(Violation::SignatureInvalid)
    }
}
