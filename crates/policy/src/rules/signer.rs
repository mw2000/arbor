//! Signer rule: every entry is signed by an allowlisted key.
//!
//! Jolt has no Ed25519 inline, so verification runs in software
//! (`curve25519-dalek`'s 64-bit backend on RV64). It is the most expensive rule
//! by far, so each allowlisted key is decompressed at most once per batch
//! instead of once per entry.

use alloc::vec;
use alloc::vec::Vec;
use ed25519_dalek::{Signature, VerifyingKey};

use super::Violation;
use crate::entry::Entry;
use crate::policy::{SignatureScheme, SignerRule};

/// An allowlist with keys decompressed on first use.
pub struct SignerKeys<'a> {
    rule: &'a SignerRule,
    keys: Vec<Option<VerifyingKey>>,
}

impl<'a> SignerKeys<'a> {
    pub fn new(rule: &'a SignerRule) -> Self {
        assert!(!rule.keys.is_empty());
        assert_eq!(rule.scheme, SignatureScheme::Ed25519);
        Self {
            rule,
            keys: vec![None; rule.keys.len()],
        }
    }

    fn key(&mut self, index: usize) -> Result<&VerifyingKey, Violation> {
        assert!(index < self.keys.len());
        if self.keys[index].is_none() {
            let key = VerifyingKey::from_bytes(&self.rule.keys[index])
                .map_err(|_| Violation::SignerKeyInvalid)?;
            self.keys[index] = Some(key);
        }
        Ok(self.keys[index].as_ref().expect("set above"))
    }
}

/// Checks that `entry.signer` is allowlisted and its signature verifies.
///
/// Uses strict verification: rejects non-canonical `s`, small-order `R`, and
/// small-order (weak) keys, so a signature cannot be mauled into another valid one.
pub fn check(keys: &mut SignerKeys<'_>, entry: &Entry<'_>) -> Result<(), Violation> {
    let index = keys
        .rule
        .keys
        .binary_search(&entry.signer)
        .map_err(|_| Violation::SignerNotAllowed)?;
    assert_eq!(keys.rule.keys[index], entry.signer);

    let key = keys.key(index)?;
    let signature = Signature::from_bytes(&entry.signature);
    key.verify_strict(entry.signed_message(), &signature)
        .map_err(|_| Violation::SignatureInvalid)
}
