//! Signer rule: every entry is signed by an allowlisted key.
//!
//! Three schemes:
//!
//! - Ed25519. Jolt has no Ed25519 or SHA-512 inline, so verification runs in
//!   software (`curve25519-dalek`'s 64-bit backend on RV64).
//! - ECDSA P-256 over SHA-256, using Jolt's P-256 and SHA-256 inlines in the
//!   guest. See [`super::p256`].
//! - ECDSA secp256k1 over SHA-256, using Jolt's secp256k1 inlines, the
//!   cheapest of the three in the guest. See [`super::secp256k1`].
//!
//! Signature checks dominate the cost of a policy, so each allowlisted key is
//! parsed (decompressed or checked on-curve) at most once per batch, on first use.

use alloc::vec::Vec;
use ed25519_dalek::{Signature, VerifyingKey};

use super::Violation;
use super::{p256, secp256k1};
use crate::entry::Entry;
use crate::policy::{SignerKey, SignerRule};

enum Parsed {
    Ed25519(VerifyingKey),
    P256(p256::Key),
    Secp256k1(secp256k1::Key),
}

/// An allowlist with key IDs computed once and keys parsed on first use.
pub struct SignerKeys {
    keys: Vec<SignerKey>,
    ids: Vec<[u8; 32]>,
    parsed: Vec<Option<Parsed>>,
}

impl SignerKeys {
    pub fn new(rule: &SignerRule) -> Self {
        assert!(!rule.keys.is_empty());
        let ids: Vec<[u8; 32]> = rule.keys.iter().map(SignerKey::id).collect();
        assert!(
            ids.windows(2).all(|pair| pair[0] < pair[1]),
            "validated policy"
        );
        let mut parsed = Vec::with_capacity(ids.len());
        parsed.resize_with(ids.len(), || None);
        Self {
            keys: rule.keys.clone(),
            ids,
            parsed,
        }
    }

    fn parsed(&mut self, index: usize) -> Result<&Parsed, Violation> {
        assert!(index < self.parsed.len());
        if self.parsed[index].is_none() {
            let parsed = match &self.keys[index] {
                SignerKey::Ed25519(bytes) => VerifyingKey::from_bytes(bytes)
                    .map(Parsed::Ed25519)
                    .map_err(|_| Violation::SignerKeyInvalid)?,
                SignerKey::P256(bytes) => p256::Key::parse(bytes)
                    .map(Parsed::P256)
                    .ok_or(Violation::SignerKeyInvalid)?,
                SignerKey::Secp256k1(bytes) => secp256k1::Key::parse(bytes)
                    .map(Parsed::Secp256k1)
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
pub fn check(keys: &mut SignerKeys, entry: &Entry<'_>) -> Result<(), Violation> {
    verify(
        keys,
        &entry.signer,
        entry.signed_message(),
        &entry.signature,
    )
}

/// Checks that `signer` is allowlisted and `signature` over `message` verifies
/// under its key. Entries and manifests share it.
pub fn verify(
    keys: &mut SignerKeys,
    signer: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), Violation> {
    let index = keys
        .ids
        .binary_search(signer)
        .map_err(|_| Violation::SignerNotAllowed)?;
    assert_eq!(&keys.ids[index], signer);

    let valid = match keys.parsed(index)? {
        Parsed::Ed25519(key) => key
            .verify_strict(message, &Signature::from_bytes(signature))
            .is_ok(),
        Parsed::P256(key) => p256::s_is_low(signature) && key.verify(message, signature),
        Parsed::Secp256k1(key) => secp256k1::s_is_low(signature) && key.verify(message, signature),
    };
    if valid {
        Ok(())
    } else {
        Err(Violation::SignatureInvalid)
    }
}
