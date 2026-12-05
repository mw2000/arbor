//! Signed batch manifests: one signature vouches for many entries.
//!
//! A manifest is a log leaf of its own, placed directly before the entries it
//! covers. Layout, all integers little-endian:
//!
//! ```text
//! magic      8 bytes   "arbor/m3"
//! origin_id  32 bytes  OriginId of the log the manifest is for
//! policy_id  32 bytes  the policy the signer vouches the entries satisfy
//! signer     32 bytes  key ID, as in an entry envelope
//! seq        u64       the signer's sequence number, shared with its signed entries:
//!                      exactly its last one + 1 (signed entries may skip numbers)
//! time       u64       when the signer signed; no covered entry is later
//! count      u16       entries covered, 1 through the policy's entries_max
//! digest     32 bytes  link_count of the chain below
//! signature  64 bytes  over every byte before it, magic included
//! ```
//!
//! The digest chains the log leaves of the covered entries in order. In a
//! committed log each leaf is `c_i = commit_entry(nonce_i, entry_i)`, the
//! 32-byte commitment the guest already computes to append the entry:
//!
//! ```text
//! link_0 = SHA-256("arbor/manifest/v2")
//! link_i = SHA-256-compress(state = link_{i-1}, block = c_i || 0^32)
//! ```
//!
//! One raw compression per entry, with no padding block: the count is signed,
//! so the chain has a fixed length and needs no length strengthening, and it
//! is collision resistant whenever the SHA-256 compression function is. The
//! chain resumes from 32 bytes of state, so a manifest may span proof batches.
//!
//! The commitment binds the entry and its nonce, so a signer that signs the
//! chain over `c_1..c_n` vouches for exactly the entries behind them. A signer
//! must compute each `c_i` itself from an entry it approves (the nonce may come
//! from the operator), never sign commitments it cannot open. Callers of
//! [`crate::Checker`] must pass the true leaf commitment with every entry (see
//! [`crate::CommittedLeaf`]); the guest passes the very value it appends.
//! Manifests are therefore available only in committed logs.
//!
//! Soundness: the next `count` leaves after a manifest are its entries, so
//! coverage is a contiguous partition of the log. No entry is covered twice
//! and a manifest cannot cover part of a list. The per-signer sequence number
//! in the committed state rejects replayed, reordered, and skipped manifests,
//! and the origin ID rejects a manifest signed for another log. Covered
//! entries carry sequence number 0: the manifest's number orders them.

use alloc::vec::Vec;

use crate::codec::{put_u16, put_u64, DecodeError, Reader};
use crate::entry::{SIGNATURE_BYTES, SIGNER_BYTES};
use crate::hash::{sha256, Hash};
use crate::policy::{OriginId, PolicyId};

/// First bytes of every manifest, and its signature domain separator.
pub const MANIFEST_MAGIC: [u8; 8] = *b"arbor/m3";
/// Bytes of a manifest, signature included.
pub const MANIFEST_BYTES: usize = 8 + 32 + 32 + SIGNER_BYTES + 8 + 8 + 2 + 32 + SIGNATURE_BYTES;
const MANIFEST_LINK_DOMAIN: &[u8] = b"arbor/manifest/v2";

/// A parsed manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Manifest<'a> {
    bytes: &'a [u8],
    pub origin_id: OriginId,
    pub policy_id: PolicyId,
    pub signer: [u8; SIGNER_BYTES],
    pub seq: u64,
    pub time: u64,
    pub count: u16,
    pub digest: Hash,
    pub signature: [u8; SIGNATURE_BYTES],
}

impl<'a> Manifest<'a> {
    /// True when `bytes` claims to be a manifest. Says nothing about validity.
    pub fn is_manifest(bytes: &[u8]) -> bool {
        bytes.starts_with(&MANIFEST_MAGIC)
    }

    /// Parses a manifest of exactly [`MANIFEST_BYTES`] bytes.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        if bytes.len() > MANIFEST_BYTES {
            return Err(DecodeError::TrailingBytes);
        }
        let mut reader = Reader::new(bytes);
        if reader.array::<8>()? != MANIFEST_MAGIC {
            return Err(DecodeError::BadHeader);
        }
        let manifest = Self {
            bytes,
            origin_id: OriginId(reader.array()?),
            policy_id: PolicyId(reader.array()?),
            signer: reader.array()?,
            seq: reader.u64()?,
            time: reader.u64()?,
            count: reader.u16()?,
            digest: reader.array()?,
            signature: reader.array()?,
        };
        reader.finish()?;
        assert_eq!(bytes.len(), MANIFEST_BYTES);
        Ok(manifest)
    }

    /// The bytes the signature covers: everything before the signature.
    pub fn signed_message(&self) -> &'a [u8] {
        assert_eq!(self.bytes.len(), MANIFEST_BYTES);
        &self.bytes[..MANIFEST_BYTES - SIGNATURE_BYTES]
    }
}

/// The digest chain's starting link.
pub fn link_start() -> Hash {
    sha256(&[MANIFEST_LINK_DOMAIN])
}

/// Extends the digest chain by one entry's leaf commitment.
pub fn link_next(link: &Hash, commitment: &Hash) -> Hash {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(commitment);
    crate::hash::compress(link, &block)
}

/// The digest a manifest over entries with leaf commitments `commitments` must carry.
pub fn digest(commitments: &[Hash]) -> Hash {
    commitments.iter().fold(link_start(), |link, commitment| {
        link_next(&link, commitment)
    })
}

/// Builds a signed manifest over entries with leaf commitments `commitments`.
/// Used by signers and tests, not the guest. Covered entries carry an all-zero
/// signature of their own; build them with `EntryBuilder::build(signer, |_| [0; 64])`.
pub fn build_manifest(
    origin_id: &OriginId,
    policy_id: &PolicyId,
    signer: &[u8; SIGNER_BYTES],
    seq: u64,
    time: u64,
    commitments: &[Hash],
    sign: impl FnOnce(&[u8]) -> [u8; SIGNATURE_BYTES],
) -> Vec<u8> {
    let count = u16::try_from(commitments.len()).expect("manifest count fits u16");
    let mut out = Vec::with_capacity(MANIFEST_BYTES);
    out.extend_from_slice(&MANIFEST_MAGIC);
    out.extend_from_slice(&origin_id.0);
    out.extend_from_slice(&policy_id.0);
    out.extend_from_slice(signer);
    put_u64(&mut out, seq);
    put_u64(&mut out, time);
    put_u16(&mut out, count);
    out.extend_from_slice(&digest(commitments));
    let signature = sign(&out);
    out.extend_from_slice(&signature);
    assert_eq!(out.len(), MANIFEST_BYTES);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_rejects_wrong_lengths() {
        let entries = [[1u8; 32], [2u8; 32]];
        let bytes = build_manifest(
            &OriginId([5; 32]),
            &PolicyId([7; 32]),
            &[9; 32],
            3,
            50,
            &entries,
            |_| [1; 64],
        );
        let manifest = Manifest::parse(&bytes).unwrap();
        assert_eq!(manifest.origin_id, OriginId([5; 32]));
        assert_eq!(manifest.policy_id, PolicyId([7; 32]));
        assert_eq!((manifest.seq, manifest.time, manifest.count), (3, 50, 2));
        assert_eq!(manifest.digest, digest(&entries));
        assert_eq!(manifest.signed_message().len(), MANIFEST_BYTES - 64);
        for len in 0..bytes.len() {
            assert!(Manifest::parse(&bytes[..len]).is_err());
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(Manifest::parse(&longer), Err(DecodeError::TrailingBytes));
    }

    #[test]
    fn digest_binds_order_count_and_every_byte() {
        // Catches: an order-independent digest (XOR or sum), dropping or
        // repeating a link, and ignoring part of a commitment.
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let ab = digest(&[a, b]);
        assert_ne!(ab, digest(&[b, a]));
        assert_ne!(ab, digest(&[a]));
        assert_ne!(ab, digest(&[a, b, b]));
        assert_ne!(digest(&[]), digest(&[[0; 32]]));
        for byte in 0..32 {
            let mut c = b;
            c[byte] ^= 0x80;
            assert_ne!(ab, digest(&[a, c]), "byte {byte}");
        }
    }

    #[test]
    fn compression_matches_the_sha256_definition() {
        // SHA-256("abc") is one compression from the IV over the padded block.
        let iv: Hash = [
            0x6a, 0x09, 0xe6, 0x67, 0xbb, 0x67, 0xae, 0x85, 0x3c, 0x6e, 0xf3, 0x72, 0xa5, 0x4f,
            0xf5, 0x3a, 0x51, 0x0e, 0x52, 0x7f, 0x9b, 0x05, 0x68, 0x8c, 0x1f, 0x83, 0xd9, 0xab,
            0x5b, 0xe0, 0xcd, 0x19,
        ];
        let mut block = [0u8; 64];
        block[..3].copy_from_slice(b"abc");
        block[3] = 0x80;
        block[63] = 24;
        assert_eq!(crate::hash::compress(&iv, &block), sha256(&[b"abc"]));
    }
}
