//! Signed batch manifests: one signature vouches for many entries.
//!
//! A manifest is a log leaf of its own, placed directly before the entries it
//! covers. Layout, all integers little-endian:
//!
//! ```text
//! magic      8 bytes   "arbor/m1"
//! policy_id  32 bytes  the policy the signer vouches the entries satisfy
//! signer     32 bytes  key ID, as in an entry envelope
//! seq        u64       the signer's manifest sequence number: exactly previous + 1, from 1
//! time       u64       when the signer signed; no covered entry is later
//! count      u16       entries covered, 1 through the policy's entries_max
//! digest     32 bytes  link_count of the chain below
//! signature  64 bytes  over every byte before it, magic included
//! ```
//!
//! The digest chains the covered entries in order:
//! `link_0 = SHA-256("arbor/manifest/v1")` and
//! `link_i = SHA-256(link_{i-1} || entry_i)`, where `entry_i` is the whole
//! envelope. Each link is 32 bytes, so the split between link and entry is
//! unambiguous. A chain, unlike one hash over the list, is resumable from 32
//! bytes of state, so a manifest's entries may span proof batches.
//!
//! Soundness: the next `count` leaves after a manifest are its entries, so
//! coverage is a contiguous partition of the log. No entry is covered twice
//! and a manifest cannot cover part of a list. The per-signer sequence number
//! in the committed state rejects replayed, reordered, and skipped manifests.

use alloc::vec::Vec;

use crate::codec::{put_u16, put_u64, DecodeError, Reader};
use crate::entry::{SIGNATURE_BYTES, SIGNER_BYTES};
use crate::hash::{sha256, Hash};
use crate::policy::PolicyId;

/// First bytes of every manifest, and its signature domain separator.
pub const MANIFEST_MAGIC: [u8; 8] = *b"arbor/m1";
/// Bytes of a manifest, signature included.
pub const MANIFEST_BYTES: usize = 8 + 32 + SIGNER_BYTES + 8 + 8 + 2 + 32 + SIGNATURE_BYTES;
const MANIFEST_LINK_DOMAIN: &[u8] = b"arbor/manifest/v1";

/// A parsed manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Manifest<'a> {
    bytes: &'a [u8],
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

/// Extends the digest chain by one entry envelope.
pub fn link_next(link: &Hash, entry: &[u8]) -> Hash {
    sha256(&[link, entry])
}

/// The digest a manifest over `entries` must carry.
pub fn digest<E: AsRef<[u8]>>(entries: &[E]) -> Hash {
    entries
        .iter()
        .fold(link_start(), |link, entry| link_next(&link, entry.as_ref()))
}

/// Builds a signed manifest over `entries`. Used by signers and tests, not
/// the guest. Covered entries carry an all-zero signature of their own; build
/// them with `EntryBuilder::build(signer, |_| [0; 64])`.
pub fn build_manifest<E: AsRef<[u8]>>(
    policy_id: &PolicyId,
    signer: &[u8; SIGNER_BYTES],
    seq: u64,
    time: u64,
    entries: &[E],
    sign: impl FnOnce(&[u8]) -> [u8; SIGNATURE_BYTES],
) -> Vec<u8> {
    let count = u16::try_from(entries.len()).expect("manifest count fits u16");
    let mut out = Vec::with_capacity(MANIFEST_BYTES);
    out.extend_from_slice(&MANIFEST_MAGIC);
    out.extend_from_slice(&policy_id.0);
    out.extend_from_slice(signer);
    put_u64(&mut out, seq);
    put_u64(&mut out, time);
    put_u16(&mut out, count);
    out.extend_from_slice(&digest(entries));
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
        let entries = [b"one".to_vec(), b"two".to_vec()];
        let bytes = build_manifest(&PolicyId([7; 32]), &[9; 32], 3, 50, &entries, |_| [1; 64]);
        let manifest = Manifest::parse(&bytes).unwrap();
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
    fn digest_binds_order_and_boundaries() {
        // Catches: an order-independent digest (XOR or sum of hashes), and
        // hashing the concatenation, where moving bytes across entries is free.
        let ab = digest(&[b"a".to_vec(), b"bc".to_vec()]);
        assert_ne!(ab, digest(&[b"bc".to_vec(), b"a".to_vec()]));
        assert_ne!(ab, digest(&[b"ab".to_vec(), b"c".to_vec()]));
        assert_ne!(ab, digest(&[b"abc".to_vec()]));
        assert_ne!(digest::<&[u8]>(&[]), digest(&[b"".to_vec()]));
    }
}
