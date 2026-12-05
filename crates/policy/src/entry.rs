//! The signed entry envelope that policed log leaves use.
//!
//! Layout, all integers little-endian:
//!
//! ```text
//! magic        8 bytes   "arbor/e2"
//! origin_id    32 bytes  OriginId of the log the entry is for
//! seq          u64       the signer's sequence number, shared with its manifests: above
//!                        its last one (gaps allowed); 0 for an entry a manifest covers
//! timestamp    u64       seconds (or any unit the policy's window uses)
//! signer       32 bytes  key ID: the Ed25519 public key, or a hash of a P-256 key
//! field_count  u8        at most ENTRY_FIELDS_MAX
//! fields       field_count x { tag: u16, len: u16, value: [u8; len] }, tags strictly increasing
//! signature    64 bytes  over every byte before it, magic included
//! ```
//!
//! The magic doubles as the signature domain separator: a key's signatures for
//! other protocols cannot be replayed as entries because the signed message
//! always starts with it. The origin ID binds the entry to one log, and the
//! sequence number, which must exceed the signer's last one in the committed
//! state, lets a signed entry be appended only once. Tags are strictly increasing so each
//! entry has exactly one encoding and a field cannot appear twice.

use alloc::vec::Vec;

use crate::codec::{put_count_u8, put_u16, put_u64, strictly_increasing, DecodeError, Reader};
use crate::policy::OriginId;
use crate::{ENTRY_BYTES_MAX, ENTRY_FIELDS_MAX};

/// First bytes of every entry envelope, and the signature domain separator.
pub const ENTRY_MAGIC: [u8; 8] = *b"arbor/e2";
/// Bytes before the first field: magic, origin, seq, timestamp, signer, field count.
pub const ENTRY_HEADER_BYTES: usize = 8 + 32 + 8 + 8 + SIGNER_BYTES + 1;
/// Bytes of a signer key ID. See `SignerKey::id`.
pub const SIGNER_BYTES: usize = 32;
/// Bytes of a signature.
pub const SIGNATURE_BYTES: usize = 64;

/// One tagged field of an entry. The value borrows from the entry bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Field<'a> {
    pub tag: u16,
    pub value: &'a [u8],
}

/// A parsed, borrowed view of an entry envelope.
///
/// Parsing checks structure only (bounds, ordering, exact length). Whether the
/// signature is valid and the signer allowed is the signer rule's job.
#[derive(Clone, Debug)]
pub struct Entry<'a> {
    bytes: &'a [u8],
    pub origin_id: OriginId,
    pub seq: u64,
    pub timestamp: u64,
    pub signer: [u8; SIGNER_BYTES],
    pub signature: [u8; SIGNATURE_BYTES],
    fields: [Field<'a>; ENTRY_FIELDS_MAX as usize],
    field_count: u32,
}

impl<'a> Entry<'a> {
    /// Parses an envelope, rejecting anything not in canonical form.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        if bytes.len() > ENTRY_BYTES_MAX as usize {
            return Err(DecodeError::TooLarge);
        }
        let mut reader = Reader::new(bytes);
        if reader.array::<8>()? != ENTRY_MAGIC {
            return Err(DecodeError::BadHeader);
        }
        let origin_id = OriginId(reader.array()?);
        let seq = reader.u64()?;
        let timestamp = reader.u64()?;
        let signer = reader.array::<SIGNER_BYTES>()?;
        let field_count = reader.count_u8(ENTRY_FIELDS_MAX)?;

        let mut fields = [Field::default(); ENTRY_FIELDS_MAX as usize];
        for slot in fields.iter_mut().take(field_count as usize) {
            let tag = reader.u16()?;
            let len = reader.u16()?;
            *slot = Field {
                tag,
                value: reader.take(usize::from(len))?,
            };
        }
        let fields_parsed = &fields[..field_count as usize];
        if !strictly_increasing(fields_parsed, |field| field.tag) {
            return Err(DecodeError::NotCanonical);
        }

        let signature = reader.array::<SIGNATURE_BYTES>()?;
        reader.finish()?;
        Ok(Self {
            bytes,
            origin_id,
            seq,
            timestamp,
            signer,
            signature,
            fields,
            field_count,
        })
    }

    /// The whole envelope: the exact leaf bytes appended to the log.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The bytes the signature covers: everything before the signature.
    pub fn signed_message(&self) -> &'a [u8] {
        assert!(self.bytes.len() >= SIGNATURE_BYTES);
        &self.bytes[..self.bytes.len() - SIGNATURE_BYTES]
    }

    pub fn fields(&self) -> &[Field<'a>] {
        &self.fields[..self.field_count as usize]
    }

    /// The field with `tag`, found by binary search over the sorted tags.
    pub fn field(&self, tag: u16) -> Option<&'a [u8]> {
        let fields = self.fields();
        fields
            .binary_search_by_key(&tag, |field| field.tag)
            .ok()
            .map(|index| fields[index].value)
    }
}

/// Builds canonical entry envelopes. Used by operators and tests, not the guest.
#[derive(Clone, Debug)]
pub struct EntryBuilder {
    origin_id: OriginId,
    seq: u64,
    timestamp: u64,
    fields: Vec<(u16, Vec<u8>)>,
}

impl EntryBuilder {
    /// An entry for the log `origin_id`, its signer's `seq`th signed message
    /// (0 for an entry a manifest covers), at `timestamp`.
    pub fn new(origin_id: OriginId, seq: u64, timestamp: u64) -> Self {
        Self {
            origin_id,
            seq,
            timestamp,
            fields: Vec::new(),
        }
    }

    /// Sets the sequence number, for a builder made before it was known.
    pub fn with_seq(mut self, seq: u64) -> Self {
        self.seq = seq;
        self
    }

    /// Adds a field. Fields may be added in any order; a repeated tag replaces
    /// the earlier value so the output stays canonical.
    pub fn field(mut self, tag: u16, value: impl Into<Vec<u8>>) -> Self {
        let value = value.into();
        assert!(
            value.len() <= usize::from(u16::MAX),
            "field value exceeds u16 length"
        );
        match self.fields.binary_search_by_key(&tag, |(t, _)| *t) {
            Ok(index) => self.fields[index].1 = value,
            Err(index) => self.fields.insert(index, (tag, value)),
        }
        self
    }

    /// The bytes a signer must sign for `signer`: the envelope without its signature.
    pub fn message(&self, signer: &[u8; SIGNER_BYTES]) -> Vec<u8> {
        assert!(
            self.fields.len() <= ENTRY_FIELDS_MAX as usize,
            "too many fields"
        );
        let mut out = Vec::new();
        out.extend_from_slice(&ENTRY_MAGIC);
        out.extend_from_slice(&self.origin_id.0);
        put_u64(&mut out, self.seq);
        put_u64(&mut out, self.timestamp);
        out.extend_from_slice(signer);
        put_count_u8(&mut out, self.fields.len());
        for (tag, value) in &self.fields {
            put_u16(&mut out, *tag);
            put_u16(
                &mut out,
                u16::try_from(value.len()).expect("checked in field()"),
            );
            out.extend_from_slice(value);
        }
        out
    }

    /// Adds an approval as field `tag`, which must be the largest tag: the
    /// approver signs every byte before that field, for initiator `signer`.
    /// Add every other field first. See [`crate::rules::controls`].
    pub fn approve(
        mut self,
        tag: u16,
        signer: &[u8; SIGNER_BYTES],
        approver: &[u8; SIGNER_BYTES],
        sign: impl FnOnce(&[u8]) -> [u8; SIGNATURE_BYTES],
    ) -> Self {
        use crate::rules::controls::{approval_message, APPROVAL_BYTES};
        self = self.field(tag, [0; APPROVAL_BYTES]);
        assert_eq!(
            self.fields.last().map(|(t, _)| *t),
            Some(tag),
            "approval must be last"
        );
        let message = self.message(signer);
        let prefix = &message[..message.len() - APPROVAL_BYTES - 4];
        let signature = sign(&approval_message(prefix));
        let mut value = Vec::with_capacity(APPROVAL_BYTES);
        value.extend_from_slice(approver);
        value.extend_from_slice(&signature);
        self.field(tag, value)
    }

    /// Signs the envelope with `sign` and returns the leaf bytes.
    pub fn build(
        &self,
        signer: &[u8; SIGNER_BYTES],
        sign: impl FnOnce(&[u8]) -> [u8; SIGNATURE_BYTES],
    ) -> Vec<u8> {
        let mut out = self.message(signer);
        let signature = sign(&out);
        out.extend_from_slice(&signature);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        EntryBuilder::new(OriginId([0x11; 32]), 3, 7)
            .field(9, b"nine".to_vec())
            .field(2, b"two".to_vec())
            .build(&[0xAA; 32], |_| [0x55; 64])
    }

    #[test]
    fn round_trips_and_sorts_fields() {
        let bytes = sample();
        let entry = Entry::parse(&bytes).unwrap();
        assert_eq!(entry.origin_id, OriginId([0x11; 32]));
        assert_eq!(entry.seq, 3);
        assert_eq!(entry.timestamp, 7);
        assert_eq!(entry.signer, [0xAA; 32]);
        assert_eq!(entry.signature, [0x55; 64]);
        assert_eq!(entry.fields().len(), 2);
        assert_eq!(entry.fields()[0].tag, 2);
        assert_eq!(entry.field(9), Some(&b"nine"[..]));
        assert_eq!(entry.field(3), None);
        assert_eq!(entry.signed_message().len(), bytes.len() - 64);
    }

    #[test]
    fn rejects_every_truncation_and_any_trailing_byte() {
        let bytes = sample();
        for len in 0..bytes.len() {
            assert!(
                Entry::parse(&bytes[..len]).is_err(),
                "prefix of {len} bytes parsed"
            );
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            Entry::parse(&longer).unwrap_err(),
            DecodeError::TrailingBytes
        );
    }

    #[test]
    fn rejects_duplicate_and_unsorted_tags() {
        // Hand-encode two fields with tags (5, 5) and then (6, 5).
        for tags in [[5u16, 5u16], [6, 5]] {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&ENTRY_MAGIC);
            bytes.extend_from_slice(&[0; 32]);
            put_u64(&mut bytes, 1);
            put_u64(&mut bytes, 1);
            bytes.extend_from_slice(&[0; 32]);
            bytes.push(2);
            for tag in tags {
                put_u16(&mut bytes, tag);
                put_u16(&mut bytes, 1);
                bytes.push(b'x');
            }
            bytes.extend_from_slice(&[0; 64]);
            assert_eq!(Entry::parse(&bytes).unwrap_err(), DecodeError::NotCanonical);
        }
    }

    #[test]
    fn rejects_wrong_magic_and_too_many_fields() {
        let mut bytes = sample();
        bytes[0] ^= 1;
        assert_eq!(Entry::parse(&bytes).unwrap_err(), DecodeError::BadHeader);

        // Version 1 envelopes, which name no log and no sequence, are refused.
        let mut bytes = sample();
        bytes[7] = b'1';
        assert_eq!(Entry::parse(&bytes).unwrap_err(), DecodeError::BadHeader);

        let mut bytes = sample();
        bytes[ENTRY_HEADER_BYTES - 1] = (ENTRY_FIELDS_MAX + 1) as u8;
        assert_eq!(Entry::parse(&bytes).unwrap_err(), DecodeError::TooLarge);
    }

    #[test]
    fn size_limit_is_inclusive() {
        let fixed = ENTRY_HEADER_BYTES + 4 + 64;
        let at_limit = EntryBuilder::new(OriginId([0; 32]), 1, 0)
            .field(1, alloc::vec![0u8; ENTRY_BYTES_MAX as usize - fixed])
            .build(&[0; 32], |_| [0; 64]);
        assert_eq!(at_limit.len(), ENTRY_BYTES_MAX as usize);
        assert!(Entry::parse(&at_limit).is_ok());

        let over = EntryBuilder::new(OriginId([0; 32]), 1, 0)
            .field(1, alloc::vec![0u8; ENTRY_BYTES_MAX as usize - fixed + 1])
            .build(&[0; 32], |_| [0; 64]);
        assert_eq!(Entry::parse(&over).unwrap_err(), DecodeError::TooLarge);
    }
}
