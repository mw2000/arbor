//! Bounded little-endian decoding and encoding for policy, entry, and state bytes.

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Why a byte string is not a valid policy, entry, or state encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecodeError {
    /// The input ended before a value was complete.
    Truncated,
    /// Bytes remained after the last value.
    TrailingBytes,
    /// A magic number or version byte did not match.
    BadHeader,
    /// A count or length exceeded its declared limit.
    TooLarge,
    /// A boolean was not 0 or 1, or an enum tag was unknown.
    BadTag,
    /// Items that must be strictly increasing were not (duplicates or disorder).
    NotCanonical,
    /// A value violated a structural constraint, such as min > max.
    Invalid,
}

/// A cursor over a byte slice that never reads past the end.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    #[cfg(test)]
    pub(crate) fn offset(&self) -> usize {
        self.offset
    }

    pub(crate) fn take(&mut self, count: usize) -> Result<&'a [u8], DecodeError> {
        let remaining = self.bytes.len() - self.offset;
        if count > remaining {
            return Err(DecodeError::Truncated);
        }
        let slice = &self.bytes[self.offset..self.offset + count];
        self.offset += count;
        assert!(self.offset <= self.bytes.len());
        Ok(slice)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    pub(crate) fn i64(&mut self) -> Result<i64, DecodeError> {
        Ok(i64::from_le_bytes(self.array()?))
    }

    pub(crate) fn bool(&mut self) -> Result<bool, DecodeError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DecodeError::BadTag),
        }
    }

    /// A count prefix of one byte, checked against `max` before any allocation.
    pub(crate) fn count_u8(&mut self, max: u32) -> Result<u32, DecodeError> {
        let count = u32::from(self.u8()?);
        if count > max {
            return Err(DecodeError::TooLarge);
        }
        Ok(count)
    }

    pub(crate) fn finish(self) -> Result<(), DecodeError> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes)
        }
    }
}

pub(crate) fn put_u8(out: &mut Vec<u8>, value: u8) {
    out.push(value);
}

pub(crate) fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(crate) fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(crate) fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(crate) fn put_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Encodes a count that the caller has already bounded to fit one byte.
pub(crate) fn put_count_u8(out: &mut Vec<u8>, count: usize) {
    let count = u8::try_from(count).expect("count bounded by a limit below 256");
    out.push(count);
}

/// True when `items` is strictly increasing by `key`: sorted with no duplicates.
pub(crate) fn strictly_increasing<T, K: Ord>(items: &[T], key: impl Fn(&T) -> K) -> bool {
    items.windows(2).all(|pair| key(&pair[0]) < key(&pair[1]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_rejects_reads_past_end_and_trailing_bytes() {
        let mut reader = Reader::new(&[1, 2, 3]);
        assert_eq!(reader.u16(), Ok(0x0201));
        assert_eq!(reader.u16(), Err(DecodeError::Truncated));
        // A failed read consumes nothing.
        assert_eq!(reader.offset(), 2);
        assert_eq!(reader.finish(), Err(DecodeError::TrailingBytes));
    }

    #[test]
    fn bool_accepts_only_zero_and_one() {
        assert_eq!(Reader::new(&[0]).bool(), Ok(false));
        assert_eq!(Reader::new(&[1]).bool(), Ok(true));
        assert_eq!(Reader::new(&[2]).bool(), Err(DecodeError::BadTag));
    }

    #[test]
    fn count_is_checked_against_limit_inclusively() {
        assert_eq!(Reader::new(&[16]).count_u8(16), Ok(16));
        assert_eq!(Reader::new(&[17]).count_u8(16), Err(DecodeError::TooLarge));
    }

    #[test]
    fn strictly_increasing_rejects_duplicates() {
        assert!(strictly_increasing(&[1, 2, 3], |x| *x));
        assert!(!strictly_increasing(&[1, 2, 2], |x| *x));
        assert!(!strictly_increasing(&[2, 1], |x| *x));
        assert!(strictly_increasing::<u8, u8>(&[], |x| *x));
    }
}
