use crate::{Hash, HASH_BYTES};

/// SHA-256 over the concatenation of `parts`.
pub(crate) fn sha256_parts(parts: &[&[u8]]) -> Hash {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize()
}

pub(crate) const BLOCK_BYTES: usize = 64;
pub(crate) const BLOCK_WORDS: usize = BLOCK_BYTES / 8;
const LENGTH_WORD: usize = BLOCK_WORDS - 1;

/// SHA-256 initial hash value (FIPS 180-4 section 5.3.3).
const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// A compression function over 64-byte blocks held as eight little-endian
/// `u64` words (the byte layout both Jolt inlines read).
pub(crate) trait Compress {
    /// Absorbs one block that holds `block_len` input bytes: 64, except a
    /// final partial block, zero-padded, in hashes that need its length.
    fn compress(&mut self, block: &[u64; BLOCK_WORDS], block_len: usize);
}

/// Assembles a byte stream into 64-byte blocks of little-endian `u64`
/// words and hands each full block to its compression function.
///
/// Inside the guest every byte load or store is several instructions, and
/// the SDK hashers copy input into their buffers one byte at a time. This
/// one reads the 8-byte-aligned middle of each input as words and shifts
/// them to the block's byte offset, so a 32-byte digest costs four word
/// moves.
///
/// Invariant: in the partially filled word `block[block_len / 8]`, the bytes
/// at and above `block_len % 8` are zero, so a later byte or word ORs in.
#[repr(C, align(8))]
pub(crate) struct Blocks<C> {
    pub(crate) block: [u64; BLOCK_WORDS],
    pub(crate) block_len: usize,
    pub(crate) total_len: u64,
    pub(crate) core: C,
}

impl<C: Compress> Blocks<C> {
    pub(crate) fn with_core(core: C) -> Self {
        Self {
            block: [0; BLOCK_WORDS],
            block_len: 0,
            total_len: 0,
            core,
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        assert!(self.block_len < BLOCK_BYTES);
        // SAFETY: every bit pattern is a valid `u64`, and `align_to` only
        // puts correctly aligned, in-bounds words in the middle slice.
        let (head, words, tail) = unsafe { data.align_to::<u64>() };
        assert_eq!(head.len() + words.len() * 8 + tail.len(), data.len());
        for byte in head {
            self.push_byte(*byte);
        }
        for word in words {
            self.push_word(u64::from_le(*word));
        }
        for byte in tail {
            self.push_byte(*byte);
        }
        self.total_len += data.len() as u64;
        assert!(self.block_len < BLOCK_BYTES);
    }

    pub(crate) fn push_byte(&mut self, byte: u8) {
        assert!(self.block_len < BLOCK_BYTES);
        let index = self.block_len / 8;
        let shift = (self.block_len % 8) * 8;
        if shift == 0 {
            self.block[index] = u64::from(byte);
        } else {
            self.block[index] |= u64::from(byte) << shift;
        }
        self.block_len += 1;
        if self.block_len == BLOCK_BYTES {
            self.compress();
        }
    }

    /// Appends the 8 bytes of `word` (little-endian) at any byte offset.
    fn push_word(&mut self, word: u64) {
        assert!(self.block_len < BLOCK_BYTES);
        let index = self.block_len / 8;
        let shift = (self.block_len % 8) * 8;
        self.block_len += 8;
        if shift == 0 {
            self.block[index] = word;
            if self.block_len == BLOCK_BYTES {
                self.compress();
            }
            return;
        }
        self.block[index] |= word << shift;
        let carry = word >> (64 - shift);
        if self.block_len < BLOCK_BYTES {
            self.block[index + 1] = carry;
            return;
        }
        let carried_len = self.block_len - BLOCK_BYTES;
        assert!(carried_len > 0 && carried_len < 8);
        self.compress();
        self.block[0] = carry;
        self.block_len = carried_len;
    }

    /// Compresses the current block as a full one.
    pub(crate) fn compress(&mut self) {
        self.core.compress(&self.block, BLOCK_BYTES);
        self.block_len = 0;
    }
}

/// SHA-256 chaining state, 8-byte aligned as the `SHA256_INLINE`
/// instruction requires.
#[repr(C, align(8))]
pub(crate) struct Sha256State([u32; 8]);

impl Compress for Sha256State {
    fn compress(&mut self, block: &[u64; BLOCK_WORDS], block_len: usize) {
        assert_eq!(block_len, BLOCK_BYTES);
        compress_block(&mut self.0, block);
    }
}

/// Streaming SHA-256 over [`Blocks`]: the Jolt `SHA256_INLINE` instruction
/// in the guest, `sha2::compress256` natively, the same driver for both.
pub(crate) type Sha256 = Blocks<Sha256State>;

impl Blocks<Sha256State> {
    pub(crate) fn new() -> Self {
        Self::with_core(Sha256State(SHA256_IV))
    }

    pub(crate) fn finalize(mut self) -> Hash {
        let bit_len = self.total_len.wrapping_mul(8);
        self.push_byte(0x80);
        let mut zero_from = self.block_len.div_ceil(8);
        if self.block_len > LENGTH_WORD * 8 {
            self.block[zero_from..].fill(0);
            self.compress();
            zero_from = 0;
        }
        assert!(self.block_len <= LENGTH_WORD * 8);
        self.block[zero_from..LENGTH_WORD].fill(0);
        // The block's last 8 bytes hold the bit length, big-endian.
        self.block[LENGTH_WORD] = bit_len.swap_bytes();
        self.compress();
        self.digest()
    }

    fn digest(&self) -> Hash {
        let mut out = [0u8; HASH_BYTES];
        // Measured at the pinned Jolt rev: `as_chunks_mut` here compiles to
        // about 590 more guest cycles per hash.
        #[allow(clippy::chunks_exact_to_as_chunks)]
        for (bytes, word) in out.chunks_exact_mut(4).zip(self.core.0) {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// Starts an empty hasher with `prefix || digests`, each word shifted
    /// one byte up, and returns the top byte of the last digest. The words
    /// fill the block from the start: at most 64 bytes of digests.
    fn fill_shifted(&mut self, prefix: u8, digests: &[&Hash]) -> u64 {
        assert_eq!(self.total_len, 0);
        assert!(digests.len() * HASH_BYTES <= BLOCK_BYTES);
        let mut carry = u64::from(prefix);
        let words = digests.iter().flat_map(|digest| digest.as_chunks::<8>().0);
        for (slot, bytes) in self.block.iter_mut().zip(words) {
            let word = u64::from_le_bytes(*bytes);
            *slot = carry | (word << 8);
            carry = word >> 56;
        }
        carry
    }

    /// Finishes a hash of `total_len` bytes whose last byte, `carry`, opens
    /// a block that has room for the padding: words `total_len / 8 ..` of
    /// the current block (a fresh one after [`Self::compress`]).
    fn finish_carry(mut self, carry: u64, total_len: usize) -> Hash {
        const PAD_BYTE: u64 = 0x80;
        let index = (total_len % BLOCK_BYTES) / 8;
        assert_eq!(total_len % 8, 1);
        assert!(index < LENGTH_WORD);
        self.block[index] = carry | (PAD_BYTE << 8);
        self.block[index + 1..LENGTH_WORD].fill(0);
        self.block[LENGTH_WORD] = (total_len as u64 * 8).swap_bytes();
        self.compress();
        self.digest()
    }
}

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
fn compress_block(state: &mut [u32; 8], block: &[u64; BLOCK_WORDS]) {
    // SAFETY: `state` is an 8-byte-aligned `Sha256State` and `block` a
    // `u64` array, valid for 32 and 64 bytes, and they do not overlap, as
    // the instruction requires. Little-endian words hold the block's bytes
    // in stream order, which is the layout the instruction reads.
    unsafe {
        core::arch::asm!(
            ".insn r {opcode}, {funct3}, {funct7}, x0, {rs1}, {rs2}",
            opcode = const jolt_inlines_sha2::INLINE_OPCODE,
            funct3 = const jolt_inlines_sha2::SHA256_FUNCT3,
            funct7 = const jolt_inlines_sha2::SHA256_FUNCT7,
            rs1 = in(reg) state.as_mut_ptr(),
            rs2 = in(reg) block.as_ptr(),
            options(nostack)
        );
    }
}

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
fn compress_block(state: &mut [u32; 8], block: &[u64; BLOCK_WORDS]) {
    let mut bytes = [0u8; BLOCK_BYTES];
    for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(block) {
        *chunk = word.to_le_bytes();
    }
    sha2::compress256(state, &[bytes.into()]);
}

/// RFC 6962 internal node hash: SHA256(0x01 || left || right).
///
/// The 65-byte preimage always pads to two blocks, built here as words.
pub fn hash_node(left: &Hash, right: &Hash) -> Hash {
    const NODE_PREFIX: u8 = 0x01;
    let mut hasher = Sha256::new();
    let carry = hasher.fill_shifted(NODE_PREFIX, &[left, right]);
    hasher.compress();
    hasher.finish_carry(carry, 1 + 2 * HASH_BYTES)
}

/// RFC 6962 leaf hash: SHA256(0x00 || data). Streams `data` so the guest
/// does not copy each leaf into a new buffer. A 32-byte leaf, which is every
/// leaf of a committed-mode log, takes a one-block path built from words.
pub fn hash_rfc6962_leaf(data: &[u8]) -> Hash {
    const LEAF_PREFIX: u8 = 0x00;
    let Ok(digest) = <&Hash>::try_from(data) else {
        return sha256_parts(&[&[LEAF_PREFIX], data]);
    };
    let mut hasher = Sha256::new();
    let carry = hasher.fill_shifted(LEAF_PREFIX, &[digest]);
    hasher.finish_carry(carry, 1 + HASH_BYTES)
}

/// Root of an empty tree (0 leaves): SHA-256("") per RFC 6962 section 2.1.
pub fn empty_tree_root() -> Hash {
    sha256_parts(&[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_matches_sha2_at_every_length_offset_and_split() {
        use sha2::Digest;
        // Lengths across zero, one, and two padding blocks; every source
        // alignment; and splits that leave the block at every byte offset.
        let source: alloc::vec::Vec<u8> = (0..400u32).map(|i| (i * 31 + 7) as u8).collect();
        for offset in 0..8 {
            for len in 0..200 {
                let data = &source[offset..offset + len];
                let expected: Hash = sha2::Sha256::digest(data).into();
                for split in [0, 1, 3, 8, 13, 45, 63, 64, 65] {
                    let split = split.min(len);
                    assert_eq!(sha256_parts(&[&data[..split], &data[split..]]), expected);
                }
            }
        }
        assert_ne!(sha256_parts(&[b"a"]), sha256_parts(&[b"b"]));
    }

    #[test]
    fn tree_hashes_match_their_preimages() {
        use sha2::Digest;
        let sha = |parts: &[&[u8]]| -> Hash { sha2::Sha256::digest(parts.concat()).into() };
        // Distinct bytes, so a word put back in the wrong byte order fails.
        let source: alloc::vec::Vec<u8> = (0..300u32).map(|i| (i * 37 + 11) as u8).collect();
        let left: Hash = source[..32].try_into().unwrap();
        let right: Hash = source[40..72].try_into().unwrap();
        assert_eq!(hash_node(&left, &right), sha(&[&[1], &left, &right]));
        assert_ne!(hash_node(&right, &left), hash_node(&left, &right));
        for offset in 0..8 {
            for len in 0..120 {
                let data = &source[offset..offset + len];
                assert_eq!(hash_rfc6962_leaf(data), sha(&[&[0], data]), "{len}");
            }
        }
    }

    #[test]
    fn known_answers() {
        // SHA-256("") and SHA-256(0x00), the RFC 6962 empty-tree root and
        // the hash of an empty leaf.
        let hex = |h: Hash| {
            h.iter()
                .map(|b| alloc::format!("{b:02x}"))
                .collect::<alloc::string::String>()
        };
        assert_eq!(
            hex(empty_tree_root()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(hash_rfc6962_leaf(b"")),
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
        );
    }
}
