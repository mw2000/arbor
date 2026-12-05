//! Leaf v2: the commitment a committed-mode log stores for each entry.
//!
//! `commit_entry(nonce, entry)` is BLAKE3 `keyed_hash` of `nonce || entry`
//! under the public key [`LEAF_COMMITMENT_KEY`] = BLAKE3("arbor/leaf/v2").
//! The log tree above it stays RFC 6962 SHA-256; only the leaf data changes.
//! Leaf v1, `SHA-256("arbor/leaf/v1" || nonce || entry)`, ended with append
//! statement version 7; statements carry the version, so a v1 receipt or
//! proof is rejected by version, never checked against the wrong formula.
//! The security argument is in docs/privacy.md ("Leaf commitments").
//!
//! Inside the guest each 64-byte block is one Jolt `BLAKE3_INLINE`
//! instruction; natively the same driver runs a portable compression
//! function, so the native tests (against the `blake3` crate and an
//! independent Python model) cover the guest's chunk and tree logic.

use crate::hash::{Blocks, Compress, BLOCK_BYTES, BLOCK_WORDS};
use crate::Hash;
use alloc::vec::Vec;

/// The context string whose BLAKE3 hash is the commitment key.
pub const LEAF_COMMITMENT_CONTEXT: &str = "arbor/leaf/v2";

/// BLAKE3(`LEAF_COMMITMENT_CONTEXT`), the public key of every commitment.
pub const LEAF_COMMITMENT_KEY: Hash = [
    0x5c, 0x63, 0x89, 0xd0, 0xa6, 0xf9, 0xa3, 0xd6, 0xb3, 0x9a, 0x45, 0xd8, 0xa2, 0xb6, 0x5f, 0x45,
    0x34, 0x2f, 0x04, 0xb9, 0xe0, 0x6f, 0x17, 0x9f, 0x8c, 0xf3, 0x6e, 0x84, 0x64, 0x55, 0xda, 0xc4,
];

/// [`LEAF_COMMITMENT_KEY`] as little-endian words, computed at compile time.
const LEAF_COMMITMENT_KEY_WORDS: Cv = {
    let mut words = [0u32; 8];
    let mut i = 0;
    while i < 8 {
        let k = &LEAF_COMMITMENT_KEY;
        words[i] = u32::from_le_bytes([k[4 * i], k[4 * i + 1], k[4 * i + 2], k[4 * i + 3]]);
        i += 1;
    }
    Cv(words)
};

/// Random bytes that hide an entry inside its commitment.
pub type Nonce = [u8; 32];

/// Longest entry [`commit_entry`] accepts; the packed witness encodes entry
/// lengths as `u32`.
pub const ENTRY_BYTES_MAX: u64 = u32::MAX as u64;

/// The leaf a committed-mode log stores for `entry`: BLAKE3
/// `keyed_hash(LEAF_COMMITMENT_KEY, nonce || entry)`.
///
/// Hiding: with a uniformly random nonce the leaf reveals nothing about the
/// entry, even a guessable one. Binding: opening one leaf to two entries
/// needs a BLAKE3 collision. The nonce has a fixed length, so
/// `nonce || entry` parses one way.
pub fn commit_entry(nonce: &Nonce, entry: &[u8]) -> Hash {
    assert!(entry.len() as u64 <= ENTRY_BYTES_MAX);
    let total_len = (nonce.len() + entry.len()) as u64;
    let mut hasher = Blocks::with_core(Blake3Keyed::new(LEAF_COMMITMENT_KEY_WORDS, total_len));
    hasher.update(nonce);
    hasher.update(entry);
    assert_eq!(hasher.total_len, total_len);
    hasher.finalize()
}

const CHUNK_BYTES: u64 = 1024;
const FLAG_CHUNK_START: u32 = 1;
const FLAG_CHUNK_END: u32 = 2;
const FLAG_PARENT: u32 = 4;
const FLAG_ROOT: u32 = 8;
const FLAG_KEYED_HASH: u32 = 16;
/// Chunk chaining values held at once: one per set bit of the chunk count,
/// and `ENTRY_BYTES_MAX + 32` bytes is under 2^23 chunks.
const CV_STACK_MAX: usize = 23;

/// BLAKE3 initialization vector (the SHA-256 IV, as the spec defines it).
#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// A chaining value, 8-byte aligned as the `BLAKE3_INLINE` instruction
/// requires.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
struct Cv([u32; 8]);

/// BLAKE3 `keyed_hash` of an input whose length is fixed up front, so each
/// block knows whether it ends a chunk or the input when it is compressed.
struct Blake3Keyed {
    key: Cv,
    cv: Cv,
    total_len: u64,
    compressed_len: u64,
    /// Chaining values of complete chunks and subtrees not yet merged, at
    /// most `CV_STACK_MAX`. A `Vec` rather than an array: most commitments
    /// fit one chunk, and inside the guest initializing and moving an
    /// unused array costs more than the hash.
    stack: Vec<Cv>,
    /// The root chaining value, once the last block is compressed.
    root: Option<Cv>,
}

impl Blake3Keyed {
    fn new(key: Cv, total_len: u64) -> Self {
        assert!(total_len > 0);
        assert!(total_len.div_ceil(CHUNK_BYTES) < 1 << CV_STACK_MAX);
        Self {
            key,
            cv: key,
            total_len,
            compressed_len: 0,
            stack: Vec::new(),
            root: None,
        }
    }

    /// Merges a complete chunk that more input follows into the stack: the
    /// `total_chunks`-th chunk closes one subtree per trailing zero bit.
    fn push_chunk(&mut self, mut cv: Cv, mut total_chunks: u64) {
        assert!(total_chunks > 0);
        while total_chunks & 1 == 0 {
            let left = self.stack.pop().expect("a left subtree per trailing zero");
            cv = self.parent(left, cv, 0);
            total_chunks >>= 1;
        }
        assert!(self.stack.len() < CV_STACK_MAX);
        self.stack.push(cv);
    }

    /// Folds the last chunk's chaining value into the stack, the final
    /// parent as the root.
    fn finish_tree(&mut self, mut cv: Cv) -> Cv {
        assert!(!self.stack.is_empty());
        while let Some(left) = self.stack.pop() {
            let root = if self.stack.is_empty() { FLAG_ROOT } else { 0 };
            cv = self.parent(left, cv, root);
        }
        cv
    }

    fn parent(&self, left: Cv, right: Cv, extra_flags: u32) -> Cv {
        let mut block = [0u64; BLOCK_WORDS];
        let words = left.0.iter().chain(&right.0);
        let pairs = words.clone().step_by(2).zip(words.skip(1).step_by(2));
        for (slot, (low, high)) in block.iter_mut().zip(pairs) {
            *slot = u64::from(*low) | (u64::from(*high) << 32);
        }
        let mut cv = self.key;
        let flags = FLAG_KEYED_HASH | FLAG_PARENT | extra_flags;
        compress(&mut cv, &block, 0, BLOCK_BYTES as u32, flags);
        cv
    }
}

impl Compress for Blake3Keyed {
    fn compress(&mut self, block: &[u64; BLOCK_WORDS], block_len: usize) {
        assert!(self.root.is_none());
        assert!(block_len > 0 && block_len <= BLOCK_BYTES);
        let offset = self.compressed_len;
        let end = offset + block_len as u64;
        assert!(end <= self.total_len);
        let chunk = offset / CHUNK_BYTES;
        let in_chunk = offset % CHUNK_BYTES;
        let last = end == self.total_len;
        let chunk_end = last || in_chunk + BLOCK_BYTES as u64 == CHUNK_BYTES;
        let mut flags = FLAG_KEYED_HASH;
        if in_chunk == 0 {
            flags |= FLAG_CHUNK_START;
            self.cv = self.key;
        }
        if chunk_end {
            flags |= FLAG_CHUNK_END;
        }
        if last && chunk == 0 {
            flags |= FLAG_ROOT;
        }
        compress(&mut self.cv, block, chunk, block_len as u32, flags);
        self.compressed_len = end;
        match (last, chunk_end) {
            (true, _) if chunk == 0 => self.root = Some(self.cv),
            (true, _) => self.root = Some(self.finish_tree(self.cv)),
            (false, true) => self.push_chunk(self.cv, chunk + 1),
            (false, false) => {}
        }
    }
}

impl Blocks<Blake3Keyed> {
    fn finalize(mut self) -> Hash {
        if self.block_len > 0 {
            self.block[self.block_len.div_ceil(8)..].fill(0);
            self.core.compress(&self.block, self.block_len);
            self.block_len = 0;
        }
        assert_eq!(self.core.compressed_len, self.core.total_len);
        let root = self.core.root.expect("the last block sets the root");
        let mut out = [0u8; 32];
        // Same loop shape as the SHA-256 digest: `as_chunks_mut` costs more
        // guest cycles here.
        #[allow(clippy::chunks_exact_to_as_chunks)]
        for (bytes, word) in out.chunks_exact_mut(4).zip(root.0) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// The BLAKE3 compression function, keeping the first half of its output.
#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
fn compress(cv: &mut Cv, block: &[u64; BLOCK_WORDS], counter: u64, block_len: u32, flags: u32) {
    /// The instruction's input: 16 message words, the counter as two words,
    /// the block length, and the flags.
    #[repr(C, align(8))]
    struct Message {
        block: [u64; BLOCK_WORDS],
        counter: u64,
        block_len: u32,
        flags: u32,
    }
    let message = Message {
        block: *block,
        counter,
        block_len,
        flags,
    };
    // SAFETY: `cv` and `message` are 8-byte aligned, valid for 32 and 80
    // bytes, and do not overlap. Little-endian `u64`s lay the block and
    // counter out as the instruction's little-endian `u32` words.
    unsafe {
        core::arch::asm!(
            ".insn r {opcode}, {funct3}, {funct7}, x0, {rs1}, {rs2}",
            opcode = const jolt_inlines_blake3::INLINE_OPCODE,
            funct3 = const jolt_inlines_blake3::BLAKE3_FUNCT3,
            funct7 = const jolt_inlines_blake3::BLAKE3_FUNCT7,
            rs1 = in(reg) cv.0.as_mut_ptr(),
            rs2 = in(reg) core::ptr::addr_of!(message),
            options(nostack)
        );
    }
}

/// The BLAKE3 compression function, keeping the first half of its output.
#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
fn compress(cv: &mut Cv, block: &[u64; BLOCK_WORDS], counter: u64, block_len: u32, flags: u32) {
    const ROUNDS: usize = 7;
    const PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
    let mut m = [0u32; 16];
    for (pair, word) in m.as_chunks_mut::<2>().0.iter_mut().zip(block) {
        *pair = [*word as u32, (*word >> 32) as u32];
    }
    let mut state = [0u32; 16];
    state[..8].copy_from_slice(&cv.0);
    state[8..12].copy_from_slice(&IV[..4]);
    state[12..].copy_from_slice(&[counter as u32, (counter >> 32) as u32, block_len, flags]);
    for round in 0..ROUNDS {
        mix_round(&mut state, &m);
        if round + 1 < ROUNDS {
            m = PERMUTATION.map(|i| m[i]);
        }
    }
    for (i, word) in cv.0.iter_mut().enumerate() {
        *word = state[i] ^ state[i + 8];
    }
}

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
fn mix_round(state: &mut [u32; 16], m: &[u32; 16]) {
    const COLUMNS_THEN_DIAGONALS: [[usize; 4]; 8] = [
        [0, 4, 8, 12],
        [1, 5, 9, 13],
        [2, 6, 10, 14],
        [3, 7, 11, 15],
        [0, 5, 10, 15],
        [1, 6, 11, 12],
        [2, 7, 8, 13],
        [3, 4, 9, 14],
    ];
    for (i, [a, b, c, d]) in COLUMNS_THEN_DIAGONALS.into_iter().enumerate() {
        let (x, y) = (m[2 * i], m[2 * i + 1]);
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(x);
        state[d] = (state[d] ^ state[a]).rotate_right(16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(12);
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(y);
        state[d] = (state[d] ^ state[a]).rotate_right(8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(7);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::hash_rfc6962_leaf;

    fn hex(bytes: &[u8]) -> alloc::string::String {
        bytes.iter().map(|b| alloc::format!("{b:02x}")).collect()
    }

    fn entry(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 37 + 11) % 256) as u8).collect()
    }

    #[test]
    fn key_is_the_blake3_hash_of_the_context() {
        let expected = blake3::hash(LEAF_COMMITMENT_CONTEXT.as_bytes());
        assert_eq!(&LEAF_COMMITMENT_KEY, expected.as_bytes());
        assert_ne!(
            LEAF_COMMITMENT_KEY,
            *blake3::hash(b"arbor/leaf/v1").as_bytes()
        );
    }

    /// Vectors from an independent Python model (the `blake3` and `hashlib`
    /// modules, written from docs/privacy.md): length, nonce byte,
    /// commitment, and its RFC 6962 leaf hash. 992 and 993 bytes straddle
    /// the first chunk boundary with the 32-byte nonce; 2,048 and 5,000
    /// span three and five chunks.
    #[test]
    fn known_answers_from_an_independent_model() {
        let vectors = [
            (
                0,
                0,
                "3a1b32c5f7928dc415a01c4a428577c4ba663698cb273bb811fb7f86d5d5b0fb",
                "888b5e80d929ae2c1c6ee23abcf87e702c38c9317472f215a7f955400ecf5303",
            ),
            (
                5,
                1,
                "6354dd463bfd381143f858085606ae5a6ee96e4f60e5f43421ead361272c4de1",
                "a0cbba7d58eba3546c60727c88db225629bb62038f34e4fe53c2b66f91ab630b",
            ),
            (
                128,
                2,
                "4317681ba345cf89f35ec0c6b245ae066f151e3c9a66033488ec12288ecfba6f",
                "925898a22d2be31650e97f2eed6c4640a460876fca8dab6191118bd49f72cb78",
            ),
            (
                992,
                3,
                "dd91abef833c7a8c6d3471540b6fa6a0d3792473c510b43fdfa402c7f2e68d6a",
                "f064dc2b9947f52de5b2326684ef2e6bb585806cf8ed59b726251d0438902dc6",
            ),
            (
                993,
                4,
                "7384290d7118dd6faa8e54f7d979d9431524714bb1140a68ea05eade87619688",
                "7b8d7e7f4be58cbd21f289507eb77d598e99eacb60ce68f950c4b55c6f173113",
            ),
            (
                2048,
                5,
                "8aae37af609ca876c1a0838c0fa26c7adec2032ceec1da90809b1561c9434ce3",
                "097672db5dabb20c3db07e4fa976bbbdab97d3c34fcb8b90f416b9ea5286aa54",
            ),
            (
                5000,
                6,
                "5870a27732ced34180b4b449122e03da4bcbbc0ee974e83e6202bffcd7944de0",
                "71da4641e1bec236eabbdbb9b190d0da38f4ade9a2e2494f83d1af0a04bcc605",
            ),
        ];
        for (len, nonce_byte, commitment, leaf) in vectors {
            let c = commit_entry(&[nonce_byte; 32], &entry(len));
            assert_eq!(hex(&c), commitment, "length {len}");
            assert_eq!(hex(&hash_rfc6962_leaf(&c)), leaf, "length {len}");
        }
    }

    #[test]
    fn matches_blake3_crate_across_lengths_alignments_and_chunks() {
        let key = &LEAF_COMMITMENT_KEY;
        let expected = |nonce: &Nonce, data: &[u8]| {
            let mut hasher = blake3::Hasher::new_keyed(key);
            hasher.update(nonce);
            hasher.update(data);
            *hasher.finalize().as_bytes()
        };
        let source = entry(20_000);
        let nonce: Nonce = source[100..132].try_into().unwrap();
        // Every length through four chunks, from three source alignments.
        for offset in [0, 3, 8] {
            for len in 0..4200 {
                let data = &source[offset..offset + len];
                assert_eq!(commit_entry(&nonce, data), expected(&nonce, data), "{len}");
            }
        }
        // Chunk counts with deep and uneven subtrees.
        for chunks in [7u64, 8, 9, 16, 17] {
            for delta in [-33i64, -32, -1, 0, 1] {
                let len = (chunks * CHUNK_BYTES) as i64 + delta;
                let data = &source[..len as usize];
                assert_eq!(commit_entry(&nonce, data), expected(&nonce, data), "{len}");
            }
        }
    }

    #[test]
    fn commitment_depends_on_nonce_and_entry_and_is_not_a_v1_or_plain_leaf() {
        use sha2::Digest;
        let nonce = [7u8; 32];
        let c = commit_entry(&nonce, b"entry");
        assert_ne!(commit_entry(&[8u8; 32], b"entry"), c);
        assert_ne!(commit_entry(&nonce, b"entrz"), c);
        // Moving a byte between nonce and entry changes the commitment.
        let mut shifted = [7u8; 32];
        shifted[31] = b'e';
        assert_ne!(commit_entry(&shifted, b"ntry"), c);
        let v1: Hash =
            sha2::Sha256::digest([&b"arbor/leaf/v1"[..], &nonce, b"entry"].concat()).into();
        assert_ne!(c, v1);
        assert_ne!(c, hash_rfc6962_leaf(b"entry"));
    }
}
