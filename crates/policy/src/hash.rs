/// A SHA-256 digest.
pub type Hash = [u8; 32];

/// SHA-256 over the concatenation of `parts`.
///
/// Uses the Jolt SHA-256 inline inside the guest and the `sha2` crate natively,
/// the same split `arbor-core` uses for tree hashing. Both produce identical
/// digests, which the native tests and the guest cycle harness rely on.
pub fn sha256(parts: &[&[u8]]) -> Hash {
    #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
    {
        let mut hasher = jolt_inlines_sha2::Sha256::new();
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize()
    }
    #[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
    {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize().into()
    }
}

/// The SHA-256 compression function: `state` as eight big-endian words,
/// one 64-byte block, no padding. Returns the next state as big-endian bytes.
///
/// Inside the guest this is one Jolt `SHA256_INLINE` instruction (the same
/// encoding `jolt-inlines-sha2` emits; its wrapper is crate-private), so it
/// costs one compression where hashing 64 bytes costs two.
pub fn compress(state: &Hash, block: &[u8; 64]) -> Hash {
    let mut words = [0u32; 8];
    for (word, bytes) in words.iter_mut().zip(state.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    compress_words(&mut words, block);
    let mut out = [0u8; 32];
    for (bytes, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *bytes = word.to_be_bytes();
    }
    out
}

/// BLAKE3 `keyed_hash(key, block)` of exactly one 64-byte block: one
/// compression. Inside the guest this is one Jolt `BLAKE3_KEYED64` inline
/// (about 675 cycles); natively it is the `blake3` crate.
pub fn keyed64(key: &Hash, block: &[u8; 64]) -> Hash {
    let (left, right) = block.split_at(32);
    keyed64_pair(
        key,
        left.try_into().expect("32"),
        right.try_into().expect("32"),
    )
}

/// A digest kept 8-byte aligned. Inside the guest a byte array moves one
/// byte at a time, and each byte load or store is several Jolt
/// instructions; an aligned digest moves in four words.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C, align(8))]
pub struct Digest(pub Hash);

/// [`keyed64_pair`] over aligned digests, for the account tree's hot loop.
pub fn keyed64_digests(key: &Digest, left: &Digest, right: &Digest) -> Digest {
    #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
    {
        use jolt_inlines_blake3::AlignedHash32;
        let left = AlignedHash32(left.0);
        let right = AlignedHash32(right.0);
        let mut out = AlignedHash32(key.0);
        jolt_inlines_blake3::blake3_keyed64(&left, &right, &mut out);
        Digest(out.0)
    }
    #[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
    {
        Digest(keyed64_pair(&key.0, &left.0, &right.0))
    }
}

/// [`keyed64`] of `left || right`, without building the block.
pub fn keyed64_pair(key: &Hash, left: &Hash, right: &Hash) -> Hash {
    #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
    {
        use jolt_inlines_blake3::AlignedHash32;
        let left = AlignedHash32(*left);
        let right = AlignedHash32(*right);
        let mut out = AlignedHash32(*key);
        jolt_inlines_blake3::blake3_keyed64(&left, &right, &mut out);
        out.0
    }
    #[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
    {
        let mut hasher = blake3::Hasher::new_keyed(key);
        hasher.update(left);
        hasher.update(right);
        *hasher.finalize().as_bytes()
    }
}

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
fn compress_words(words: &mut [u32; 8], block: &[u8; 64]) {
    #[repr(C, align(8))]
    struct Aligned<T>(T);
    let mut state = Aligned(*words);
    let input = Aligned(*block);
    // SAFETY: both pointers are 8-byte aligned, valid for 32 and 64 bytes,
    // and do not overlap, as the instruction requires.
    unsafe {
        core::arch::asm!(
            ".insn r {opcode}, {funct3}, {funct7}, x0, {rs1}, {rs2}",
            opcode = const jolt_inlines_sha2::INLINE_OPCODE,
            funct3 = const jolt_inlines_sha2::SHA256_FUNCT3,
            funct7 = const jolt_inlines_sha2::SHA256_FUNCT7,
            rs1 = in(reg) state.0.as_mut_ptr(),
            rs2 = in(reg) input.0.as_ptr(),
            options(nostack)
        );
    }
    *words = state.0;
}

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
fn compress_words(words: &mut [u32; 8], block: &[u8; 64]) {
    sha2::compress256(words, &[(*block).into()]);
}

#[cfg(test)]
mod tests {
    use super::sha256;

    #[test]
    fn matches_known_vector_across_part_splits() {
        // SHA-256("abc") from FIPS 180-2.
        let expected: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(sha256(&[b"abc"]), expected);
        assert_eq!(sha256(&[b"a", b"", b"bc"]), expected);
    }
}
