//! ECDSA P-256 with SHA-256, the scheme most HSMs, cloud KMSs, and passkeys use.
//!
//! Inside the guest this uses Jolt's P-256 inlines (field arithmetic plus
//! Fake-GLV scalar multiplication); natively it uses the RustCrypto `p256`
//! crate. Both sides apply the same input checks here first, and the guest
//! cycle harness runs the same accept and reject vectors as the native tests,
//! so the two backends cannot silently disagree on the vectors we test.
//!
//! Signatures are `r || s`, 32 bytes each, big-endian. `s` must be in the low
//! half of the scalar field: `(r, n - s)` is also a valid ECDSA signature, so
//! accepting both would give every entry two encodings. Operators normalize
//! KMS output (`s -> n - s` when high) before appending; no private key needed.
//! Public keys are `x || y`, 32 bytes each, big-endian (SEC1 uncompressed
//! without the 0x04 prefix).

/// P-256 group order n, big-endian.
const ORDER_BE: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];
/// floor(n / 2), big-endian: the largest accepted `s`.
const ORDER_HALF_BE: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8,
];

/// True when `s` is in `[1, floor(n / 2)]`.
pub fn s_is_low(signature: &[u8; 64]) -> bool {
    let s = &signature[32..];
    let zero = s.iter().all(|byte| *byte == 0);
    // Big-endian byte arrays of equal length compare like the integers.
    !zero && s <= &ORDER_HALF_BE[..]
}

/// The low-`s` form of a valid signature, as the signer rule requires.
pub fn normalize_s(signature: &[u8; 64]) -> [u8; 64] {
    if s_is_low(signature) {
        *signature
    } else {
        negate_s(signature)
    }
}

/// Returns `n - s` for an `s` in `[1, n)`: the other valid encoding of a signature.
pub fn negate_s(signature: &[u8; 64]) -> [u8; 64] {
    let mut out = *signature;
    let mut borrow = 0i16;
    for index in (0..32).rev() {
        let difference = i16::from(ORDER_BE[index]) - i16::from(signature[32 + index]) - borrow;
        borrow = i16::from(difference < 0);
        out[32 + index] = (difference + (borrow << 8)) as u8;
    }
    assert_eq!(borrow, 0, "s must be below n");
    out
}

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
mod backend {
    use jolt_inlines_p256::{ecdsa_verify, P256Fr, P256Point, P256_ORDER};

    /// A public key already checked to be on the curve.
    #[derive(Clone)]
    pub struct Key(P256Point);

    fn limbs(bytes_be: &[u8]) -> [u64; 4] {
        assert_eq!(bytes_be.len(), 32);
        let mut out = [0u64; 4];
        for (index, limb) in out.iter_mut().enumerate() {
            let start = 32 - 8 * (index + 1);
            *limb = u64::from_be_bytes(bytes_be[start..start + 8].try_into().expect("8 bytes"));
        }
        out
    }

    /// `value - n` when `value >= n`; a SHA-256 digest is below 2n, so once suffices.
    fn reduce_once(value: [u64; 4]) -> [u64; 4] {
        let below = (0..4)
            .rev()
            .find_map(|i| match value[i].cmp(&P256_ORDER[i]) {
                core::cmp::Ordering::Equal => None,
                ordering => Some(ordering.is_lt()),
            });
        if below.unwrap_or(false) {
            return value;
        }
        let mut out = [0u64; 4];
        let mut borrow = false;
        for i in 0..4 {
            let (d1, b1) = value[i].overflowing_sub(P256_ORDER[i]);
            let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
            out[i] = d2;
            borrow = b1 || b2;
        }
        assert!(!borrow);
        out
    }

    impl Key {
        pub fn parse(key: &[u8; 64]) -> Option<Self> {
            let x = limbs(&key[..32]);
            let y = limbs(&key[32..]);
            let xy = [x[0], x[1], x[2], x[3], y[0], y[1], y[2], y[3]];
            P256Point::from_u64_arr(&xy).ok().map(Key)
        }

        pub fn verify(&self, message: &[u8], signature: &[u8; 64]) -> bool {
            let digest = crate::hash::sha256(&[message]);
            let z = P256Fr::from_u64_arr(&reduce_once(limbs(&digest)));
            let r = P256Fr::from_u64_arr(&limbs(&signature[..32]));
            let s = P256Fr::from_u64_arr(&limbs(&signature[32..]));
            match (z, r, s) {
                (Ok(z), Ok(r), Ok(s)) => ecdsa_verify(z, r, s, self.0.clone()).is_ok(),
                _ => false,
            }
        }
    }
}

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
mod backend {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::EncodedPoint;

    /// A public key already checked to be on the curve.
    #[derive(Clone)]
    pub struct Key(VerifyingKey);

    impl Key {
        pub fn parse(key: &[u8; 64]) -> Option<Self> {
            let point = EncodedPoint::from_untagged_bytes(key.into());
            VerifyingKey::from_encoded_point(&point).ok().map(Key)
        }

        pub fn verify(&self, message: &[u8], signature: &[u8; 64]) -> bool {
            match Signature::from_slice(signature) {
                Ok(signature) => self.0.verify(message, &signature).is_ok(),
                Err(_) => false,
            }
        }
    }
}

pub use backend::Key;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_order_is_floor_of_n_over_two() {
        // 2 * half + 1 == n.
        let mut doubled = [0u8; 32];
        let mut carry = 1u16;
        for index in (0..32).rev() {
            let value = u16::from(ORDER_HALF_BE[index]) * 2 + carry;
            doubled[index] = value as u8;
            carry = value >> 8;
        }
        assert_eq!(carry, 0);
        assert_eq!(doubled, ORDER_BE);
    }

    #[test]
    fn low_s_boundaries() {
        let mut signature = [0u8; 64];
        assert!(!s_is_low(&signature), "s = 0");
        signature[63] = 1;
        assert!(s_is_low(&signature), "s = 1");
        signature[32..].copy_from_slice(&ORDER_HALF_BE);
        assert!(s_is_low(&signature), "s = floor(n/2)");
        signature[63] += 1;
        assert!(!s_is_low(&signature), "s = floor(n/2) + 1");
        // Negating the largest low s gives the smallest high s, and back.
        let high = signature;
        let low = negate_s(&high);
        assert_eq!(low[32..], ORDER_HALF_BE);
        assert_eq!(negate_s(&low), high);
    }
}
