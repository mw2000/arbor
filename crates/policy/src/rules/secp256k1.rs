//! ECDSA secp256k1 with SHA-256: Bitcoin and Ethereum wallet keys, and the
//! cheapest signature Jolt verifies (about 183k cycles, against 453k for
//! P-256 and 788k for Ed25519).
//!
//! Inside the guest this uses Jolt's secp256k1 inlines (GLV scalar
//! multiplication); natively it uses the RustCrypto `k256` crate. Encodings
//! match [`super::p256`]: signatures are `r || s` big-endian with low `s`,
//! keys are `x || y` big-endian. The message digest is SHA-256, not
//! Keccak-256, so Ethereum `personal_sign` output does not verify here.

/// secp256k1 group order n, big-endian.
const ORDER_BE: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];
/// floor(n / 2), big-endian: the largest accepted `s`.
const ORDER_HALF_BE: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0,
];

/// True when `s` is in `[1, floor(n / 2)]`.
pub fn s_is_low(signature: &[u8; 64]) -> bool {
    super::ecdsa::s_is_low(signature, &ORDER_HALF_BE)
}

/// The low-`s` form of a valid signature, as the signer rule requires.
pub fn normalize_s(signature: &[u8; 64]) -> [u8; 64] {
    super::ecdsa::normalize_s(signature, &ORDER_BE, &ORDER_HALF_BE)
}

/// Returns `n - s` for an `s` in `[1, n)`: the other valid encoding of a signature.
pub fn negate_s(signature: &[u8; 64]) -> [u8; 64] {
    super::ecdsa::negate_s(signature, &ORDER_BE)
}

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
mod backend {
    use jolt_inlines_secp256k1::{ecdsa_verify, Secp256k1Fr, Secp256k1Point};

    /// secp256k1 group order n, little-endian limbs.
    const ORDER: [u64; 4] = [
        0xBFD2_5E8C_D036_4141,
        0xBAAE_DCE6_AF48_A03B,
        0xFFFF_FFFF_FFFF_FFFE,
        0xFFFF_FFFF_FFFF_FFFF,
    ];

    /// A public key already checked to be on the curve.
    #[derive(Clone)]
    pub struct Key(Secp256k1Point);

    fn limbs(bytes_be: &[u8]) -> [u64; 4] {
        assert_eq!(bytes_be.len(), 32);
        let mut out = [0u64; 4];
        for (index, limb) in out.iter_mut().enumerate() {
            let start = 32 - 8 * (index + 1);
            *limb = u64::from_be_bytes(bytes_be[start..start + 8].try_into().expect("8 bytes"));
        }
        out
    }

    /// `value mod n`; a SHA-256 digest is below 2n, so one subtraction suffices.
    fn reduce_once(value: [u64; 4]) -> [u64; 4] {
        let below = (0..4).rev().find_map(|i| match value[i].cmp(&ORDER[i]) {
            core::cmp::Ordering::Equal => None,
            ordering => Some(ordering.is_lt()),
        });
        if below.unwrap_or(false) {
            return value;
        }
        let mut out = [0u64; 4];
        let mut borrow = false;
        for i in 0..4 {
            let (d1, b1) = value[i].overflowing_sub(ORDER[i]);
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
            let point = Secp256k1Point::from_u64_arr(&xy).ok()?;
            (point.is_on_curve() && !point.is_infinity()).then_some(Key(point))
        }

        pub fn verify(&self, message: &[u8], signature: &[u8; 64]) -> bool {
            let digest = crate::hash::sha256(&[message]);
            let z = Secp256k1Fr::from_u64_arr(&reduce_once(limbs(&digest)));
            let r = Secp256k1Fr::from_u64_arr(&limbs(&signature[..32]));
            let s = Secp256k1Fr::from_u64_arr(&limbs(&signature[32..]));
            match (z, r, s) {
                (Ok(z), Ok(r), Ok(s)) => ecdsa_verify(z, r, s, self.0.clone()).is_ok(),
                _ => false,
            }
        }
    }
}

#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
mod backend {
    use k256::ecdsa::signature::Verifier;
    use k256::ecdsa::{Signature, VerifyingKey};
    use k256::EncodedPoint;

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
        assert_eq!(negate_s(&negate_s(&signature)), signature);
    }
}
