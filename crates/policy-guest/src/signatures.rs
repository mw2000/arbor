//! Signature schemes measured side by side inside the guest.
//!
//! P-256 and Ed25519 run exactly as the signer rule runs them. secp256k1
//! ECDSA uses Jolt's `ecdsa_verify`. BIP-340 Schnorr is a measurement
//! prototype built on Jolt's secp256k1 inlines, not a policy rule: it takes
//! the full public point (x, even y) so the guest needs no square root,
//! which an allowlist can store precomputed.

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scheme {
    Ed25519,
    P256,
    Secp256k1Ecdsa,
    Bip340,
}

/// One signature to verify. Keys and signatures are big-endian, as on the wire:
/// Ed25519 key is 32 bytes; the others are `x || y`, 64 bytes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignatureCase {
    pub scheme: Scheme,
    pub key: Vec<u8>,
    pub message: Vec<u8>,
    pub signature: Vec<u8>,
}

impl Scheme {
    pub fn label(self) -> &'static str {
        match self {
            Scheme::Ed25519 => "sig_ed25519",
            Scheme::P256 => "sig_p256",
            Scheme::Secp256k1Ecdsa => "sig_secp256k1_ecdsa",
            Scheme::Bip340 => "sig_bip340",
        }
    }
}

/// Verifies one case; `false` for malformed input or a bad signature.
pub fn verify(case: &SignatureCase) -> bool {
    let Ok(signature) = <[u8; 64]>::try_from(case.signature.as_slice()) else {
        return false;
    };
    match case.scheme {
        Scheme::Ed25519 => {
            let Ok(key) = <[u8; 32]>::try_from(case.key.as_slice()) else {
                return false;
            };
            let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&key) else {
                return false;
            };
            let signature = ed25519_dalek::Signature::from_bytes(&signature);
            key.verify_strict(&case.message, &signature).is_ok()
        }
        Scheme::P256 => {
            let Ok(key) = <[u8; 64]>::try_from(case.key.as_slice()) else {
                return false;
            };
            let Some(key) = arbor_policy::rules::p256::Key::parse(&key) else {
                return false;
            };
            arbor_policy::rules::p256::s_is_low(&signature) && key.verify(&case.message, &signature)
        }
        Scheme::Secp256k1Ecdsa | Scheme::Bip340 => secp256k1::verify(case, &signature),
    }
}

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
mod secp256k1 {
    use super::{Scheme, SignatureCase};
    use jolt_inlines_secp256k1::{
        ecdsa_verify, Secp256k1Fq, Secp256k1Fr, Secp256k1Point, Secp256k1PointExt,
    };

    /// secp256k1 group order n, little-endian limbs.
    const ORDER: [u64; 4] = [
        0xBFD2_5E8C_D036_4141,
        0xBAAE_DCE6_AF48_A03B,
        0xFFFF_FFFF_FFFF_FFFE,
        0xFFFF_FFFF_FFFF_FFFF,
    ];

    fn limbs(bytes_be: &[u8]) -> [u64; 4] {
        assert_eq!(bytes_be.len(), 32);
        let mut out = [0u64; 4];
        for (index, limb) in out.iter_mut().enumerate() {
            let start = 32 - 8 * (index + 1);
            *limb = u64::from_be_bytes(bytes_be[start..start + 8].try_into().expect("8 bytes"));
        }
        out
    }

    /// `value mod n` for a 256-bit value, which is below 2n.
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
        out
    }

    fn point(key: &[u8]) -> Option<Secp256k1Point> {
        if key.len() != 64 {
            return None;
        }
        let x = limbs(&key[..32]);
        let y = limbs(&key[32..]);
        Secp256k1Point::from_u64_arr(&[x[0], x[1], x[2], x[3], y[0], y[1], y[2], y[3]]).ok()
    }

    pub fn verify(case: &SignatureCase, signature: &[u8; 64]) -> bool {
        let Some(key) = point(&case.key) else {
            return false;
        };
        match case.scheme {
            Scheme::Secp256k1Ecdsa => {
                let digest = arbor_policy::sha256(&[&case.message]);
                let z = Secp256k1Fr::from_u64_arr(&reduce_once(limbs(&digest)));
                let r = Secp256k1Fr::from_u64_arr(&limbs(&signature[..32]));
                let s = Secp256k1Fr::from_u64_arr(&limbs(&signature[32..]));
                match (z, r, s) {
                    (Ok(z), Ok(r), Ok(s)) => ecdsa_verify(z, r, s, key).is_ok(),
                    _ => false,
                }
            }
            _ => bip340(&key, &case.message, signature),
        }
    }

    fn bip340(key: &Secp256k1Point, message: &[u8], signature: &[u8; 64]) -> bool {
        // The x-only key's canonical point has even y.
        if key.y().e()[0] & 1 == 1 {
            return false;
        }
        let Ok(r) = Secp256k1Fq::from_u64_arr(&limbs(&signature[..32])) else {
            return false;
        };
        let Ok(s) = Secp256k1Fr::from_u64_arr(&limbs(&signature[32..])) else {
            return false;
        };
        let tag = arbor_policy::sha256(&[b"BIP0340/challenge"]);
        let mut key_x = [0u8; 32];
        for (index, limb) in key.x().e().iter().enumerate() {
            key_x[32 - 8 * (index + 1)..32 - 8 * index].copy_from_slice(&limb.to_be_bytes());
        }
        // The signed message is the entry's SHA-256, as Bitcoin-style signers expect.
        let digest = arbor_policy::sha256(&[message]);
        let e = arbor_policy::sha256(&[&tag, &tag, &signature[..32], &key_x, &digest]);
        let Ok(e) = Secp256k1Fr::from_u64_arr(&reduce_once(limbs(&e))) else {
            return false;
        };
        // R = s*G - e*P.
        let (s_low, s_high) = s.as_u128_pair();
        let decomposed = e.neg().glv_decompose();
        let negate = |p: Secp256k1Point, flag: bool| if flag { p.neg() } else { p };
        let points = [
            negate(key.clone(), decomposed[0].0),
            negate(key.endomorphism(), decomposed[1].0),
        ];
        let big_r = msm_4x128([s_low, s_high, decomposed[0].1, decomposed[1].1], points);
        !big_r.is_infinity() && big_r.y().e()[0] & 1 == 0 && big_r.x().e() == r.e()
    }

    /// `a*G + b*2^128*G + c*P0 + d*P1` with 128-bit scalars, as Jolt's
    /// `ecdsa_verify` computes it (Shamir's trick over a 16-entry table).
    fn msm_4x128(scalars: [u128; 4], points: [Secp256k1Point; 2]) -> Secp256k1Point {
        let mut table: [Secp256k1Point; 16] = core::array::from_fn(|_| Secp256k1Point::infinity());
        table[1] = Secp256k1Point::generator();
        table[2] = Secp256k1Point::generator_times_2_pow_128();
        table[3] = Secp256k1Point::generator_times_2_pow_128_plus_1();
        table[4] = points[0].clone();
        table[5] = table[1].add(&table[4]);
        table[6] = table[2].add(&table[4]);
        table[7] = table[1].add(&table[6]);
        table[8] = points[1].clone();
        for i in 1..8 {
            table[i + 8] = table[i].add(&table[8]);
        }
        let index = |bit: usize| {
            (0..4).fold(0usize, |acc, j| {
                acc | ((((scalars[j] >> bit) & 1) as usize) << j)
            })
        };
        let mut result = table[index(127)].clone();
        for bit in (0..127).rev() {
            let i = index(bit);
            result = if i == 0 {
                result.double()
            } else {
                result.double_and_add(&table[i])
            };
        }
        result
    }
}

/// Native builds never run this harness's secp256k1 path; the cycle test
/// verifies these schemes with `k256` on the host instead.
#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
mod secp256k1 {
    pub fn verify(_case: &super::SignatureCase, _signature: &[u8; 64]) -> bool {
        unimplemented!("secp256k1 schemes run only inside the guest")
    }
}
