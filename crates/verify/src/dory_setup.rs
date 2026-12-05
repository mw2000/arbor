//! A Dory setup anyone can regenerate from public data.
//!
//! Jolt commits to polynomials with Dory, whose setup is a list of generators
//! (Γ₁ in G1, Γ₂ in G2, and the blinding generators h₁, h₂). Dory is sound
//! only if nobody knows discrete-log relations between them. At the pinned
//! Jolt rev, `dory-pcs` samples them from the OS RNG on each machine's first
//! use and caches them in `~/.cache/dory/dory_N.urs`; nothing proves how a
//! cached file, or a verifier key derived from it, was made. An operator that
//! wrote generators with known logs could forge proofs.
//!
//! This module derives every generator from a public seed instead, then
//! writes the file Dory loads before Jolt touches it:
//!
//! ```text
//! wide(label, i, attempt, c) = SHA-256(D || n || label || i || attempt || c || 0)
//!                           || SHA-256(D || n || label || i || attempt || c || 1)
//! D = "arbor/dory/v1", n = max_log_n as u32 LE, label = "g1" | "g2" | "h1" | "h2",
//! i = u64 LE, attempt = u32 LE, c = coordinate byte
//! x  = wide(.., 0) mod q                  (G1), or (wide(.., 0) mod q) + (wide(.., 1) mod q)·u (G2)
//! y  = the larger square root if SHA-256(D || n || label || i || attempt || 0xff)[0] is odd
//! P  = cofactor · (x, y); the first attempt whose x is on the curve wins
//! ```
//!
//! This is try-and-increment hashing to the curve: every point is the image
//! of a hash, so nobody knows the discrete log of one generator with respect
//! to another. We did not use RFC 9380 because arkworks at our rev has no
//! hash-to-curve configuration for BN254 (it ships SWU and WB maps, but
//! `ark-bn254` implements neither). Try-and-increment is not constant time,
//! which does not matter for public generators.
//!
//! The derivation uses only SHA-256, `from_be_bytes_mod_order`, square roots,
//! and cofactor multiplication, not an RNG stream. Known-answer tests pin the
//! first generators byte for byte, and [`DORY_URS_PINS`] pins the hash of
//! each whole file, so a dependency change that alters any generator fails
//! CI instead of silently changing the verifier keys. Changing the
//! derivation means a new domain (`arbor/dory/v2`) and new pins.

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::PathBuf;

use ark_bn254::{Fq, Fq2, G1Affine, G2Affine};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::PrimeField;
use dory::backends::arkworks::{ArkG1, ArkG2, BN254};
use dory::primitives::arithmetic::PairingCurve;
use dory::primitives::serialization::DorySerialize;
use dory::setup::{ProverSetup, VerifierSetup};
use rayon::prelude::*;
use sha2::{Digest, Sha256};

/// Domain separator for every generator; part of the setup's version.
pub const DORY_SETUP_DOMAIN: &[u8] = b"arbor/dory/v1";

/// The Dory sizes Arbor's guests use, and the SHA-256 of the `dory_N.urs`
/// file this module writes for each. A guest that needs another size makes
/// Dory fall back to a random setup, which the pinned verifier key IDs then
/// catch.
pub const DORY_URS_PINS: &[(usize, &str)] = &[
    (
        28,
        "d56909f3e7846109999e29441d4872d2055cd5c485e47ca58948bc7bbbb4cd39",
    ),
    (
        34,
        "54a48f203b875cfeb174a4f231987237e583102f2a28ea56a629fc22f572a4d1",
    ),
];

/// Largest `max_log_n` this module generates: 2^20 generators per group.
pub const DORY_LOG_N_MAX: usize = 40;

/// Attempts per generator. Each x is on the curve with probability about
/// 1/2, so running out has probability 2^-128.
const LIFT_ATTEMPTS_MAX: u32 = 128;

#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    #[error("cannot resolve the Dory cache directory (no LOCALAPPDATA or HOME)")]
    CacheDirectory,
    #[error("Dory cache I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("dory_{max_log_n}.urs hashes to {actual}, not the pinned {expected}; a dependency changed how generators are derived")]
    PinMismatch {
        max_log_n: usize,
        actual: String,
        expected: String,
    },
}

/// The Dory prover setup for `max_log_n`, derived from the public seed.
pub fn prover_setup(max_log_n: usize) -> ProverSetup<BN254> {
    assert!(max_log_n >= 1);
    assert!(max_log_n <= DORY_LOG_N_MAX);
    // Square matrices, as in `ProverSetup::new`.
    let n = 1usize << max_log_n.div_ceil(2);
    let g1_vec: Vec<ArkG1> = (0..n as u64)
        .into_par_iter()
        .map(|i| ArkG1(g1_generator(max_log_n, b"g1", i).into_group()))
        .collect();
    let g2_vec: Vec<ArkG2> = (0..n as u64)
        .into_par_iter()
        .map(|i| ArkG2(g2_generator(max_log_n, b"g2", i).into_group()))
        .collect();
    let h1 = ArkG1(g1_generator(max_log_n, b"h1", 0).into_group());
    let h2 = ArkG2(g2_generator(max_log_n, b"h2", 0).into_group());
    let ht = BN254::pair(&h1, &h2);
    assert_eq!(g1_vec.len(), n);
    assert_eq!(g2_vec.len(), n);
    ProverSetup {
        g1_vec,
        g2_vec,
        h1,
        h2,
        ht,
    }
}

/// The exact bytes of `dory_N.urs`: the prover setup, then the verifier
/// setup derived from it, both compressed, as `dory-pcs` writes them.
pub fn urs_file_bytes(prover: &ProverSetup<BN254>) -> Vec<u8> {
    let verifier: VerifierSetup<BN254> = prover.to_verifier_setup();
    let mut bytes = Vec::new();
    prover
        .serialize_compressed(&mut bytes)
        .expect("serialize to memory");
    verifier
        .serialize_compressed(&mut bytes)
        .expect("serialize to memory");
    assert!(!bytes.is_empty());
    bytes
}

/// Makes every pinned `dory_N.urs` in the cache the deterministic setup.
/// Call before any Jolt preprocessing of an Arbor guest. Fast when the cache
/// already holds the right files; otherwise generates them (about a minute
/// for size 34) and replaces whatever was there.
pub fn install_pinned() -> Result<(), SetupError> {
    for &(max_log_n, expected) in DORY_URS_PINS {
        install(max_log_n, expected)?;
    }
    Ok(())
}

/// Makes `dory_{max_log_n}.urs` the deterministic setup, and checks that its
/// SHA-256 is `expected_hex`.
pub fn install(max_log_n: usize, expected_hex: &str) -> Result<(), SetupError> {
    assert_eq!(expected_hex.len(), 64);
    let directory = cache_directory().ok_or(SetupError::CacheDirectory)?;
    std::fs::create_dir_all(&directory)?;
    // The lock Jolt takes around its own load-or-generate, so a concurrent
    // prover never generates a random setup in between.
    let lock = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(directory.join("dory.lock"))?;
    lock.lock()?;

    let path = directory.join(format!("dory_{max_log_n}.urs"));
    if file_sha256_hex(&path)?.as_deref() == Some(expected_hex) {
        return Ok(());
    }
    if path.exists() {
        tracing::warn!(path = %path.display(), "replacing a Dory setup that is not Arbor's deterministic one");
    }
    tracing::info!(
        max_log_n,
        "deriving the Dory setup from {:?}",
        "arbor/dory/v1"
    );
    let prover = prover_setup(max_log_n);
    let verifier = prover.to_verifier_setup();
    dory::setup::save_setup(&prover, &verifier, max_log_n);

    let actual = file_sha256_hex(&path)?.unwrap_or_default();
    if actual != expected_hex {
        return Err(SetupError::PinMismatch {
            max_log_n,
            actual,
            expected: expected_hex.to_string(),
        });
    }
    Ok(())
}

/// A G1 generator: the first hashed x-coordinate on the curve.
fn g1_generator(max_log_n: usize, label: &[u8; 2], index: u64) -> G1Affine {
    for attempt in 0..LIFT_ATTEMPTS_MAX {
        let x = base_field(max_log_n, label, index, attempt, 0);
        let greatest = sign(max_log_n, label, index, attempt);
        if let Some(point) = G1Affine::get_point_from_x_unchecked(x, greatest) {
            let point = point.mul_by_cofactor_to_group().into_affine();
            assert!(!point.is_zero());
            assert!(point.is_in_correct_subgroup_assuming_on_curve());
            return point;
        }
    }
    panic!("no G1 point in {LIFT_ATTEMPTS_MAX} attempts");
}

/// A G2 generator: the first hashed Fq2 x-coordinate on the twist, times
/// the cofactor.
fn g2_generator(max_log_n: usize, label: &[u8; 2], index: u64) -> G2Affine {
    for attempt in 0..LIFT_ATTEMPTS_MAX {
        let x = Fq2::new(
            base_field(max_log_n, label, index, attempt, 0),
            base_field(max_log_n, label, index, attempt, 1),
        );
        let greatest = sign(max_log_n, label, index, attempt);
        if let Some(point) = G2Affine::get_point_from_x_unchecked(x, greatest) {
            let point = point.mul_by_cofactor_to_group().into_affine();
            assert!(!point.is_zero());
            assert!(point.is_in_correct_subgroup_assuming_on_curve());
            return point;
        }
    }
    panic!("no G2 point in {LIFT_ATTEMPTS_MAX} attempts");
}

fn seed_hasher(max_log_n: usize, label: &[u8; 2], index: u64, attempt: u32) -> Sha256 {
    let max_log_n = u32::try_from(max_log_n).expect("bounded by DORY_LOG_N_MAX");
    let mut hasher = Sha256::new();
    hasher.update(DORY_SETUP_DOMAIN);
    hasher.update(max_log_n.to_le_bytes());
    hasher.update(label);
    hasher.update(index.to_le_bytes());
    hasher.update(attempt.to_le_bytes());
    hasher
}

/// 512 hashed bits reduced mod q: bias below 2^-250.
fn base_field(max_log_n: usize, label: &[u8; 2], index: u64, attempt: u32, coordinate: u8) -> Fq {
    assert!(coordinate < 2);
    let mut wide = [0u8; 64];
    for (half, chunk) in wide.as_chunks_mut::<32>().0.iter_mut().enumerate() {
        let mut hasher = seed_hasher(max_log_n, label, index, attempt);
        hasher.update([coordinate, half as u8]);
        chunk.copy_from_slice(&hasher.finalize());
    }
    Fq::from_be_bytes_mod_order(&wide)
}

fn sign(max_log_n: usize, label: &[u8; 2], index: u64, attempt: u32) -> bool {
    let mut hasher = seed_hasher(max_log_n, label, index, attempt);
    hasher.update([0xff]);
    hasher.finalize()[0] & 1 == 1
}

/// The directory `dory-pcs` caches setups in (its `get_storage_path`).
pub fn cache_directory() -> Option<PathBuf> {
    let mut directory = if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local_app_data)
    } else {
        let home = PathBuf::from(std::env::var("HOME").ok()?);
        let macos_caches = home.join("Library").join("Caches");
        if macos_caches.exists() {
            macos_caches
        } else {
            home.join(".cache")
        }
    };
    directory.push("dory");
    Some(directory)
}

fn file_sha256_hex(path: &PathBuf) -> Result<Option<String>, std::io::Error> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    // Bounded: a setup file is at most a few hundred MiB.
    for _ in 0..(1u32 << 12) {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(Some(hex(&hasher.finalize())));
        }
        hasher.update(&buffer[..read]);
    }
    Err(std::io::Error::other("Dory setup file over 4 GiB"))
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compressed(point: &impl DorySerialize) -> String {
        let mut bytes = Vec::new();
        point.serialize_compressed(&mut bytes).unwrap();
        hex(&bytes)
    }

    /// Fixes the derivation byte for byte. If this fails after a dependency
    /// update, the update changed the generators: do not re-pin; bump the
    /// domain and the pins together on purpose.
    #[test]
    fn known_answers_for_the_first_generators() {
        let setup = prover_setup(4);
        let answers = [
            compressed(&setup.g1_vec[0]),
            compressed(&setup.g1_vec[3]),
            compressed(&setup.g2_vec[0]),
            compressed(&setup.h1),
            compressed(&setup.h2),
            hex(&Sha256::digest(urs_file_bytes(&setup))),
        ];
        assert_eq!(answers, KNOWN_ANSWERS);
    }

    #[test]
    fn generators_are_distinct_and_depend_on_size() {
        let small = prover_setup(4);
        assert_eq!(small.g1_vec.len(), 4);
        for (i, a) in small.g1_vec.iter().enumerate() {
            assert_ne!(a.0, small.h1.0);
            for b in &small.g1_vec[i + 1..] {
                assert_ne!(a.0, b.0);
            }
        }
        let other = prover_setup(6);
        assert_ne!(small.g1_vec[0].0, other.g1_vec[0].0);
        // Deterministic: a second derivation is identical.
        assert_eq!(urs_file_bytes(&small), urs_file_bytes(&prover_setup(4)));
    }

    /// The G1 answers were checked against an independent Python
    /// derivation (affine x, little endian, with arkworks' sign flag).
    const KNOWN_ANSWERS: [&str; 6] = [
        "ea277f51a89f2d7fbd421f66c1ec53d626ef18a54e16735e253d5631536f0f83",
        "e521b1fcfbd84e0e8b79f230e9a51f4c4c21b4b969a2cd5a34831253b7a31020",
        "65c86d11b7e338f407801119f87208dde0bc7cc95f8667dd0800b85c3acb08069083958187bfcb167be0aa83d755926aac925205506303e1b13940d190821885",
        "0c574fb8b0ad9b4104038ac6f7ffb4be3e3744695e6d46c4a3a55ba114be2911",
        "2dbeaec321119ce15ff340fc63850ec635f7c65bee0e931c9276d30344e7a61736a4889eb4e64047dd1890a3e541f2cccdffd06cba13feb0fbae9c7bac661814",
        "3912fecb4e726adf1ec301c6975fb02b88ff77664feb58ae59c93bf1198cb591",
    ];
}
