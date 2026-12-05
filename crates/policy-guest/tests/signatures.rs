//! Cycles per signature verification inside the guest, by scheme.
//!
//! ```sh
//! cargo test --release -p arbor-policy-guest --test signatures -- --ignored --nocapture
//! ```
//!
//! Also a differential check: the guest must accept exactly the signatures
//! the native libraries accept (`ed25519-dalek`, `p256`, `k256`), including
//! one tampered signature per scheme.

extern crate jolt_inlines_blake3;
extern crate jolt_inlines_p256;
extern crate jolt_inlines_secp256k1;
extern crate jolt_inlines_sha2;

mod common;

use arbor_policy::rules::p256 as p256_rule;
use arbor_policy_guest::analyze_verify_signatures;
use arbor_policy_guest::signatures::{Scheme, SignatureCase};
use common::{marker_totals, Captured};

const PER_SCHEME: u64 = 4;

/// A bank-transfer-sized message (about 190 bytes), like a real entry.
fn message(index: u64) -> Vec<u8> {
    format!("arbor/e1 transfer {index:06} from ACCT-1001 to ACCT-2044 amount 150000 USD memo Invoice payment reference TXN-2026-{index:05} padding to the size of a signed bank transfer envelope ......").into_bytes()
}

fn sign(scheme: Scheme, message: &[u8]) -> (Vec<u8>, Vec<u8>) {
    match scheme {
        Scheme::Ed25519 => {
            use ed25519_dalek::Signer as _;
            let key = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
            (
                key.verifying_key().to_bytes().to_vec(),
                key.sign(message).to_bytes().to_vec(),
            )
        }
        Scheme::P256 => {
            use p256::ecdsa::signature::Signer as _;
            let key = p256::ecdsa::SigningKey::from_bytes(&[0x11; 32].into()).unwrap();
            let signature: p256::ecdsa::Signature = key.sign(message);
            let point = key.verifying_key().to_encoded_point(false);
            let signature = p256_rule::normalize_s(&signature.to_bytes().into());
            (point.as_bytes()[1..].to_vec(), signature.to_vec())
        }
        Scheme::Secp256k1Ecdsa => {
            use k256::ecdsa::signature::Signer as _;
            let key = k256::ecdsa::SigningKey::from_bytes(&[0x22; 32].into()).unwrap();
            let signature: k256::ecdsa::Signature = key.sign(message);
            let point = key.verifying_key().to_encoded_point(false);
            (
                point.as_bytes()[1..].to_vec(),
                signature.to_bytes().to_vec(),
            )
        }
        Scheme::Bip340 => {
            use k256::elliptic_curve::sec1::ToEncodedPoint as _;
            use sha2_digest::digest;
            let key = k256::schnorr::SigningKey::from_bytes(&[0x33; 32]).unwrap();
            let signature = key.sign_raw(&digest(message), &[0x44; 32]).unwrap();
            let point = key.verifying_key().as_affine().to_encoded_point(false);
            (
                point.as_bytes()[1..].to_vec(),
                signature.to_bytes().to_vec(),
            )
        }
    }
}

mod sha2_digest {
    pub fn digest(message: &[u8]) -> [u8; 32] {
        arbor_policy::sha256(&[message])
    }
}

fn native_accepts(case: &SignatureCase) -> bool {
    match case.scheme {
        Scheme::Ed25519 | Scheme::P256 => arbor_policy_guest::signatures::verify(case),
        Scheme::Secp256k1Ecdsa => {
            use k256::ecdsa::signature::Verifier as _;
            let mut sec1 = vec![4u8];
            sec1.extend_from_slice(&case.key);
            let key = k256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).unwrap();
            let signature = k256::ecdsa::Signature::from_slice(&case.signature).unwrap();
            key.verify(&case.message, &signature).is_ok()
        }
        Scheme::Bip340 => {
            let key = k256::schnorr::VerifyingKey::from_bytes(&case.key[..32]).unwrap();
            let Ok(signature) = k256::schnorr::Signature::try_from(case.signature.as_slice())
            else {
                return false;
            };
            key.verify_raw(&sha2_digest::digest(&case.message), &signature)
                .is_ok()
        }
    }
}

#[test]
#[ignore = "needs the jolt CLI; run with --release --ignored --nocapture"]
fn cycles_per_signature() {
    let log = Captured::default();
    let writer = log.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();

    let schemes = [
        Scheme::Ed25519,
        Scheme::P256,
        Scheme::Secp256k1Ecdsa,
        Scheme::Bip340,
    ];
    let mut cases = vec![];
    for scheme in schemes {
        for index in 0..PER_SCHEME {
            let message = message(index);
            let (key, signature) = sign(scheme, &message);
            cases.push(SignatureCase {
                scheme,
                key,
                message,
                signature,
            });
        }
    }
    // One tampered signature per scheme: flip a bit of the message after signing.
    // Their cycles are excluded from the per-signature averages below.
    let mut tampered = vec![];
    for scheme in schemes {
        let mut case = cases.iter().find(|c| c.scheme == scheme).unwrap().clone();
        case.message[0] ^= 1;
        tampered.push(case);
    }

    let valid_summary = analyze_verify_signatures(cases.clone());
    let valid_log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    log.0.lock().unwrap().clear();
    assert!(!valid_summary.io_device.panic);
    let valid_out: Vec<bool> =
        jolt::postcard::from_bytes(&valid_summary.io_device.outputs).unwrap();

    let tampered_summary = analyze_verify_signatures(tampered.clone());
    let tampered_out: Vec<bool> =
        jolt::postcard::from_bytes(&tampered_summary.io_device.outputs).unwrap();

    for (case, guest) in cases
        .iter()
        .chain(&tampered)
        .zip(valid_out.iter().chain(&tampered_out))
    {
        assert_eq!(*guest, native_accepts(case), "{:?}", case.scheme);
    }
    assert!(valid_out.iter().all(|v| *v));
    assert!(tampered_out.iter().all(|v| !*v));

    let totals = marker_totals(&valid_log);
    println!("| scheme | cycles per verification |");
    println!("| --- | ---: |");
    for scheme in schemes {
        println!("| {:?} | {} |", scheme, totals[scheme.label()] / PER_SCHEME);
    }
}
