//! Arbor append-proof (Jolt zero-knowledge) verification for the browser.
//!
//! `arbor_verify::Verifier` builds its check from `#[jolt::provable]`'s
//! generated `build_verifier_prove_append`, which jolt-sdk compiles out on
//! wasm32. This crate makes the same call that function makes:
//! `jolt_verifier::verify` with the statement as the guest's public output
//! and the panic flag false. A native test checks it agrees with
//! arbor-verify on real proofs.
//!
//! The verifier key is the one `arbor setup` writes (`Verifier::key_bytes`);
//! its SHA-256 is the key ID proof files name. It holds the Dory verifier
//! setup, so no URS file is needed, and this crate never calls
//! `setup_verifier` (on wasm32 that would make a fresh random setup).
//!
//! wasm ABI, JSON replies, no generated bindings:
//! - `zk_alloc(len)` returns a buffer to write into;
//! - `zk_load_key(ptr, len)` takes `user pin (32 bytes, zero for none) || key`,
//!   refuses a key whose ID is neither in [`PINNED_KEY_IDS`] nor the user's
//!   pin, then decodes and caches it (about 0.3 s);
//! - `zk_pins()` lists the compiled pins;
//! - `zk_verify(ptr, len)` takes `u32 BE statement JSON length || statement
//!   JSON || Jolt proof bytes` and verifies against the cached key;
//! - each returns the reply length, and the reply is at `zk_reply_ptr()`.

use arbor_core::{AppendStatement, APPEND_STATEMENT_VERSION};
use jolt_sdk as jolt;

/// Largest serialized Jolt proof decoded. Matches `arbor_verify::PROOF_BYTES_MAX`.
pub const PROOF_BYTES_MAX: usize = 16 << 20;
/// Largest verifier key decoded. Today's key is 2.8 MB.
pub const KEY_BYTES_MAX: usize = 64 << 20;
/// Largest statement JSON.
pub const STATEMENT_BYTES_MAX: usize = 4096;

/// Verifier key IDs compiled into this build: `arbor_verify::APPEND_VERIFIER_KEY_ID`,
/// the key anyone rebuilds from the guest and the deterministic Dory setup
/// (seed `arbor/dory/v1`). The key carries the Dory setup, so pinning its ID
/// pins the setup too: a key from any other setup is refused unless the
/// reader pins it.
pub const PINNED_KEY_IDS: [&str; 1] = [include!(concat!(env!("OUT_DIR"), "/pinned_key_id.rs"))];

/// The compiled pins.
pub fn pinned_key_ids() -> Vec<&'static str> {
    PINNED_KEY_IDS.to_vec()
}

/// Who vouches for a key: the build or the reader.
pub fn check_pin(key_id: &str, user_pin: Option<&str>) -> Result<&'static str, String> {
    assert_eq!(key_id.len(), 64);
    if pinned_key_ids().contains(&key_id) {
        return Ok("build");
    }
    if user_pin == Some(key_id) {
        return Ok("user");
    }
    Err(format!(
        "verifier key {key_id} is not pinned: neither compiled into this page nor pinned by you"
    ))
}

/// A decoded verifier key.
pub struct VerifierKey {
    preprocessing: jolt::JoltVerifierPreprocessing,
    /// SHA-256 of the key bytes, hex.
    pub key_id: String,
}

impl VerifierKey {
    pub fn decode(bytes: &[u8]) -> Result<VerifierKey, String> {
        if bytes.len() > KEY_BYTES_MAX {
            return Err(format!("key is over {KEY_BYTES_MAX} bytes"));
        }
        let preprocessing: jolt::JoltVerifierPreprocessing =
            jolt::deserialize_verifier_object(bytes).map_err(|e| format!("verifier key: {e}"))?;
        use sha2::{Digest, Sha256};
        let key_id = Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok(VerifierKey {
            preprocessing,
            key_id,
        })
    }

    /// `Ok(())` when the proof shows the statement holds. Rejects proofs
    /// made without zero knowledge, as arbor-verify does.
    pub fn verify(&self, statement: &AppendStatement, proof_bytes: &[u8]) -> Result<(), String> {
        if statement.version != APPEND_STATEMENT_VERSION {
            return Err(format!("statement version {}", statement.version));
        }
        if statement.tree_size_new < statement.tree_size_old {
            return Err("statement shrinks the log".into());
        }
        if proof_bytes.len() > PROOF_BYTES_MAX {
            return Err(format!("proof is over {PROOF_BYTES_MAX} bytes"));
        }
        let proof: jolt::RV64IMACProof =
            jolt::deserialize_verifier_object(proof_bytes).map_err(|e| format!("proof: {e}"))?;
        let blind_fold = jolt::jolt_verifier::ZkConfig::BlindFold;
        if !proof.claims.is_zk() || proof.protocol.zk != blind_fold {
            return Err("proof is not zero-knowledge".into());
        }
        let layout = self.preprocessing.program.memory_layout();
        let config = jolt::MemoryConfig {
            max_input_size: layout.max_input_size,
            max_output_size: layout.max_output_size,
            max_untrusted_advice_size: layout.max_untrusted_advice_size,
            max_trusted_advice_size: layout.max_trusted_advice_size,
            stack_size: layout.stack_size,
            heap_size: layout.heap_size,
            program_size: Some(layout.program_size),
        };
        let mut io = jolt::JoltDevice::new(&config);
        // The guest's public output is the statement; a run that panicked
        // (rejected its witness) proves nothing.
        let mut output = jolt::postcard::to_stdvec(statement).map_err(|e| e.to_string())?;
        io.outputs.append(&mut output);
        io.panic = false;
        jolt::jolt_verifier::verify::<
            jolt::VerifierField,
            jolt::VerifierPCS,
            jolt::VerifierVC,
            jolt::VerifierTranscript<'_>,
        >(&self.preprocessing, &io, &proof, None)
        .map_err(|e| format!("rejected: {e}"))
    }
}

/// Check a `zk_load_key` request's pin before decoding the key.
pub fn load_pinned(request: &[u8]) -> Result<(VerifierKey, &'static str), String> {
    let (pin, key) = request
        .split_first_chunk::<32>()
        .ok_or("request too short")?;
    if key.len() > KEY_BYTES_MAX {
        return Err(format!("key is over {KEY_BYTES_MAX} bytes"));
    }
    use sha2::{Digest, Sha256};
    let key_id: String = Sha256::digest(key)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let user_pin: Option<String> =
        (*pin != [0u8; 32]).then(|| pin.iter().map(|b| format!("{b:02x}")).collect());
    // Refuse before decoding: an unpinned key never reaches the verifier.
    let pinned_by = check_pin(&key_id, user_pin.as_deref())?;
    let decoded = VerifierKey::decode(key)?;
    assert_eq!(decoded.key_id, key_id);
    Ok((decoded, pinned_by))
}

/// Split a `zk_verify` request into the statement and the proof bytes.
pub fn parse_request(request: &[u8]) -> Result<(AppendStatement, &[u8]), String> {
    let (length, rest) = request
        .split_first_chunk::<4>()
        .ok_or("request too short")?;
    let length = u32::from_be_bytes(*length) as usize;
    if length > STATEMENT_BYTES_MAX || length > rest.len() {
        return Err("bad statement length".into());
    }
    let (statement, proof) = rest.split_at(length);
    let statement = serde_json::from_slice(statement).map_err(|e| format!("statement: {e}"))?;
    Ok((statement, proof))
}

#[cfg(target_arch = "wasm32")]
mod abi {
    use std::cell::RefCell;

    use serde::Serialize;

    use super::{parse_request, VerifierKey, KEY_BYTES_MAX};

    #[derive(Serialize)]
    struct Reply {
        ok: bool,
        error: Option<String>,
        key_id: Option<String>,
        pinned_by: Option<&'static str>,
    }

    thread_local! {
        static KEY: RefCell<Option<VerifierKey>> = const { RefCell::new(None) };
        static REPLY: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }

    fn reply(ok: Result<Option<(String, &'static str)>, String>) -> usize {
        let reply = match ok {
            Ok(loaded) => Reply {
                ok: true,
                error: None,
                key_id: loaded.as_ref().map(|(key_id, _)| key_id.clone()),
                pinned_by: loaded.map(|(_, pinned_by)| pinned_by),
            },
            Err(error) => Reply {
                ok: false,
                error: Some(error),
                key_id: None,
                pinned_by: None,
            },
        };
        let bytes = serde_json::to_vec(&reply).expect("reply serializes");
        let len = bytes.len();
        REPLY.with(|cell| *cell.borrow_mut() = bytes);
        len
    }

    /// # Safety
    /// `ptr` must come from `zk_alloc(len)`; ownership returns here.
    unsafe fn take(ptr: *mut u8, len: usize) -> Box<[u8]> {
        assert!(!ptr.is_null());
        // SAFETY: the caller passes back the exact buffer zk_alloc made.
        unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) }
    }

    #[no_mangle]
    pub extern "C" fn zk_alloc(len: usize) -> *mut u8 {
        assert!(len <= KEY_BYTES_MAX);
        Box::into_raw(vec![0u8; len].into_boxed_slice()) as *mut u8
    }

    /// # Safety
    /// `ptr` must come from `zk_alloc(len)` and not be used afterwards.
    #[no_mangle]
    pub unsafe extern "C" fn zk_load_key(ptr: *mut u8, len: usize) -> usize {
        let request = unsafe { take(ptr, len) };
        reply(super::load_pinned(&request).map(|(key, pinned_by)| {
            let key_id = key.key_id.clone();
            KEY.with(|cell| *cell.borrow_mut() = Some(key));
            Some((key_id, pinned_by))
        }))
    }

    /// The compiled pins as JSON.
    #[no_mangle]
    pub extern "C" fn zk_pins() -> usize {
        let bytes = serde_json::to_vec(&super::pinned_key_ids()).expect("pins serialize");
        let len = bytes.len();
        REPLY.with(|cell| *cell.borrow_mut() = bytes);
        len
    }

    /// # Safety
    /// `ptr` must come from `zk_alloc(len)` and not be used afterwards.
    #[no_mangle]
    pub unsafe extern "C" fn zk_verify(ptr: *mut u8, len: usize) -> usize {
        let request = unsafe { take(ptr, len) };
        let result = parse_request(&request).and_then(|(statement, proof)| {
            KEY.with(|cell| match cell.borrow().as_ref() {
                Some(key) => key.verify(&statement, proof).map(|()| None),
                None => Err("no verifier key loaded".into()),
            })
        });
        reply(result)
    }

    #[no_mangle]
    pub extern "C" fn zk_reply_ptr() -> *const u8 {
        REPLY.with(|cell| cell.borrow().as_ptr())
    }

    /// Verification draws no randomness; any draw is a bug and fails.
    fn no_randomness(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
        Err(getrandom::Error::UNSUPPORTED)
    }
    getrandom::register_custom_getrandom!(no_randomness);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_requests_are_rejected() {
        assert!(parse_request(&[0, 0]).is_err());
        assert!(parse_request(&[0, 0, 0, 200, b'{']).is_err());
        assert!(VerifierKey::decode(b"not a key").is_err());
    }

    #[test]
    fn unpinned_keys_are_refused_before_decoding() {
        // An unpinned key fails with a pin error even though it would not decode.
        let mut request = vec![0u8; 32];
        request.extend_from_slice(b"some key");
        assert!(load_pinned(&request).err().unwrap().contains("not pinned"));
        // A user pin for a different key does not help.
        request[..32].copy_from_slice(&[7u8; 32]);
        assert!(load_pinned(&request).err().unwrap().contains("not pinned"));
        // The right user pin gets past the pin check (and then fails decoding).
        use sha2::{Digest, Sha256};
        let id = Sha256::digest(b"some key");
        request[..32].copy_from_slice(&id);
        assert!(load_pinned(&request)
            .err()
            .unwrap()
            .starts_with("verifier key:"));
    }

    #[test]
    fn compiled_pin_is_arbor_verify_append_key() {
        assert_eq!(PINNED_KEY_IDS, [arbor_verify::APPEND_VERIFIER_KEY_ID]);
        let id = PINNED_KEY_IDS[0];
        assert_eq!(check_pin(id, None), Ok("build"));
        // A user pin cannot demote the build pin, and the disclosure key is not an append key.
        assert_eq!(check_pin(id, Some(id)), Ok("build"));
        assert!(check_pin(arbor_verify::DISCLOSURE_VERIFIER_KEY_ID, None).is_err());
    }

    /// Agreement with arbor-verify on a real proof. Needs a directory with
    /// `key.bin` (`Verifier::key_bytes`), `statement.json`, and `proof.bin`:
    /// `ARBOR_ZK_TESTDATA=dir cargo test -p arbor-explorer-zk --release -- --ignored`.
    #[test]
    #[ignore]
    fn agrees_with_arbor_verify() {
        let dir = std::path::PathBuf::from(std::env::var("ARBOR_ZK_TESTDATA").unwrap());
        let key_bytes = std::fs::read(dir.join("key.bin")).unwrap();
        let statement: AppendStatement =
            serde_json::from_slice(&std::fs::read(dir.join("statement.json")).unwrap()).unwrap();
        let proof = std::fs::read(dir.join("proof.bin")).unwrap();
        let ours = VerifierKey::decode(&key_bytes).unwrap();
        let theirs = arbor_verify::Verifier::from_key_bytes(&key_bytes).unwrap();
        assert_eq!(ours.key_id, theirs.key_id().unwrap());

        let mut cases = vec![(statement, proof.clone())];
        let mut moved = statement;
        moved.tree_size_new += 1;
        cases.push((moved, proof.clone()));
        let mut flipped = proof.clone();
        let middle = flipped.len() / 2;
        flipped[middle] ^= 1;
        cases.push((statement, flipped));
        for (index, (statement, proof)) in cases.into_iter().enumerate() {
            let expected = theirs
                .verify_append(&arbor_core::AppendProof::new(statement, proof.clone()))
                .unwrap_or(false);
            assert_eq!(
                ours.verify(&statement, &proof).is_ok(),
                expected,
                "case {index}"
            );
            assert_eq!(expected, index == 0, "case {index}");
        }
    }
}
