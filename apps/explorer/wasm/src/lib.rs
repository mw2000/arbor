//! Browser-side checks for Arbor Explorer.
//!
//! The explorer server only fetches and relays bytes: checkpoint notes,
//! attestation notes, proof statements, receipts, and Merkle proof hashes.
//! Everything a reader relies on is checked here, in the reader's browser:
//! log signatures and witness cosignatures on checkpoints (Ed25519), the
//! attestation signature, how proof statements chain root to root and state
//! to state, and receipts (entry commitment, inclusion path, consistency to a
//! cosigned checkpoint).
//!
//! Not checked here: Jolt zero-knowledge proofs, which the separate
//! `arbor-explorer-zk` module verifies (it is 5.7 MB, so the page loads it on
//! demand in a Web Worker), and ML-DSA-44 cosignatures (aws-lc-rs is C and
//! does not build for wasm32). Reports mark both as skipped, never passed.
//!
//! The wasm ABI is one call, JSON in and JSON out, so the page needs no
//! generated bindings: `explorer_alloc(len)`, write the request, then
//! `explorer_call(ptr, len)` returns the reply length and
//! `explorer_reply_ptr()` where it is.

pub mod attestation;
pub mod chain;
pub mod checkpoint;
pub mod receipt;

use serde::{Deserialize, Serialize};

/// Largest request accepted: a chain of proof files.
pub const REQUEST_BYTES_MAX: usize = 64 << 20;

/// One request from the page.
#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Checkpoint(checkpoint::CheckpointRequest),
    Attestation(attestation::AttestationRequest),
    Chain(chain::ChainRequest),
    Receipt(Box<receipt::ReceiptRequest>),
}

/// Whether one named check passed. `Skip` means it did not apply or could
/// not run in the browser; `detail` says which.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Fail,
    Skip,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
}

impl Check {
    pub fn new(name: &'static str, passed: bool, detail: impl Into<String>) -> Check {
        let status = if passed { Status::Pass } else { Status::Fail };
        Check {
            name,
            status,
            detail: detail.into(),
        }
    }

    pub fn skip(name: &'static str, detail: impl Into<String>) -> Check {
        Check {
            name,
            status: Status::Skip,
            detail: detail.into(),
        }
    }
}

/// True when no check failed.
pub fn all_passed(checks: &[Check]) -> bool {
    checks.iter().all(|check| check.status != Status::Fail)
}

/// Handle one JSON request and return the JSON reply. Never panics on bad
/// input: malformed requests get `{"error": ...}`.
pub fn handle(request: &[u8]) -> String {
    if request.len() > REQUEST_BYTES_MAX {
        return error_json(&format!(
            "request is {} bytes, over {REQUEST_BYTES_MAX}",
            request.len()
        ));
    }
    let request: Request = match serde_json::from_slice(request) {
        Ok(request) => request,
        Err(error) => return error_json(&format!("bad request: {error}")),
    };
    let reply = match &request {
        Request::Checkpoint(r) => serde_json::to_string(&checkpoint::check(r)),
        Request::Attestation(r) => serde_json::to_string(&attestation::check(r)),
        Request::Chain(r) => serde_json::to_string(&chain::check(r)),
        Request::Receipt(r) => serde_json::to_string(&receipt::check(r)),
    };
    reply.expect("reports serialize")
}

fn error_json(message: &str) -> String {
    serde_json::json!({ "error": message }).to_string()
}

/// Lowercase hex of a hash.
pub fn hex(bytes: &[u8]) -> String {
    arbor_proof_file::hex(bytes)
}

/// Parse a hash from 64 hex digits.
pub fn parse_hash(field: &str, text: &str) -> Result<arbor_core::Hash, String> {
    arbor_proof_file::unhex_hash(text).ok_or_else(|| format!("{field} is not 64 hex digits"))
}

// ---------------------------------------------------------------------------
// wasm32 ABI
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
mod abi {
    use std::cell::RefCell;

    thread_local! {
        static REPLY: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }

    /// A zeroed buffer of `len` bytes for the request. `explorer_call` frees it.
    #[no_mangle]
    pub extern "C" fn explorer_alloc(len: usize) -> *mut u8 {
        assert!(len <= super::REQUEST_BYTES_MAX);
        let buffer = vec![0u8; len].into_boxed_slice();
        Box::into_raw(buffer) as *mut u8
    }

    /// Handle the request in the buffer from `explorer_alloc(len)` and free it.
    /// Returns the reply length; the reply is at `explorer_reply_ptr()`.
    ///
    /// # Safety
    ///
    /// `ptr` must come from `explorer_alloc(len)` and not be used afterwards.
    #[no_mangle]
    pub unsafe extern "C" fn explorer_call(ptr: *mut u8, len: usize) -> usize {
        assert!(!ptr.is_null());
        // SAFETY: the caller passes back the exact buffer explorer_alloc made.
        let request = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) };
        let reply = super::handle(&request).into_bytes();
        let reply_len = reply.len();
        REPLY.with(|cell| *cell.borrow_mut() = reply);
        reply_len
    }

    #[no_mangle]
    pub extern "C" fn explorer_reply_ptr() -> *const u8 {
        REPLY.with(|cell| cell.borrow().as_ptr())
    }

    /// p256 and ed25519-dalek link getrandom through rand_core; verifying
    /// never draws randomness, so any draw is a bug and fails.
    fn no_randomness(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
        Err(getrandom::Error::UNSUPPORTED)
    }
    getrandom::register_custom_getrandom!(no_randomness);
}

#[cfg(test)]
mod tests;
