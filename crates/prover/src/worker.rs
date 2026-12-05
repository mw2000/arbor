//! The stateless prover worker: proves one witness at a time.
//!
//! Before proving, the worker runs the guest's computation natively
//! (`guest::append_checked`). A witness the guest would reject gets 422 at once, so the
//! dispatcher fails the job instead of retrying it on every worker. While a proof runs, other
//! `POST /prove` requests get 409 so the dispatcher moves on to an idle worker.

use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arbor_core::{AppendProof, AppendWitness};
use tracing::{info, warn};

use crate::wire::{self, Message};

/// Proves one witness. `Err` is a prover failure (500), not a rejected witness.
pub type ProveFn = dyn Fn(&AppendWitness) -> Result<AppendProof, String> + Send + Sync;

/// Longest wait for a request to arrive once a connection is open.
pub const REQUEST_READ_TIMEOUT_MS: u64 = 30_000;

/// Serves `listener` forever, one connection per thread, at most one proof at a time.
pub fn serve(listener: TcpListener, prove: Arc<ProveFn>) {
    let busy = Arc::new(AtomicBool::new(false));
    info!(address = ?listener.local_addr().ok(), "prover worker listening");
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(error) => {
                warn!(%error, "accept failed");
                continue;
            }
        };
        let (prove, busy) = (Arc::clone(&prove), Arc::clone(&busy));
        std::thread::spawn(move || {
            if let Err(error) = handle(stream, &*prove, &busy) {
                warn!(%error, "request failed");
            }
        });
    }
}

fn handle(mut stream: TcpStream, prove: &ProveFn, busy: &AtomicBool) -> Result<(), String> {
    stream
        .set_read_timeout(Some(Duration::from_millis(REQUEST_READ_TIMEOUT_MS)))
        .map_err(|e| e.to_string())?;
    let request = match wire::read_message(&mut stream) {
        Ok(request) => request,
        Err(error) => {
            reply(&mut stream, wire::STATUS_MALFORMED, error.as_bytes())?;
            return Err(error);
        }
    };
    let (status, body) = route(&request, prove, busy);
    reply(&mut stream, status, &body)
}

fn reply(stream: &mut TcpStream, status: u16, body: &[u8]) -> Result<(), String> {
    wire::write_response(stream, status, body).map_err(|e| format!("write response: {e}"))
}

/// Decides the response for one request. Holds `busy` for the whole proof.
pub fn route(request: &Message, prove: &ProveFn, busy: &AtomicBool) -> (u16, Vec<u8>) {
    match request.first_line.split(' ').take(2).collect::<Vec<_>>()[..] {
        ["GET", "/health"] => (wire::STATUS_OK, b"ok".to_vec()),
        ["POST", "/prove"] => {
            if busy.swap(true, Ordering::AcqRel) {
                return (wire::STATUS_BUSY, b"already proving".to_vec());
            }
            let response = prove_request(&request.body, prove);
            let was_busy = busy.swap(false, Ordering::AcqRel);
            assert!(was_busy);
            response
        }
        _ => (wire::STATUS_NOT_FOUND, Vec::new()),
    }
}

fn prove_request(body: &[u8], prove: &ProveFn) -> (u16, Vec<u8>) {
    let witness: AppendWitness = match postcard::from_bytes(body) {
        Ok(witness) => witness,
        Err(error) => {
            return (
                wire::STATUS_MALFORMED,
                format!("witness: {error}").into_bytes(),
            )
        }
    };
    // The panic message and the error never carry entry data.
    if let Err(error) = guest::append_checked(&witness) {
        return (wire::STATUS_REJECTED, format!("{error:?}").into_bytes());
    }
    let started = std::time::Instant::now();
    match prove(&witness) {
        Ok(proof) => {
            info!(seconds = started.elapsed().as_secs_f64(), "proved");
            match postcard::to_allocvec(&proof) {
                Ok(bytes) => (wire::STATUS_OK, bytes),
                Err(error) => (wire::STATUS_FAILED, format!("encode: {error}").into_bytes()),
            }
        }
        Err(error) => (wire::STATUS_FAILED, error.into_bytes()),
    }
}
