//! Proving chunk witnesses on a bounded pool of threads.
//!
//! Jolt parallelizes inside one proof with rayon, but parts of a proof are
//! serial, so several proofs at once keep more cores busy. Each concurrent
//! proof holds its own trace and polynomials, so memory, not cores, usually
//! bounds `concurrency`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use arbor_core::{AppendProof, AppendStatement, AppendWitness};
use jolt_sdk::{JoltDevice, PrivateInput, RV64IMACProof};

use crate::PROVE_CONCURRENCY_MAX;

/// The closure `guest::build_prover_prove_append` returns.
pub type ProveFn =
    dyn Fn(PrivateInput<AppendWitness>) -> (AppendStatement, RV64IMACProof, JoltDevice) + Sync;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProveError {
    /// `concurrency` is 0 or above `PROVE_CONCURRENCY_MAX`.
    Concurrency,
    /// The guest panicked on chunk `index`: its witness is invalid.
    GuestPanicked {
        index: usize,
    },
    Serialize {
        index: usize,
        message: String,
    },
}

/// Proves every witness, at most `concurrency` at a time, and returns the
/// proofs in witness order.
pub fn prove_chunks(
    prove: &ProveFn,
    witnesses: &[AppendWitness],
    concurrency: usize,
) -> Result<Vec<AppendProof>, ProveError> {
    if concurrency == 0 || concurrency > PROVE_CONCURRENCY_MAX {
        return Err(ProveError::Concurrency);
    }
    let next = AtomicUsize::new(0);
    let results: Vec<Mutex<Option<Result<AppendProof, ProveError>>>> =
        witnesses.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..concurrency.min(witnesses.len()) {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                if index >= witnesses.len() {
                    break;
                }
                let result = prove_one(prove, &witnesses[index], index);
                *results[index].lock().expect("no panics while held") = Some(result);
            });
        }
    });
    let proofs: Result<Vec<AppendProof>, ProveError> = results
        .into_iter()
        .map(|slot| {
            slot.into_inner()
                .expect("no poison")
                .expect("every index was taken")
        })
        .collect();
    let proofs = proofs?;
    assert_eq!(proofs.len(), witnesses.len());
    Ok(proofs)
}

fn prove_one(
    prove: &ProveFn,
    witness: &AppendWitness,
    index: usize,
) -> Result<AppendProof, ProveError> {
    let (statement, proof, device) = prove(PrivateInput::new(witness.clone()));
    if device.panic {
        return Err(ProveError::GuestPanicked { index });
    }
    let proof_bytes =
        jolt_sdk::serialize_verifier_object(&proof).map_err(|error| ProveError::Serialize {
            index,
            message: error.to_string(),
        })?;
    Ok(AppendProof::new(statement, proof_bytes))
}
