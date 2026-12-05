//! Pull-based witnessing: follow a tile log and cosign its checkpoints.
//!
//! tlog-witness is push-based (the log calls the witness). Logs that do not
//! call this witness, such as public CT or Rekor logs, can still be witnessed
//! by fetching their checkpoint and building the consistency proof from
//! tiles, then submitting both to the witness locally.

use arbor_log::{LogBackend, LogError};
use arbor_tiles::{Fetcher, TileLog};

use crate::{AddError, AddRequest, Witness, WitnessStore};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FeedError {
    #[error("log: {0}")]
    Log(#[from] LogError),
    #[error("witness: {0}")]
    Witness(#[from] AddError),
}

/// What one feed step did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedOutcome {
    /// The witness cosigned the log's checkpoint, growing from `size_old`.
    Cosigned { size_old: u64, size_new: u64 },
    /// The log's checkpoint is smaller than what the witness already cosigned
    /// (a stale cache, for example); nothing was submitted.
    Behind { size_log: u64, size_witnessed: u64 },
}

/// Fetch `log`'s checkpoint and have `witness` cosign it at `now_s`.
pub async fn feed_once<F: Fetcher, S: WitnessStore>(
    log: &TileLog<F>,
    witness: &Witness<S>,
    now_s: u64,
) -> Result<FeedOutcome, FeedError> {
    let result = feed_unrecorded(log, witness, now_s).await;
    let outcome = match &result {
        Ok(FeedOutcome::Cosigned { .. }) => "cosigned",
        Ok(FeedOutcome::Behind { .. }) => "behind",
        Err(FeedError::Log(_)) => "log_error",
        Err(FeedError::Witness(_)) => "witness_error",
    };
    crate::metrics::WITNESS_FOLLOW_TOTAL
        .with_label_values(&[outcome])
        .inc();
    result
}

async fn feed_unrecorded<F: Fetcher, S: WitnessStore>(
    log: &TileLog<F>,
    witness: &Witness<S>,
    now_s: u64,
) -> Result<FeedOutcome, FeedError> {
    let checkpoint = log.checkpoint().await?;
    let origin = &checkpoint.checkpoint.origin;
    let size_witnessed = witness
        .state(origin)
        .map_err(|e| AddError::Store(e.to_string()))?
        .map_or(0, |state| state.size);
    let size_new = checkpoint.size();
    if size_new < size_witnessed {
        return Ok(FeedOutcome::Behind {
            size_log: size_new,
            size_witnessed,
        });
    }
    let proof = if size_witnessed == 0 || size_witnessed == size_new {
        Vec::new()
    } else {
        log.consistency_proof(size_witnessed, size_new)
            .await?
            .hashes
    };
    let request = AddRequest {
        size_old: size_witnessed,
        proof,
        checkpoint: checkpoint.note,
    };
    witness.add(&request, now_s)?;
    Ok(FeedOutcome::Cosigned {
        size_old: size_witnessed,
        size_new,
    })
}
