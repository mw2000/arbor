//! `arbor receipt --server`: fetch an entry owner's receipt and the proof of
//! the batch that covers it from an Arbor service.

use arbor_core::{AppendProof, EntryReceipt, Hash};
use arbor_proof_file::{ProofFile, ReceiptFile, FILE_BYTES_MAX};
use arbor_server::proto::arbor_client::ArborClient;
use arbor_server::proto::{GetJobStatusRequest, GetReceiptRequest, SubmitAppendRequest};

use crate::check::CheckError;

/// Largest gRPC message accepted from the service.
const MESSAGE_BYTES_MAX: usize = FILE_BYTES_MAX;

fn unavailable(error: impl std::fmt::Display) -> CheckError {
    CheckError::ServerUnavailable(error.to_string())
}

/// The receipt for entry `index` of `job`, and its batch's proof as a proof
/// file. The service stores no anchor or policy bytes, so the caller anchors
/// the root with `--log`; `verifier_key_id` is the auditor's own key, since
/// the proof is verified under it either way.
pub async fn fetch_receipt(
    endpoint: &str,
    job: &str,
    index: u32,
    entry: Vec<u8>,
    key_id: Hash,
) -> Result<(ReceiptFile, ProofFile), CheckError> {
    let span = tracing::info_span!("get_receipt", job, index);
    let _guard = span.enter();
    let mut client = ArborClient::connect(endpoint.to_string())
        .await
        .map_err(unavailable)?
        .max_decoding_message_size(MESSAGE_BYTES_MAX);
    let response = client
        .get_receipt(GetReceiptRequest {
            job_id: job.to_string(),
            index,
        })
        .await
        .map_err(|status| match status.code() {
            tonic::Code::FailedPrecondition => CheckError::ServerUnavailable(format!(
                "the receipt is not ready yet (the batch is still being proven): {}",
                status.message()
            )),
            _ => unavailable(status.message()),
        })?
        .into_inner();
    let receipt: EntryReceipt = serde_json::from_slice(&response.receipt)
        .map_err(|e| unavailable(format!("receipt: {e}")))?;
    let status = client
        .get_job_status(GetJobStatusRequest {
            job_id: job.to_string(),
        })
        .await
        .map_err(|s| unavailable(s.message()))?
        .into_inner();
    let proof: AppendProof = serde_json::from_slice(&status.append_proof)
        .map_err(|e| unavailable(format!("append proof: {e}")))?;
    assert_eq!(receipt.inclusion.leaf_index, response.leaf_index);
    let receipt_file = ReceiptFile {
        statement: receipt.statement,
        leaf_index: receipt.inclusion.leaf_index,
        inclusion: receipt.inclusion.hashes,
        entry,
        nonce: receipt.nonce,
    };
    let proof_file = ProofFile {
        statement: proof.statement,
        verifier_key_id: key_id,
        proof_bytes: proof.proof_bytes,
        policy_bytes: None,
        anchor: None,
    };
    Ok((receipt_file, proof_file))
}

/// Submit entries to the service and return its job ID. The service draws
/// the nonces and writes only commitments to the log.
pub async fn submit(endpoint: &str, entries: Vec<Vec<u8>>) -> Result<String, CheckError> {
    assert!(!entries.is_empty());
    let span = tracing::info_span!("submit_append", entries = entries.len());
    let _guard = span.enter();
    let mut client = ArborClient::connect(endpoint.to_string())
        .await
        .map_err(unavailable)?;
    let response = client
        .submit_append(SubmitAppendRequest { leaves: entries })
        .await
        .map_err(|status| unavailable(status.message()))?
        .into_inner();
    assert!(!response.job_id.is_empty());
    Ok(response.job_id)
}
