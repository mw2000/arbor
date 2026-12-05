//! "Check my receipt": an entry owner's receipt, verified against a
//! witness-cosigned checkpoint.
//!
//! 1. The entry and nonce open the leaf commitment, and the inclusion path
//!    leads from that leaf to the statement's `root_new`.
//! 2. A checkpoint the log signed and the trusted witnesses cosigned
//!    verifies.
//! 3. A consistency proof shows `root_new` is a prefix of that checkpoint.
//!
//! The consistency hashes come from the explorer server, which is not
//! trusted: they either reproduce the cosigned root or the check fails.

use arbor_core::{
    verify_consistency, verify_receipt, EntryReceipt, Hash, LeafMode, APPEND_STATEMENT_VERSION,
};
use arbor_proof_file::{ReceiptFile, CONSISTENCY_HASHES_MAX, ENTRY_BYTES_MAX};
use serde::{Deserialize, Serialize};

use crate::checkpoint::{self, CheckpointReport, TrustedLog};
use crate::{all_passed, hex, parse_hash, Check};

#[derive(Debug, Deserialize)]
pub struct ReceiptRequest {
    /// An `arbor-receipt` file (from `arbor prove`), which carries the entry.
    pub receipt_file: Option<String>,
    /// Or the service's `GetReceipt` reply plus the entry, in hex.
    pub entry_receipt: Option<EntryReceipt>,
    pub entry_hex: Option<String>,
    pub trust: TrustedLog,
    /// The cosigned checkpoint to check against, and the consistency proof
    /// from `root_new` to it (empty when the sizes are equal).
    pub checkpoint_note: String,
    #[serde(default)]
    pub consistency_hex: Vec<String>,
    pub now_s: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct ReceiptReport {
    pub ok: bool,
    pub error: Option<String>,
    pub leaf_index: u64,
    pub tree_size: u64,
    pub root_new_hex: String,
    pub leaf_mode: Option<LeafMode>,
    pub entry_bytes: usize,
    /// The statement the receipt is for, so the page can find and verify its proof.
    pub statement: Option<arbor_core::AppendStatement>,
    pub checkpoint: Option<CheckpointReport>,
    pub checks: Vec<Check>,
}

pub fn check(request: &ReceiptRequest) -> ReceiptReport {
    let mut report = ReceiptReport {
        ok: false,
        error: None,
        leaf_index: 0,
        tree_size: 0,
        root_new_hex: String::new(),
        leaf_mode: None,
        entry_bytes: 0,
        statement: None,
        checkpoint: None,
        checks: Vec::new(),
    };
    let (receipt, entry) = match parse(request) {
        Ok(parsed) => parsed,
        Err(error) => {
            report.error = Some(error);
            return report;
        }
    };
    // Statement version 7 introduced leaf v2 commitments, so an older receipt
    // opens a leaf v1 commitment, which this release does not recompute.
    // Version 8 only adds `transition_count`; receipts follow the current
    // version like proofs.
    if receipt.statement.version != APPEND_STATEMENT_VERSION {
        report.error = Some(format!(
            "receipt statement version {} is not supported (expected {APPEND_STATEMENT_VERSION}, leaf v2 commitments)",
            receipt.statement.version
        ));
        return report;
    }
    report.leaf_index = receipt.inclusion.leaf_index;
    report.tree_size = receipt.statement.tree_size_new;
    report.root_new_hex = hex(&receipt.statement.root_new);
    report.leaf_mode = Some(receipt.statement.leaf_mode);
    report.entry_bytes = entry.len();
    report.statement = Some(receipt.statement);

    let opens = verify_receipt(&receipt, &entry);
    let detail = match (opens, receipt.statement.leaf_mode) {
        (true, LeafMode::Committed) => "entry and nonce open the leaf; the path reaches root_new",
        (true, LeafMode::Plain) => "the plain leaf's path reaches root_new",
        (false, _) => "the entry, nonce, or path does not reach root_new",
    };
    report.checks.push(Check::new("inclusion", opens, detail));

    let checkpoint_report = checkpoint::check(&checkpoint::CheckpointRequest {
        trust: request.trust.clone(),
        note: request.checkpoint_note.clone(),
        now_s: request.now_s,
    });
    report.checks.push(Check::new(
        "checkpoint",
        checkpoint_report.ok,
        match &checkpoint_report.error {
            None => format!(
                "signed by the log, cosigned by {} of {} required witnesses",
                checkpoint_report.cosigned, checkpoint_report.quorum
            ),
            Some(error) => error.clone(),
        },
    ));
    report
        .checks
        .push(consistency_check(request, &receipt, &checkpoint_report));
    report.checkpoint = Some(checkpoint_report);
    report.ok = all_passed(&report.checks);
    assert!(report.checks.len() == 3);
    report
}

fn parse(request: &ReceiptRequest) -> Result<(EntryReceipt, Vec<u8>), String> {
    match (&request.receipt_file, &request.entry_receipt) {
        (Some(text), None) => {
            let file = ReceiptFile::from_json(text.as_bytes()).map_err(|e| e.to_string())?;
            Ok((file.entry_receipt(), file.entry))
        }
        (None, Some(receipt)) => {
            let text = request
                .entry_hex
                .as_deref()
                .ok_or("entry_hex is required")?;
            if text.len() / 2 > ENTRY_BYTES_MAX {
                return Err(format!("entry is over {ENTRY_BYTES_MAX} bytes"));
            }
            let entry = arbor_proof_file::unhex(text.trim()).ok_or("entry is not hex")?;
            if receipt.inclusion.hashes.len() > arbor_proof_file::INCLUSION_HASHES_MAX {
                return Err("inclusion path is too long".into());
            }
            Ok((receipt.clone(), entry))
        }
        _ => Err("give a receipt file, or a service receipt and its entry".into()),
    }
}

fn consistency_check(
    request: &ReceiptRequest,
    receipt: &EntryReceipt,
    checkpoint: &CheckpointReport,
) -> Check {
    if !checkpoint.ok {
        return Check::new(
            "consistency",
            false,
            "no verified checkpoint to check against",
        );
    }
    if request.consistency_hex.len() > CONSISTENCY_HASHES_MAX {
        return Check::new("consistency", false, "consistency proof is too long");
    }
    let hashes: Result<Vec<Hash>, String> = request
        .consistency_hex
        .iter()
        .map(|h| parse_hash("consistency", h))
        .collect();
    let hashes = match hashes {
        Ok(hashes) => hashes,
        Err(error) => return Check::new("consistency", false, error),
    };
    let root = parse_hash("root", &checkpoint.root_hex).expect("verified checkpoint root");
    let statement = &receipt.statement;
    let consistent = if checkpoint.size == statement.tree_size_new {
        hashes.is_empty() && root == statement.root_new
    } else {
        checkpoint.size > statement.tree_size_new
            && verify_consistency(
                statement.tree_size_new,
                checkpoint.size,
                &statement.root_new,
                &root,
                &hashes,
            )
    };
    Check::new(
        "consistency",
        consistent,
        if consistent {
            format!(
                "root_new at {} leaves is a prefix of the checkpoint at {}",
                statement.tree_size_new, checkpoint.size
            )
        } else {
            "root_new is not a prefix of the checkpoint".to_string()
        },
    )
}
