//! Every check `arbor verify`, `arbor audit`, and `arbor receipt` run, as
//! pure functions over parsed files. Each failure is one [`CheckError`]
//! variant with a stable [`CheckError::code`] for JSON reports.
//!
//! The zero-knowledge step sits behind [`ProofCheck`] so tests can exercise
//! every other check without the Jolt prover.

use arbor_core::{
    empty_tree_root, verify_consistency, verify_receipt, AppendProof, AppendStatement, Hash,
    LeafMode, APPEND_STATEMENT_VERSION,
};
use arbor_policy::{Policy, PolicyId, State};
use arbor_proof_file::{hex, Anchor, FormatError, ProofFile, ReceiptFile};
use arbor_tiles::{CheckpointError, CheckpointVerifier, Note};

/// Checks the zero-knowledge proof of a statement.
pub trait ProofCheck {
    /// SHA-256 of the verifier key.
    fn key_id(&self) -> Hash;
    /// `Ok(true)` when the proof verifies, `Ok(false)` when it does not, and
    /// `Err` when it is malformed or not zero-knowledge.
    fn verify(&self, proof: &AppendProof) -> Result<bool, String>;
}

/// The Jolt verifier, loaded from a published verifier key.
pub struct JoltCheck {
    verifier: arbor_verify::Verifier,
    key_id: Hash,
}

impl JoltCheck {
    pub fn from_key_bytes(bytes: &[u8]) -> Result<JoltCheck, String> {
        let verifier = arbor_verify::Verifier::from_key_bytes(bytes).map_err(|e| e.to_string())?;
        Ok(JoltCheck::from_verifier(verifier))
    }

    pub fn from_verifier(verifier: arbor_verify::Verifier) -> JoltCheck {
        let key_id_hex = verifier.key_id().expect("a loaded key serializes");
        let key_id = arbor_proof_file::unhex_hash(&key_id_hex).expect("SHA-256 hex");
        JoltCheck { verifier, key_id }
    }
}

impl ProofCheck for JoltCheck {
    fn key_id(&self) -> Hash {
        self.key_id
    }

    fn verify(&self, proof: &AppendProof) -> Result<bool, String> {
        self.verifier
            .verify_append(proof)
            .map_err(|e| e.to_string())
    }
}

/// A tree size and root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeHead {
    pub size: u64,
    pub root: Hash,
}

impl TreeHead {
    pub fn empty() -> TreeHead {
        TreeHead {
            size: 0,
            root: empty_tree_root(),
        }
    }
}

/// Where a chain starts, and why the auditor trusts it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedStart {
    pub head: TreeHead,
    /// The policy state commitment the first batch must start from. `None`
    /// skips that check for the first batch only (a single `arbor verify`
    /// of a batch in the middle of a chain).
    pub state: Option<Hash>,
    /// Human-readable reason, such as `--genesis`.
    pub source: String,
}

impl TrustedStart {
    /// The empty log and the genesis policy state.
    pub fn genesis() -> TrustedStart {
        TrustedStart {
            head: TreeHead::empty(),
            state: Some(State::genesis_commitment().0),
            source: "genesis (empty log, genesis policy state)".into(),
        }
    }

    /// A tree head the auditor already trusts. With `state` unset, the first
    /// batch's `state_before` is not checked (it is unknown mid-chain).
    pub fn at(head: TreeHead, state: Option<Hash>, source: String) -> TrustedStart {
        TrustedStart {
            head,
            state,
            source,
        }
    }
}

/// What the auditor requires of every batch beyond a valid proof.
#[derive(Clone, Debug, Default)]
pub struct Expect {
    /// The policy every batch must have been checked against. `None`
    /// accepts the policy of the first batch and then requires the same one.
    pub policy_id: Option<Hash>,
    /// Accept batches proven without a policy.
    pub allow_no_policy: bool,
    /// Accept batches whose log leaves are the entries themselves. A private
    /// log's auditor requires committed leaves.
    pub allow_plain_leaves: bool,
    /// Inclusive bounds every batch window must fall inside.
    pub window_bounds: Option<(u64, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CheckError {
    #[error("cannot read the file: {0}")]
    Read(String),
    #[error("not a valid proof or receipt file: {0}")]
    Format(#[from] FormatError),
    #[error("statement version {found} is not supported (expected {APPEND_STATEMENT_VERSION})")]
    StatementVersion { found: u32 },
    #[error("statement says the log shrank from {old} to {new} leaves")]
    StatementShrinks { old: u64, new: u64 },
    #[error("proof was made for verifier key {file}, but you are verifying with key {ours}")]
    VerifierKeyMismatch { file: String, ours: String },
    #[error("the batch's log leaves are the entries themselves (plain mode), so anyone who reads the log reads them; pass --allow-plain-leaves for a public log")]
    LeafModePlain,
    #[error("the batch was proven without a policy")]
    PolicyMissing,
    #[error("the file does not include the policy its statement names")]
    PolicyBytesMissing,
    #[error("the file's policy does not decode: {0}")]
    PolicyBytesInvalid(String),
    #[error(
        "the file's policy hashes to {bytes_id}, but the statement proves policy {statement_id}"
    )]
    PolicyBytesMismatch {
        bytes_id: String,
        statement_id: String,
    },
    #[error("the batch was checked against policy {found}, not the expected {expected}")]
    PolicyUnexpected { expected: String, found: String },
    #[error("policy checked {entry_count} entries but the batch appended {appended}")]
    EntryCountMismatch { entry_count: u32, appended: u64 },
    #[error("window [{not_before}, {not_after}] starts after it ends")]
    WindowInvalid { not_before: u64, not_after: u64 },
    #[error("window [{not_before}, {not_after}] is outside the accepted [{min}, {max}]")]
    WindowOutsideBounds {
        not_before: u64,
        not_after: u64,
        min: u64,
        max: u64,
    },
    #[error("the zero-knowledge proof is malformed: {0}")]
    ProofMalformed(String),
    #[error("the zero-knowledge proof does not verify")]
    ProofInvalid,
    #[error(
        "the batch starts from {found_size} leaves with root {found_root}, \
         but the trusted root is {expected_size} leaves with root {expected_root}"
    )]
    RootOldUntrusted {
        expected_size: u64,
        expected_root: String,
        found_size: u64,
        found_root: String,
    },
    #[error("the policy state starts at {found}, but the previous batch ended at {expected}")]
    StateNotChained { expected: String, found: String },
    #[error("the chain has no proof files")]
    ChainEmpty,
    #[error("the chain has {count} files, over the limit of {max}")]
    ChainTooLong { count: usize, max: usize },
    #[error("the anchor's tree head does not parse: {0}")]
    AnchorMalformed(String),
    #[error("the anchor's checkpoint does not verify: {0}")]
    AnchorSignature(String),
    #[error("only {verified} of the required {quorum} trusted witnesses cosigned a tree head that contains the head")]
    WitnessQuorum { verified: usize, quorum: usize },
    #[error("no valid attestation covers the head: {0}")]
    AttestationMissing(String),
    #[error("the attestation does not parse or its signature does not verify: {0}")]
    AttestationInvalid(String),
    #[error("the attestation does not match the audited chain: {0}")]
    AttestationMismatch(String),
    #[error("the Arbor service could not be read: {0}")]
    ServerUnavailable(String),
    #[error(
        "the anchor's tree head has {anchor_size} leaves, fewer than the batch's {batch_size}"
    )]
    AnchorTooSmall { anchor_size: u64, batch_size: u64 },
    #[error("the anchor's consistency proof does not link root_new to the log's tree head")]
    AnchorInconsistent,
    #[error("the head is not anchored to a tree head the log signed (pass --log, with --log-key for a tile log, or --allow-unanchored)")]
    HeadUnanchored,
    #[error(
        "the live log has {live_size} leaves, fewer than the proven {proven_size}: it rolled back"
    )]
    LogRolledBack { live_size: u64, proven_size: u64 },
    #[error(
        "the live log's tree is not consistent with the proven root at size {size}: it forked"
    )]
    LogForked { size: u64 },
    #[error("the live log could not be read: {0}")]
    LogUnavailable(String),
    #[error("the receipt is for a different batch than the proof you trust")]
    ReceiptStatementMismatch,
    #[error("the receipt's entry index {index} is outside the batch [{old}, {new})")]
    ReceiptIndexOutsideBatch { index: u64, old: u64, new: u64 },
    #[error("the receipt's inclusion path does not lead from the entry to root_new")]
    ReceiptInclusionInvalid,
}

impl CheckError {
    /// Stable identifier for JSON reports and scripts.
    pub fn code(&self) -> &'static str {
        use CheckError::*;
        match self {
            Read(_) => "read",
            Format(_) => "format",
            StatementVersion { .. } => "statement_version",
            StatementShrinks { .. } => "statement_shrinks",
            VerifierKeyMismatch { .. } => "verifier_key_mismatch",
            LeafModePlain => "leaf_mode_plain",
            PolicyMissing => "policy_missing",
            PolicyBytesMissing => "policy_bytes_missing",
            PolicyBytesInvalid(_) => "policy_bytes_invalid",
            PolicyBytesMismatch { .. } => "policy_bytes_mismatch",
            PolicyUnexpected { .. } => "policy_unexpected",
            EntryCountMismatch { .. } => "entry_count_mismatch",
            WindowInvalid { .. } => "window_invalid",
            WindowOutsideBounds { .. } => "window_outside_bounds",
            ProofMalformed(_) => "zk_proof_malformed",
            ProofInvalid => "zk_proof_invalid",
            RootOldUntrusted { .. } => "root_old_untrusted",
            StateNotChained { .. } => "state_not_chained",
            ChainEmpty => "chain_empty",
            ChainTooLong { .. } => "chain_too_long",
            AnchorMalformed(_) => "anchor_malformed",
            AnchorSignature(_) => "anchor_signature",
            WitnessQuorum { .. } => "witness_quorum",
            AttestationMissing(_) => "attestation_missing",
            AttestationInvalid(_) => "attestation_invalid",
            AttestationMismatch(_) => "attestation_mismatch",
            ServerUnavailable(_) => "server_unavailable",
            AnchorTooSmall { .. } => "anchor_too_small",
            AnchorInconsistent => "anchor_inconsistent",
            HeadUnanchored => "head_unanchored",
            LogRolledBack { .. } => "log_rolled_back",
            LogForked { .. } => "log_forked",
            LogUnavailable(_) => "log_unavailable",
            ReceiptStatementMismatch => "receipt_statement_mismatch",
            ReceiptIndexOutsideBatch { .. } => "receipt_index_outside_batch",
            ReceiptInclusionInvalid => "receipt_inclusion_invalid",
        }
    }
}

/// The cheap checks on one file: statement shape, policy, window. Run
/// before the zero-knowledge proof, which is the slow one.
pub fn check_statement(file: &ProofFile, expect: &Expect) -> Result<(), CheckError> {
    check_statement_shape(&file.statement)?;
    let statement = &file.statement;
    if statement.leaf_mode == LeafMode::Plain && !expect.allow_plain_leaves {
        return Err(CheckError::LeafModePlain);
    }
    let Some(policy) = statement.policy else {
        if expect.allow_no_policy && expect.policy_id.is_none() {
            return Ok(());
        }
        return Err(CheckError::PolicyMissing);
    };
    check_policy_bytes(file)?;
    if let Some(expected) = expect.policy_id {
        if expected != policy.policy_id {
            return Err(CheckError::PolicyUnexpected {
                expected: hex(&expected),
                found: hex(&policy.policy_id),
            });
        }
    }
    let appended = statement.leaves_appended_count();
    if u64::from(policy.entry_count) != appended {
        return Err(CheckError::EntryCountMismatch {
            entry_count: policy.entry_count,
            appended,
        });
    }
    check_window(policy.window_not_before, policy.window_not_after, expect)
}

/// The policy bytes the file carries are the ones its statement proves.
fn check_policy_bytes(file: &ProofFile) -> Result<(), CheckError> {
    let policy = file.statement.policy.expect("caller checked");
    let bytes = file
        .policy_bytes
        .as_deref()
        .ok_or(CheckError::PolicyBytesMissing)?;
    Policy::decode(bytes).map_err(|e| CheckError::PolicyBytesInvalid(format!("{e:?}")))?;
    let bytes_id = PolicyId::of_bytes(bytes).0;
    if bytes_id != policy.policy_id {
        return Err(CheckError::PolicyBytesMismatch {
            bytes_id: hex(&bytes_id),
            statement_id: hex(&policy.policy_id),
        });
    }
    Ok(())
}

/// Version and growth only: what every reader of a statement checks.
pub fn check_statement_shape(statement: &AppendStatement) -> Result<(), CheckError> {
    if statement.version != APPEND_STATEMENT_VERSION {
        return Err(CheckError::StatementVersion {
            found: statement.version,
        });
    }
    if statement.tree_size_new < statement.tree_size_old {
        return Err(CheckError::StatementShrinks {
            old: statement.tree_size_old,
            new: statement.tree_size_new,
        });
    }
    Ok(())
}

fn check_window(not_before: u64, not_after: u64, expect: &Expect) -> Result<(), CheckError> {
    if not_before > not_after {
        return Err(CheckError::WindowInvalid {
            not_before,
            not_after,
        });
    }
    if let Some((min, max)) = expect.window_bounds {
        assert!(min <= max);
        if not_before < min || not_after > max {
            return Err(CheckError::WindowOutsideBounds {
                not_before,
                not_after,
                min,
                max,
            });
        }
    }
    Ok(())
}

/// The file names the verifier key it was proven for; a different key
/// means a different guest program.
pub fn check_key(file: &ProofFile, checker: &dyn ProofCheck) -> Result<(), CheckError> {
    let ours = checker.key_id();
    if file.verifier_key_id != ours {
        return Err(CheckError::VerifierKeyMismatch {
            file: hex(&file.verifier_key_id),
            ours: hex(&ours),
        });
    }
    Ok(())
}

/// The zero-knowledge proof, under the auditor's key.
pub fn check_zk(file: &ProofFile, checker: &dyn ProofCheck) -> Result<(), CheckError> {
    match checker.verify(&file.append_proof()) {
        Ok(true) => Ok(()),
        Ok(false) => Err(CheckError::ProofInvalid),
        Err(reason) => Err(CheckError::ProofMalformed(reason)),
    }
}

/// The batch continues from the head (and policy state) the auditor trusts.
pub fn check_link(
    head: &TreeHead,
    state: Option<&Hash>,
    statement: &AppendStatement,
) -> Result<(), CheckError> {
    if statement.tree_size_old != head.size || statement.root_old != head.root {
        return Err(CheckError::RootOldUntrusted {
            expected_size: head.size,
            expected_root: hex(&head.root),
            found_size: statement.tree_size_old,
            found_root: hex(&statement.root_old),
        });
    }
    if let (Some(policy), Some(state)) = (statement.policy, state) {
        if policy.state_before != *state {
            return Err(CheckError::StateNotChained {
                expected: hex(state),
                found: hex(&policy.state_before),
            });
        }
    }
    Ok(())
}

/// A witness cosignature that verified on an anchor checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct CosignerReport {
    pub name: String,
    pub key_id: String,
    pub timestamp: u64,
}

/// What an anchor showed.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct AnchorReport {
    pub kind: &'static str,
    pub log: String,
    pub size: u64,
    pub root: String,
    /// Whether the tree head's signature (and witness quorum) verified.
    pub signature_verified: bool,
    /// Why the signature was not checked, when it was not.
    pub unchecked_reason: Option<String>,
    pub cosigners: Vec<CosignerReport>,
    /// Names on note signatures from keys the auditor does not trust.
    pub other_signers: Vec<String>,
}

/// Check that `anchor` ties the statement's `root_new` to a tree head.
///
/// With `checkpoint` set, a checkpoint anchor's log signature and witness
/// quorum must verify; without it the consistency path is still checked
/// but the report marks the signature unchecked. Trillian anchors are never
/// signed; `arbor audit --log` checks them against the live log.
pub fn check_anchor(
    statement: &AppendStatement,
    anchor: &Anchor,
    checkpoint: Option<&CheckpointVerifier>,
) -> Result<AnchorReport, CheckError> {
    let (mut report, head) = match anchor {
        Anchor::Checkpoint { log, note, .. } => checkpoint_head(log, note, checkpoint)?,
        Anchor::TrillianLogRoot { log, log_root, .. } => {
            let root = arbor_trillian::LogRootV1::parse(log_root)
                .map_err(|e| CheckError::AnchorMalformed(e.to_string()))?;
            let hash: Hash = root
                .root_hash
                .as_slice()
                .try_into()
                .map_err(|_| CheckError::AnchorMalformed("root is not 32 bytes".into()))?;
            let head = TreeHead {
                size: root.tree_size,
                root: hash,
            };
            (unsigned_report("trillian_log_root", log, head), head)
        }
    };
    check_consistent(statement, &head, anchor.consistency())?;
    report.size = head.size;
    report.root = hex(&head.root);
    Ok(report)
}

fn unsigned_report(kind: &'static str, log: &str, head: TreeHead) -> AnchorReport {
    AnchorReport {
        kind,
        log: log.to_string(),
        size: head.size,
        root: hex(&head.root),
        signature_verified: false,
        unchecked_reason: Some(
            "Trillian log roots are not signed; pass --log to check the live log".into(),
        ),
        cosigners: Vec::new(),
        other_signers: Vec::new(),
    }
}

fn checkpoint_head(
    log: &str,
    note: &str,
    verifier: Option<&CheckpointVerifier>,
) -> Result<(AnchorReport, TreeHead), CheckError> {
    let parsed =
        Note::parse(note.as_bytes()).map_err(|e| CheckError::AnchorMalformed(e.to_string()))?;
    let checkpoint = arbor_tiles::Checkpoint::parse_text(&parsed.text)
        .map_err(|e| CheckError::AnchorMalformed(e.to_string()))?;
    let head = TreeHead {
        size: checkpoint.size,
        root: checkpoint.root_hash,
    };
    let mut report = AnchorReport {
        kind: "checkpoint",
        log: log.to_string(),
        size: head.size,
        root: hex(&head.root),
        signature_verified: false,
        unchecked_reason: Some("no --log-key given".into()),
        cosigners: Vec::new(),
        other_signers: parsed.signatures.iter().map(|s| s.name.clone()).collect(),
    };
    let Some(verifier) = verifier else {
        return Ok((report, head));
    };
    let verified = verifier
        .verify(note.as_bytes(), None)
        .map_err(|e| match e {
            CheckpointError::WitnessQuorum { verified, quorum } => {
                CheckError::WitnessQuorum { verified, quorum }
            }
            other => CheckError::AnchorSignature(other.to_string()),
        })?;
    assert_eq!(verified.size(), head.size);
    report.signature_verified = true;
    report.unchecked_reason = None;
    report.cosigners = verified
        .cosignatures
        .iter()
        .map(|c| CosignerReport {
            name: c.name.clone(),
            key_id: format!("{:08x}", c.key_id),
            timestamp: c.timestamp,
        })
        .collect();
    let trusted: Vec<&str> = std::iter::once(verifier.origin())
        .chain(report.cosigners.iter().map(|c| c.name.as_str()))
        .collect();
    report
        .other_signers
        .retain(|name| !trusted.contains(&name.as_str()));
    Ok((report, head))
}

/// `consistency` proves the tree `(tree_size_new, root_new)` is a prefix of `head`.
pub fn check_consistent(
    statement: &AppendStatement,
    head: &TreeHead,
    consistency: &[Hash],
) -> Result<(), CheckError> {
    let size = statement.tree_size_new;
    if head.size < size {
        return Err(CheckError::AnchorTooSmall {
            anchor_size: head.size,
            batch_size: size,
        });
    }
    let consistent = if head.size == size {
        consistency.is_empty() && head.root == statement.root_new
    } else if size == 0 {
        consistency.is_empty() && statement.root_new == empty_tree_root()
    } else {
        verify_consistency(
            size,
            head.size,
            &statement.root_new,
            &head.root,
            consistency,
        )
    };
    if !consistent {
        return Err(CheckError::AnchorInconsistent);
    }
    Ok(())
}

/// The live log's head extends the proven head: no rollback, no fork.
pub fn check_live(
    proven: &TreeHead,
    live: &TreeHead,
    consistency: &[Hash],
) -> Result<(), CheckError> {
    if live.size < proven.size {
        return Err(CheckError::LogRolledBack {
            live_size: live.size,
            proven_size: proven.size,
        });
    }
    let consistent = if live.size == proven.size {
        live.root == proven.root
    } else if proven.size == 0 {
        proven.root == empty_tree_root()
    } else {
        verify_consistency(
            proven.size,
            live.size,
            &proven.root,
            &live.root,
            consistency,
        )
    };
    if !consistent {
        return Err(CheckError::LogForked { size: proven.size });
    }
    Ok(())
}

/// An entry owner's receipt, against the statement of a proof they trust.
pub fn check_receipt(receipt: &ReceiptFile, trusted: &AppendStatement) -> Result<(), CheckError> {
    if receipt.statement != *trusted {
        return Err(CheckError::ReceiptStatementMismatch);
    }
    let (old, new) = (trusted.tree_size_old, trusted.tree_size_new);
    if receipt.leaf_index < old || receipt.leaf_index >= new {
        return Err(CheckError::ReceiptIndexOutsideBatch {
            index: receipt.leaf_index,
            old,
            new,
        });
    }
    if !verify_receipt(&receipt.entry_receipt(), &receipt.entry) {
        return Err(CheckError::ReceiptInclusionInvalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
