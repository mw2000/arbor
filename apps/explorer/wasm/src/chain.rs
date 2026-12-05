//! Proof chains: do the public statements link root to root, size to size,
//! and policy state to policy state, and does each anchor tie its `root_new`
//! to a signed, cosigned checkpoint?
//!
//! The Jolt proofs themselves are verified by the separate `zk` module, which
//! the page runs in a Web Worker; here each link reports them as skipped.

use arbor_core::{verify_consistency, AppendStatement, Hash, LeafMode, APPEND_STATEMENT_VERSION};
use arbor_proof_file::{Anchor, ProofFile};
use serde::{Deserialize, Serialize};

use crate::checkpoint::{LogVerifier, TrustedLog};
use crate::{all_passed, hex, Check};

/// Most links one request may carry.
pub const LINKS_MAX: usize = 4096;

#[derive(Debug, Deserialize)]
pub struct ChainRequest {
    /// Where the reader trusts the chain to start: `genesis` (the empty log
    /// and the genesis policy state) or `none` (check links only).
    pub start: Start,
    /// Keys for checking anchors. Without it anchors are skipped.
    pub trust: Option<TrustedLog>,
    pub now_s: Option<u64>,
    pub links: Vec<LinkInput>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Start {
    Genesis,
    None,
}

/// One batch: an `arbor-proof` file, or a bare statement (as the service's
/// `GetStoredProof` returns it).
#[derive(Debug, Deserialize)]
pub struct LinkInput {
    pub label: String,
    pub proof_file: Option<String>,
    pub statement: Option<AppendStatement>,
}

#[derive(Debug, Serialize)]
pub struct ChainReport {
    pub ok: bool,
    pub error: Option<String>,
    pub links: Vec<LinkReport>,
}

#[derive(Debug, Serialize)]
pub struct LinkReport {
    pub label: String,
    pub ok: bool,
    pub size_old: u64,
    pub size_new: u64,
    pub root_old_hex: String,
    pub root_new_hex: String,
    pub leaf_mode: Option<LeafMode>,
    pub policy_id: Option<String>,
    pub state_before_hex: Option<String>,
    pub state_after_hex: Option<String>,
    pub window: Option<(u64, u64)>,
    /// Entries under a signed manifest still open after this batch: not yet proven signed.
    pub entries_pending: Option<u32>,
    pub verifier_key_id: Option<String>,
    pub anchor_size: Option<u64>,
    /// The statement checked, in `arbor_core` JSON, for the ZK verifier.
    pub statement: Option<AppendStatement>,
    pub checks: Vec<Check>,
}

/// Where the chain is after the links checked so far.
struct Cursor {
    size: u64,
    root: Option<Hash>,
    /// Latest state commitment per policy ID, in order of first use.
    states: Vec<(Hash, Hash)>,
}

pub fn check(request: &ChainRequest) -> ChainReport {
    let mut report = ChainReport {
        ok: false,
        error: None,
        links: Vec::new(),
    };
    if request.links.len() > LINKS_MAX {
        report.error = Some(format!("more than {LINKS_MAX} links"));
        return report;
    }
    let verifier = match request.trust.as_ref().map(LogVerifier::new).transpose() {
        Ok(verifier) => verifier,
        Err(error) => {
            report.error = Some(error);
            return report;
        }
    };
    let mut cursor = Cursor {
        size: 0,
        root: (request.start == Start::Genesis).then(arbor_core::empty_tree_root),
        states: Vec::new(),
    };
    report.links.reserve(request.links.len());
    for (index, input) in request.links.iter().enumerate() {
        let first = index == 0;
        let link = check_link(request, verifier.as_ref(), &mut cursor, input, first);
        report.links.push(link);
    }
    report.ok = report.links.iter().all(|link| link.ok);
    assert_eq!(report.links.len(), request.links.len());
    report
}

fn check_link(
    request: &ChainRequest,
    verifier: Option<&LogVerifier>,
    cursor: &mut Cursor,
    input: &LinkInput,
    first: bool,
) -> LinkReport {
    let (statement, file) = match parse_input(input) {
        Ok(parsed) => parsed,
        Err(error) => {
            let mut report = empty_link(&input.label);
            report.checks.push(Check::new("parse", false, error));
            return report;
        }
    };
    let mut report = describe(&input.label, &statement, file.as_ref());
    let checks = &mut report.checks;
    checks.push(Check::new(
        "version",
        statement.version == APPEND_STATEMENT_VERSION,
        format!("statement version {}", statement.version),
    ));
    checks.push(Check::new(
        "grows",
        statement.tree_size_new > statement.tree_size_old,
        format!(
            "{} → {} leaves",
            statement.tree_size_old, statement.tree_size_new
        ),
    ));
    checks.push(link_check(cursor, &statement, first, request.start));
    checks.push(policy_check(cursor, &statement, request.start));
    checks.push(manifest_check(&statement));
    checks.push(Check::skip(
        "zk_proof",
        "checked separately by the ZK module",
    ));
    checks.push(anchor_check(
        verifier,
        &statement,
        file.as_ref(),
        request.now_s,
    ));
    checks.push(origin_check(verifier, file.as_ref()));

    cursor.size = statement.tree_size_new;
    cursor.root = Some(statement.root_new);
    report.ok = all_passed(&report.checks);
    report
}

fn parse_input(input: &LinkInput) -> Result<(AppendStatement, Option<ProofFile>), String> {
    match (&input.proof_file, &input.statement) {
        (Some(text), None) => {
            let file = ProofFile::from_json(text.as_bytes()).map_err(|e| e.to_string())?;
            Ok((file.statement, Some(file)))
        }
        (None, Some(statement)) => Ok((*statement, None)),
        _ => Err("give exactly one of proof_file and statement".into()),
    }
}

fn empty_link(label: &str) -> LinkReport {
    LinkReport {
        label: label.to_string(),
        ok: false,
        size_old: 0,
        size_new: 0,
        root_old_hex: String::new(),
        root_new_hex: String::new(),
        leaf_mode: None,
        policy_id: None,
        state_before_hex: None,
        state_after_hex: None,
        window: None,
        entries_pending: None,
        verifier_key_id: None,
        anchor_size: None,
        statement: None,
        checks: Vec::new(),
    }
}

fn describe(label: &str, statement: &AppendStatement, file: Option<&ProofFile>) -> LinkReport {
    let mut report = empty_link(label);
    report.statement = Some(*statement);
    report.size_old = statement.tree_size_old;
    report.size_new = statement.tree_size_new;
    report.root_old_hex = hex(&statement.root_old);
    report.root_new_hex = hex(&statement.root_new);
    report.leaf_mode = Some(statement.leaf_mode);
    if let Some(policy) = &statement.policy {
        report.policy_id = Some(hex(&policy.policy_id));
        report.state_before_hex = Some(hex(&policy.state_before));
        report.state_after_hex = Some(hex(&policy.state_after));
        report.window = Some((policy.window_not_before, policy.window_not_after));
        report.entries_pending = Some(policy.entries_pending);
    }
    if let Some(file) = file {
        report.verifier_key_id = Some(hex(&file.verifier_key_id));
        report.anchor_size = match &file.anchor {
            Some(Anchor::Checkpoint { .. }) | Some(Anchor::TrillianLogRoot { .. }) => {
                anchor_size(file)
            }
            None => None,
        };
    }
    report
}

fn anchor_size(file: &ProofFile) -> Option<u64> {
    match &file.anchor {
        Some(Anchor::Checkpoint { note, .. }) => {
            let note = arbor_tiles::Note::parse(note.as_bytes()).ok()?;
            Some(arbor_tiles::Checkpoint::parse_text(&note.text).ok()?.size)
        }
        _ => None,
    }
}

/// Does this link start where the previous one ended?
fn link_check(cursor: &Cursor, statement: &AppendStatement, first: bool, start: Start) -> Check {
    if first && start == Start::None {
        return Check::skip("links", "first link; no trusted start");
    }
    let root = cursor.root.expect("a trusted start or an earlier link");
    if statement.tree_size_old != cursor.size {
        return Check::new(
            "links",
            false,
            format!(
                "starts at {} leaves, the chain is at {}",
                statement.tree_size_old, cursor.size
            ),
        );
    }
    if statement.root_old != root {
        return Check::new("links", false, "root_old is not the previous root_new");
    }
    let from = if first {
        "the empty log"
    } else {
        "the previous link"
    };
    Check::new("links", true, format!("continues {from}"))
}

/// Does the policy state continue where this policy last left it?
fn policy_check(cursor: &mut Cursor, statement: &AppendStatement, start: Start) -> Check {
    let Some(policy) = &statement.policy else {
        let detail = match statement.leaf_mode {
            LeafMode::Plain => "plain run (other writers' leaves): no policy checked",
            LeafMode::Committed => "no policy checked",
        };
        return Check::skip("policy_state", detail);
    };
    if policy.entry_count as u64 != statement.tree_size_new - statement.tree_size_old {
        return Check::new("policy_state", false, "entry_count is not the batch size");
    }
    if policy.window_not_before > policy.window_not_after {
        return Check::new("policy_state", false, "the window is empty");
    }
    let known = cursor
        .states
        .iter_mut()
        .find(|(id, _)| *id == policy.policy_id);
    let result = match known {
        Some((_, state)) => {
            let continues = *state == policy.state_before;
            *state = policy.state_after;
            Check::new(
                "policy_state",
                continues,
                if continues {
                    "continues this policy's previous state"
                } else {
                    "state_before is not this policy's previous state_after"
                },
            )
        }
        None => {
            cursor.states.push((policy.policy_id, policy.state_after));
            let genesis = arbor_policy::State::genesis_commitment().0;
            match (start, policy.state_before == genesis) {
                (_, true) => Check::new("policy_state", true, "starts from the genesis state"),
                (Start::Genesis, false) => Check::new(
                    "policy_state",
                    false,
                    "first use of this policy does not start from the genesis state",
                ),
                (Start::None, false) => Check::skip("policy_state", "starts mid-chain"),
            }
        }
    };
    assert!(cursor.states.iter().any(|(id, _)| *id == policy.policy_id));
    result
}

/// Statement v4: entries under a still-open signed manifest are accepted but
/// not yet proven signed. Shown as skipped, never passed; a later link closes them.
fn manifest_check(statement: &AppendStatement) -> Check {
    match statement.policy.map(|p| p.entries_pending) {
        None => Check::skip("signed", "no policy checked"),
        Some(0) => Check::new("signed", true, "every entry's signature is proven"),
        Some(pending) => Check::skip(
            "signed",
            format!("{pending} entries under an open signed manifest; a later batch must close it"),
        ),
    }
}

/// Does the policy govern this log? Signed entries name their policy's log
/// origin, so a policy for another log would let that log's entries replay
/// here. Compared with the anchor's origin, else the trusted log's.
fn origin_check(verifier: Option<&LogVerifier>, file: Option<&ProofFile>) -> Check {
    let Some(file) = file else {
        return Check::skip("origin", "no proof file");
    };
    let policy = match file.policy() {
        Ok(Some(policy)) => policy,
        Ok(None) => return Check::skip("origin", "no policy"),
        Err(error) => return Check::new("origin", false, error),
    };
    if file.anchor.is_some() {
        return match file.check_origin() {
            Ok(()) => Check::new(
                "origin",
                true,
                format!("the policy governs {}", policy.origin),
            ),
            Err(error) => Check::new("origin", false, error),
        };
    }
    let Some(verifier) = verifier else {
        return Check::skip("origin", "no anchor and no trusted log key given");
    };
    let log = verifier.verifier.origin();
    let detail = format!(
        "the policy governs {:?}; the trusted log is {log:?}",
        policy.origin
    );
    Check::new("origin", policy.origin == log, detail)
}

/// Does the anchor tie `root_new` to a checkpoint the trusted log signed and
/// the trusted witnesses cosigned?
fn anchor_check(
    verifier: Option<&LogVerifier>,
    statement: &AppendStatement,
    file: Option<&ProofFile>,
    now_s: Option<u64>,
) -> Check {
    let Some(anchor) = file.and_then(|f| f.anchor.as_ref()) else {
        return Check::skip("anchor", "no anchor");
    };
    let Anchor::Checkpoint {
        note, consistency, ..
    } = anchor
    else {
        return Check::skip(
            "anchor",
            "Trillian log roots are unsigned; check the live log",
        );
    };
    let Some(verifier) = verifier else {
        return Check::skip("anchor", "no trusted log key given");
    };
    let verified = match verifier.verify(note, now_s) {
        Ok(verified) => verified,
        Err(error) => return Check::new("anchor", false, format!("checkpoint: {error}")),
    };
    let size = verified.size();
    let consistent = if size == statement.tree_size_new {
        consistency.is_empty() && *verified.root_hash() == statement.root_new
    } else {
        size > statement.tree_size_new
            && verify_consistency(
                statement.tree_size_new,
                size,
                &statement.root_new,
                verified.root_hash(),
                consistency,
            )
    };
    let detail = if consistent {
        format!(
            "root_new is in checkpoint {size} ({} cosignatures)",
            verified.cosignatures.len()
        )
    } else {
        format!("root_new is not consistent with checkpoint {size}")
    };
    Check::new("anchor", consistent, detail)
}
