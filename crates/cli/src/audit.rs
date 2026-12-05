//! `arbor audit`: verify a whole chain of proof files from a trusted start,
//! and build the report.
//!
//! Chains can be long (a proof holds about 1,490 committed leaves, or about
//! 370 manifest-signed ledger transfers), so the audit reads every file once
//! to order them by `tree_size_old`, keeping only statements, then verifies
//! them one at a time, holding one proof in memory.

use std::path::{Path, PathBuf};

use arbor_chain::ChainHead;
use arbor_core::AppendStatement;
use arbor_proof_file::{hex, ProofFile, FILE_BYTES_MAX};
use arbor_tiles::CheckpointVerifier;
use serde::Serialize;

use crate::check::{
    check_anchor, check_key, check_statement, check_zk, AnchorReport, CheckError, CosignerReport,
    Expect, ProofCheck, TrustedStart,
};
use crate::witness::{AttestationReport, WitnessCheckpointReport};

/// Most proof files one audit reads: about 1.6 billion leaves at 1,490 each.
pub const AUDIT_FILES_MAX: usize = 1 << 20;
/// Most files a directory argument may hold.
const DIRECTORY_ENTRIES_MAX: usize = AUDIT_FILES_MAX;

pub const REPORT_FORMAT: &str = "arbor-audit-report";
/// 2: `batches[].leaves`, `entries`, and `manifests`, and the chain's
/// `leaves_total`, `entries_total`, and `manifests_total`. Leaves are
/// entries plus signed manifest leaves (statement v5's `manifest_count`).
pub const REPORT_VERSION: u32 = 2;

#[derive(Clone, Debug, Serialize)]
pub struct AuditReport {
    pub format: &'static str,
    pub version: u32,
    /// `pass` or `fail`.
    pub verdict: &'static str,
    pub verifier_key_id: String,
    /// The policy the chain started under.
    pub policy_id: Option<String>,
    /// Every proven policy switch, in log order: signed transitions the guest
    /// checked. The policy in force at the head is the last `to`.
    pub policy_changes: Vec<PolicyChangeReport>,
    /// A change the governance admins announced that has not taken effect
    /// at the head.
    pub policy_announced: Option<AnnouncedReport>,
    /// The log origin the policy governs; every anchor, the live log, and
    /// the witnesses' checkpoints must be that log.
    pub origin: Option<String>,
    pub trusted_start: StartReport,
    pub batches: Vec<BatchReport>,
    /// Leaves appended across the chain: entries plus manifest leaves.
    pub leaves_total: u64,
    pub entries_total: u64,
    pub manifests_total: u64,
    /// Whether any batch may hold policy transition leaves, which
    /// `entries_total` then counts: the statement does not count them yet.
    pub transitions_possible: bool,
    pub head: Option<HeadReport>,
    pub live_log: Option<LiveReport>,
    /// What each `--witness-url` showed.
    pub witnesses: Vec<WitnessCheckpointReport>,
    /// Distinct trusted witnesses that vouched for a tree head containing the head.
    pub witness_quorum: Option<QuorumReport>,
    pub attestation: Option<AttestationReport>,
    pub failure: Option<FailureReport>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PolicyChangeReport {
    /// The transition leaf; the leaves after it follow `to`.
    pub leaf_index: u64,
    pub from: String,
    pub to: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct AnnouncedReport {
    pub policy_id: String,
    pub effective_time: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct QuorumReport {
    pub required: usize,
    pub witnesses: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct StartReport {
    pub size: u64,
    pub root: String,
    pub state: Option<String>,
    pub source: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct BatchReport {
    pub file: String,
    /// The verified statement, for checks built on the audit (disclosures).
    #[serde(skip)]
    pub statement: AppendStatement,
    pub tree_size_old: u64,
    pub tree_size_new: u64,
    /// Leaves this batch appended: entries plus manifest leaves.
    pub leaves: u64,
    /// Entries this batch appended, and manifest leaves; they sum to `leaves`.
    pub entries: u64,
    pub manifests: u64,
    /// The batch switched the policy or carries an announced change, so
    /// `entries` may include policy transition leaves.
    pub transitions_possible: bool,
    pub root_new: String,
    pub window: Option<[u64; 2]>,
    pub state_after: Option<String>,
    pub anchor: Option<AnchorReport>,
}

#[derive(Clone, Debug, Serialize)]
pub struct HeadReport {
    pub size: u64,
    pub root: String,
    pub state: Option<String>,
    /// What ties the head to the log: `anchor` (a signed checkpoint in the
    /// last proof file), `live_log`, `witness` (a witness's cosigned
    /// checkpoint). Empty when nothing does.
    pub anchored_by: Vec<&'static str>,
    /// Entries at the end of the log under a signed manifest whose digest
    /// the next batch checks: appended and policed, not yet proven signed.
    pub entries_pending: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct LiveReport {
    pub log: String,
    pub size: u64,
    pub root: String,
    /// Witnesses whose cosignatures on the live checkpoint verified.
    pub cosigners: Vec<CosignerReport>,
    pub consistent: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct FailureReport {
    pub file: Option<String>,
    pub check: &'static str,
    pub reason: String,
}

pub struct AuditConfig {
    pub start: TrustedStart,
    pub expect: Expect,
    /// Verifies checkpoint anchors; `None` leaves their signatures unchecked.
    /// Its witness policy has quorum 0: cosigners are verified and reported
    /// per note, and `quorum` is enforced once, at the head.
    pub checkpoint: Option<CheckpointVerifier>,
    pub quorum: usize,
}

/// Proof file paths from arguments: files as given, directories expanded
/// to their `*.arbor-proof.json` files.
pub fn collect_paths(arguments: &[PathBuf]) -> Result<Vec<PathBuf>, CheckError> {
    let mut paths = Vec::new();
    for argument in arguments {
        if !argument.is_dir() {
            paths.push(argument.clone());
            continue;
        }
        let entries = std::fs::read_dir(argument)
            .map_err(|e| CheckError::Read(format!("{}: {e}", argument.display())))?;
        for entry in entries.take(DIRECTORY_ENTRIES_MAX) {
            let path = entry
                .map_err(|e| CheckError::Read(format!("{}: {e}", argument.display())))?
                .path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.ends_with(".arbor-proof.json") {
                paths.push(path);
            }
        }
        if paths.len() > AUDIT_FILES_MAX {
            break;
        }
    }
    if paths.is_empty() {
        return Err(CheckError::ChainEmpty);
    }
    if paths.len() > AUDIT_FILES_MAX {
        return Err(CheckError::ChainTooLong {
            count: paths.len(),
            max: AUDIT_FILES_MAX,
        });
    }
    Ok(paths)
}

pub fn read_proof_file(path: &Path) -> Result<ProofFile, CheckError> {
    let bytes = read_bounded(path)?;
    Ok(ProofFile::from_json(&bytes)?)
}

pub fn read_bounded(path: &Path) -> Result<Vec<u8>, CheckError> {
    let read = |e: std::io::Error| CheckError::Read(format!("{}: {e}", path.display()));
    let length = std::fs::metadata(path).map_err(read)?.len();
    if length > FILE_BYTES_MAX as u64 {
        return Err(CheckError::Read(format!(
            "{} is {length} bytes, over the {FILE_BYTES_MAX}-byte limit",
            path.display()
        )));
    }
    std::fs::read(path).map_err(read)
}

/// Audit the chain. Stops at the first failure and reports what passed
/// before it. Live-log checks happen afterwards, in [`finish`].
pub fn audit_chain(
    arguments: &[PathBuf],
    checker: &dyn ProofCheck,
    config: &AuditConfig,
) -> AuditReport {
    let mut report = AuditReport {
        format: REPORT_FORMAT,
        version: REPORT_VERSION,
        verdict: "fail",
        verifier_key_id: hex(&checker.key_id()),
        policy_id: config.expect.policy_id.map(|id| hex(&id)),
        policy_changes: Vec::new(),
        policy_announced: None,
        origin: None,
        trusted_start: StartReport {
            size: config.start.head.size,
            root: hex(&config.start.head.root),
            state: config.start.state.map(|s| hex(&s)),
            source: config.start.source.clone(),
        },
        batches: Vec::new(),
        leaves_total: 0,
        entries_total: 0,
        transitions_possible: false,
        manifests_total: 0,
        head: None,
        live_log: None,
        witnesses: Vec::new(),
        witness_quorum: None,
        attestation: None,
        failure: None,
    };
    let fail = |report: &mut AuditReport, file: Option<&Path>, error: CheckError| {
        report.failure = Some(FailureReport {
            file: file.map(|p| p.display().to_string()),
            check: error.code(),
            reason: error.to_string(),
        });
    };
    let ordered = match order_chain(arguments) {
        Ok(ordered) => ordered,
        Err((file, error)) => {
            fail(&mut report, file.as_deref(), error);
            return report;
        }
    };
    let mut expect = config.expect.clone();
    let mut head = ChainHead {
        root: config.start.head.root,
        tree_size: config.start.head.size,
        policy_state: config.start.state,
        // Bound by the trusted state commitment; the first proof sets it.
        entries_pending: 0,
        policy_id: None,
    };
    for path in &ordered {
        let (batch, file, head_new) = match check_batch(path, checker, config, &expect, &head) {
            Ok(result) => result,
            Err(error) => {
                fail(&mut report, Some(path), error);
                return report;
            }
        };
        if let Some(policy) = file.statement.policy {
            expect.policy_id.get_or_insert(policy.policy_id);
            report.policy_id.get_or_insert(hex(&policy.policy_id));
            // The guest refuses a transition to another origin, so every
            // batch of the chain names the same one.
            let origin = file.policy().ok().flatten().map(|p| p.origin);
            assert!(origin.is_some(), "check_statement checked the bytes");
            if report.origin.is_some() && report.origin != origin {
                let error = CheckError::OriginMismatch(format!(
                    "the chain's policy governs {:?}, this batch's {origin:?}",
                    report.origin
                ));
                fail(&mut report, Some(path), error);
                return report;
            }
            report.origin = origin;
        }
        assert_eq!(head_new.root, file.statement.root_new);
        head = head_new;
        report.leaves_total += batch.leaves;
        report.entries_total += batch.entries;
        report.manifests_total += batch.manifests;
        report.transitions_possible |= batch.transitions_possible;
        report.batches.push(batch);
    }
    assert!(!report.batches.is_empty());
    let anchored = report
        .batches
        .last()
        .and_then(|b| b.anchor.as_ref())
        .is_some_and(|a| a.signature_verified);
    let statements: Vec<AppendStatement> = report.batches.iter().map(|b| b.statement).collect();
    report.policy_changes = arbor_chain::policy_changes(&statements)
        .into_iter()
        .map(|change| PolicyChangeReport {
            leaf_index: change.leaf_index,
            from: hex(&change.from),
            to: hex(&change.to),
        })
        .collect();
    report.policy_announced = statements.last().and_then(|s| s.policy).and_then(|p| {
        p.pending_policy_id.map(|id| AnnouncedReport {
            policy_id: hex(&id),
            effective_time: p.pending_effective_time,
        })
    });
    assert!(report.policy_changes.len() <= statements.len());
    report.head = Some(HeadReport {
        size: head.tree_size,
        root: hex(&head.root),
        state: head.policy_state.map(|s| hex(&s)),
        anchored_by: if anchored { vec!["anchor"] } else { vec![] },
        entries_pending: head.entries_pending,
    });
    report.verdict = "pass";
    report
}

/// Read every file's statement and order the chain by `tree_size_old`.
fn order_chain(arguments: &[PathBuf]) -> Result<Vec<PathBuf>, (Option<PathBuf>, CheckError)> {
    let paths = collect_paths(arguments).map_err(|e| (None, e))?;
    let mut statements: Vec<(AppendStatement, PathBuf)> = Vec::with_capacity(paths.len());
    for path in paths {
        match read_proof_file(&path) {
            Ok(file) => statements.push((file.statement, path)),
            Err(error) => return Err((Some(path), error)),
        }
    }
    // Stable: equal starts keep argument order, and the link check rejects
    // the second one.
    statements.sort_by_key(|(statement, _)| statement.tree_size_old);
    Ok(statements.into_iter().map(|(_, path)| path).collect())
}

fn check_batch(
    path: &Path,
    checker: &dyn ProofCheck,
    config: &AuditConfig,
    expect: &Expect,
    head: &ChainHead,
) -> Result<(BatchReport, ProofFile, ChainHead), CheckError> {
    let span = tracing::info_span!("audit_batch", file = %path.display());
    let _guard = span.enter();
    let file = read_proof_file(path)?;
    // A trusted start without a policy state (`arbor verify` mid-chain)
    // takes the first batch's `state_before` on trust; the report says so.
    let head = ChainHead {
        policy_state: head
            .policy_state
            .or(file.statement.policy.map(|p| p.state_before)),
        ..*head
    };
    let head_new = check_statement(&file, expect, &head)?;
    check_key(&file, checker)?;
    let anchor = match &file.anchor {
        Some(anchor) => Some(check_anchor(
            &file.statement,
            anchor,
            config.checkpoint.as_ref(),
        )?),
        None => None,
    };
    // The policy governs the anchored log, so its signed entries are that
    // log's; the head's other evidence is checked against the same origin.
    file.check_origin().map_err(CheckError::OriginMismatch)?;
    check_zk(&file, checker)?;
    let statement = &file.statement;
    tracing::info!(
        tree_size_old = statement.tree_size_old,
        tree_size_new = statement.tree_size_new,
        "batch verified"
    );
    // The guest proves `manifest_count <= entry_count`; the chain check
    // tied `entry_count` to the leaves appended.
    let manifests = statement.policy.map_or(0, |p| u64::from(p.manifest_count));
    assert!(manifests <= statement.leaves_appended_count());
    let batch = BatchReport {
        file: path.display().to_string(),
        statement: *statement,
        tree_size_old: statement.tree_size_old,
        tree_size_new: statement.tree_size_new,
        leaves: statement.leaves_appended_count(),
        entries: statement.leaves_appended_count() - manifests,
        manifests,
        transitions_possible: statement
            .policy
            .is_some_and(|p| p.transition_index.is_some() || p.pending_policy_id.is_some()),
        root_new: hex(&statement.root_new),
        window: statement
            .policy
            .map(|p| [p.window_not_before, p.window_not_after]),
        state_after: statement.policy.map(|p| hex(&p.state_after)),
        anchor,
    };
    Ok((batch, file, head_new))
}

/// Evidence about the head gathered after the chain verified.
pub struct HeadEvidence {
    pub live: Option<Result<LiveReport, CheckError>>,
    /// Hard failures from witness checkpoints (a fork) come in as `Err`.
    pub witnesses: Result<Vec<WitnessCheckpointReport>, CheckError>,
    pub attestation: Option<Result<AttestationReport, CheckError>>,
}

impl HeadEvidence {
    /// Nothing beyond the proof files.
    pub fn none() -> HeadEvidence {
        HeadEvidence {
            live: None,
            witnesses: Ok(Vec::new()),
            attestation: None,
        }
    }
}

/// What the auditor requires of the head.
#[derive(Clone, Copy, Debug, Default)]
pub struct HeadPolicy {
    pub quorum: usize,
    pub allow_unanchored: bool,
}

fn record_failure(report: &mut AuditReport, error: CheckError) {
    if report.failure.is_none() {
        report.failure = Some(FailureReport {
            file: None,
            check: error.code(),
            reason: error.to_string(),
        });
    }
}

/// Record the head evidence, then require the head to be anchored (unless
/// allowed otherwise), the witness quorum, and the attestation if asked for.
pub fn finish(report: &mut AuditReport, evidence: HeadEvidence, policy: HeadPolicy) {
    if report.failure.is_some() {
        report.verdict = "fail";
        return;
    }
    match evidence.live {
        Some(Ok(live)) => {
            assert!(live.consistent);
            if let Some(head) = report.head.as_mut() {
                head.anchored_by.push("live_log");
            }
            report.live_log = Some(live);
        }
        Some(Err(error)) => record_failure(report, error),
        None => {}
    }
    match evidence.witnesses {
        Ok(witnesses) => {
            if witnesses.iter().any(|w| w.counted) {
                if let Some(head) = report.head.as_mut() {
                    head.anchored_by.push("witness");
                }
            }
            report.witnesses = witnesses;
        }
        Err(error) => record_failure(report, error),
    }
    match evidence.attestation {
        Some(Ok(attestation)) => report.attestation = Some(attestation),
        Some(Err(error)) => record_failure(report, error),
        None => {}
    }
    let anchored = report
        .head
        .as_ref()
        .is_some_and(|h| !h.anchored_by.is_empty());
    if report.failure.is_none() && !anchored && !policy.allow_unanchored {
        let error = CheckError::HeadUnanchored;
        report.failure = Some(FailureReport {
            file: report.batches.last().map(|b| b.file.clone()),
            check: error.code(),
            reason: error.to_string(),
        });
    }
    if report.failure.is_none() && policy.quorum > 0 {
        let witnesses = head_witnesses(report);
        let verified = witnesses.len();
        report.witness_quorum = Some(QuorumReport {
            required: policy.quorum,
            witnesses,
        });
        if verified < policy.quorum {
            record_failure(
                report,
                CheckError::WitnessQuorum {
                    verified,
                    quorum: policy.quorum,
                },
            );
        }
    }
    report.verdict = if report.failure.is_none() {
        "pass"
    } else {
        "fail"
    };
}

/// Distinct trusted witnesses that cosigned a tree head containing the head:
/// the last batch's verified anchor, the live checkpoint, and every counted
/// `--witness-url` checkpoint. Earlier anchors are smaller trees and do not count.
fn head_witnesses(report: &AuditReport) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let anchor = report
        .batches
        .last()
        .and_then(|b| b.anchor.as_ref())
        .filter(|a| a.signature_verified);
    let sources = anchor
        .map(|a| a.cosigners.as_slice())
        .into_iter()
        .chain(report.live_log.as_ref().map(|l| l.cosigners.as_slice()))
        .chain(
            report
                .witnesses
                .iter()
                .filter(|w| w.counted)
                .map(|w| w.cosigners.as_slice()),
        );
    for cosigners in sources {
        names.extend(cosigners.iter().map(|c| c.name.clone()));
    }
    names.sort();
    names.dedup();
    names
}

/// The human-readable report.
pub fn render(report: &AuditReport) -> String {
    let mut out = String::new();
    let mut line = |text: String| {
        out.push_str(&text);
        out.push('\n');
    };
    line("Arbor audit report".into());
    line("==================".into());
    line(format!("Verifier key   {}", report.verifier_key_id));
    line(format!(
        "Policy         {}",
        report.policy_id.as_deref().unwrap_or("(none)")
    ));
    for (index, change) in report.policy_changes.iter().enumerate() {
        line(format!(
            "{}leaf {}: {} by signed transition",
            if index == 0 {
                "Policy changes "
            } else {
                "               "
            },
            change.leaf_index,
            change.to
        ));
    }
    if let Some(announced) = &report.policy_announced {
        line(format!(
            "Announced      {} takes effect at {} (proven, not yet in force)",
            announced.policy_id, announced.effective_time
        ));
    }
    let start = &report.trusted_start;
    line(format!(
        "Trusted start  size {}, root {}  [{}]",
        start.size,
        short(&start.root),
        start.source
    ));
    line(String::new());
    line(format!("Batches ({} verified)", report.batches.len()));
    for (index, batch) in report.batches.iter().enumerate() {
        render_batch(&mut line, index, batch);
    }
    if let Some(failure) = &report.failure {
        line(format!(
            "  FAILED  {}",
            failure.file.as_deref().unwrap_or("(chain)")
        ));
        line(format!("          {} [{}]", failure.reason, failure.check));
    }
    line(String::new());
    if let Some(head) = &report.head {
        line(format!(
            "Head           size {}, root {}",
            head.size,
            short(&head.root)
        ));
        let by = if head.anchored_by.is_empty() {
            "NOT anchored to the log".to_string()
        } else {
            head.anchored_by.join(" + ")
        };
        line(format!("Anchored by    {by}"));
    }
    if let Some(live) = &report.live_log {
        line(format!(
            "Live log       {} at size {}, root {}: consistent with the head",
            live.log,
            live.size,
            short(&live.root)
        ));
        line(format!(
            "               witnesses: {}",
            cosigner_list(&live.cosigners)
        ));
    }
    for witness in &report.witnesses {
        let size = witness.size.map_or("-".to_string(), |s| s.to_string());
        let status = if witness.counted {
            "contains the head".to_string()
        } else {
            format!("not counted: {}", witness.reason.as_deref().unwrap_or(""))
        };
        line(format!(
            "Witness        {} at size {size}: {status}",
            witness.url
        ));
        line(format!(
            "               cosigners: {}",
            cosigner_list(&witness.cosigners)
        ));
    }
    if let Some(quorum) = &report.witness_quorum {
        let names = if quorum.witnesses.is_empty() {
            "none".to_string()
        } else {
            quorum.witnesses.join(", ")
        };
        line(format!(
            "Witness quorum {} of {} required: {names}",
            quorum.witnesses.len(),
            quorum.required
        ));
    }
    if let Some(attestation) = &report.attestation {
        line(format!(
            "Attestation    {} attests leaves {}..{} followed policy {} (t={})",
            attestation.witness,
            attestation.attested_since,
            attestation.size,
            short(&attestation.policy_id),
            attestation.time
        ));
    }
    line(String::new());
    line(match report.verdict {
        "pass" => format!(
            "PASS: {} in {} batch{} were appended under the policy, from the trusted start to the head.",
            counts(
                report.entries_total,
                report.manifests_total,
                report.transitions_possible
            ),
            report.batches.len(),
            if report.batches.len() == 1 { "" } else { "es" }
        ),
        _ => "FAIL: do not trust this log beyond the last verified batch.".to_string(),
    });
    let pending = report.head.as_ref().map_or(0, |h| h.entries_pending);
    if report.verdict == "pass" && pending > 0 {
        line(format!(
            "      The last {pending} entries are under a signed manifest that the next batch checks: \
             not yet proven signed."
        ));
    }
    out
}

/// "3 entries + 1 manifest", or "3 entries" when there are no manifests.
/// With `transitions`, the statement counted policy transition leaves as
/// entries, and the text says so.
pub fn counts(entries: u64, manifests: u64, transitions: bool) -> String {
    let entries_text = match transitions {
        false => format!("{entries} entr{}", if entries == 1 { "y" } else { "ies" }),
        true => format!("{entries} entries and policy transitions"),
    };
    match manifests {
        0 => entries_text,
        1 => format!("{entries_text} + 1 manifest"),
        _ => format!("{entries_text} + {manifests} manifests"),
    }
}

fn render_batch(line: &mut impl FnMut(String), index: usize, batch: &BatchReport) {
    let window = batch.window.map_or("no policy".to_string(), |[a, b]| {
        format!("window [{a}, {b}]")
    });
    line(format!(
        "  #{:<3} {} -> {} (+{}), {window}, zk proof ok",
        index + 1,
        batch.tree_size_old,
        batch.tree_size_new,
        counts(batch.entries, batch.manifests, batch.transitions_possible)
    ));
    line(format!("        file {}", batch.file));
    line(format!("        root_new {}", short(&batch.root_new)));
    let Some(anchor) = &batch.anchor else {
        return;
    };
    let status = if anchor.signature_verified {
        "signature verified".to_string()
    } else {
        format!(
            "signature unchecked: {}",
            anchor.unchecked_reason.as_deref().unwrap_or("")
        )
    };
    line(format!(
        "        anchor {} at size {} ({status}), consistent",
        anchor.kind, anchor.size
    ));
    if anchor.kind == "checkpoint" {
        line(format!(
            "        witnesses: {}",
            cosigner_list(&anchor.cosigners)
        ));
    }
    if !anchor.other_signers.is_empty() {
        line(format!(
            "        untrusted signatures ignored: {}",
            anchor.other_signers.join(", ")
        ));
    }
}

fn cosigner_list(cosigners: &[CosignerReport]) -> String {
    if cosigners.is_empty() {
        return "none".into();
    }
    cosigners
        .iter()
        .map(|c| format!("{} (t={})", c.name, c.timestamp))
        .collect::<Vec<_>>()
        .join(", ")
}

fn short(hex: &str) -> String {
    if hex.len() <= 16 {
        return hex.to_string();
    }
    format!("{}…{}", &hex[..8], &hex[hex.len() - 8..])
}
