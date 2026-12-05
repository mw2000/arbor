//! Evidence that the audited head is the real log's: the live log, witness
//! cosigned checkpoints (`--witness-url`), and attestations
//! (`--require-attestation`). All fetching happens here; the decisions are in
//! `check`, `witness`, and `audit::finish`.

use arbor_core::{empty_tree_root, verify_consistency, Hash};
use arbor_proof_file::{hex, unhex_hash};

use crate::audit::{AuditReport, HeadEvidence, LiveReport};
use crate::check::{self, CheckError, CosignerReport, TreeHead};
use crate::log::{self, Log, LogArgs};
use crate::witness::{self, AttestationExpect, Extends, WitnessCheckpointReport};

/// Whether `other` contains `head`: equal, or larger with a consistency proof
/// from the live log. A same-size or inconsistent different root is a fork.
async fn extends(
    log: Option<&Log>,
    head: &TreeHead,
    other: &TreeHead,
) -> Result<Extends, CheckError> {
    if other.size < head.size {
        return Ok(Extends::Behind);
    }
    if other.size == head.size {
        if other.root != head.root {
            return Err(CheckError::LogForked { size: head.size });
        }
        return Ok(Extends::Yes);
    }
    if head.size == 0 {
        assert_eq!(head.root, empty_tree_root());
        return Ok(Extends::Yes);
    }
    let Some(log) = log else {
        return Ok(Extends::Unknown(format!(
            "size {} is past the head; pass --log to check it contains the head",
            other.size
        )));
    };
    let proof = log
        .consistency(head.size, other.size)
        .await
        .map_err(CheckError::LogUnavailable)?;
    if !verify_consistency(head.size, other.size, &head.root, &other.root, &proof) {
        return Err(CheckError::LogForked { size: head.size });
    }
    Ok(Extends::Yes)
}

pub async fn live(log: &Log, head: &TreeHead) -> Result<LiveReport, CheckError> {
    let latest = log.latest().await.map_err(CheckError::LogUnavailable)?;
    let live_head = TreeHead {
        size: latest.tree_size,
        root: latest.root_hash,
    };
    let consistency = if latest.tree_size >= head.size {
        log.consistency(head.size, latest.tree_size)
            .await
            .map_err(CheckError::LogUnavailable)?
    } else {
        Vec::new()
    };
    check::check_live(head, &live_head, &consistency)?;
    Ok(LiveReport {
        log: log.locator().to_string(),
        size: latest.tree_size,
        root: hex(&latest.root_hash),
        cosigners: latest
            .cosigners
            .iter()
            .map(|c| CosignerReport {
                name: c.name.clone(),
                key_id: format!("{:08x}", c.key_id),
                timestamp: c.timestamp_s,
            })
            .collect(),
        consistent: true,
    })
}

async fn witness_checkpoints(
    args: &LogArgs,
    log: Option<&Log>,
    head: &TreeHead,
) -> Result<Vec<WitnessCheckpointReport>, CheckError> {
    let Some(verifier) = args
        .checkpoint_verifier()
        .map_err(CheckError::LogUnavailable)?
    else {
        return Ok(Vec::new());
    };
    let path = witness::monitor_path(verifier.origin(), "checkpoint");
    let mut reports = Vec::with_capacity(args.witness_urls.len());
    for url in &args.witness_urls {
        let span = tracing::info_span!("witness_checkpoint", url = %url);
        let _guard = span.enter();
        let mut report = WitnessCheckpointReport {
            url: url.clone(),
            size: None,
            cosigners: Vec::new(),
            counted: false,
            reason: None,
        };
        let note = match witness::fetch(url, &path).await {
            Ok(Some(note)) => note,
            Ok(None) => {
                report.reason = Some("the witness has not cosigned this log".into());
                reports.push(report);
                continue;
            }
            Err(error) => {
                report.reason = Some(format!("unreachable: {error}"));
                reports.push(report);
                continue;
            }
        };
        let (witness_head, cosigners) = match witness::witness_note_head(&note, &verifier) {
            Ok(result) => result,
            Err(error) => {
                report.reason = Some(format!("note does not verify: {error}"));
                reports.push(report);
                continue;
            }
        };
        report.size = Some(witness_head.size);
        report.cosigners = cosigners;
        // A witness that cosigned a fork of the head is evidence against the log.
        match extends(log, head, &witness_head).await? {
            Extends::Yes => report.counted = true,
            Extends::Behind => {
                report.reason = Some(format!("behind the head ({} leaves)", witness_head.size))
            }
            Extends::Unknown(why) => report.reason = Some(why),
        }
        reports.push(report);
    }
    Ok(reports)
}

async fn attestation(
    args: &LogArgs,
    log: Option<&Log>,
    expect: &AttestationExpect<'_>,
) -> Result<witness::AttestationReport, CheckError> {
    let keys = args
        .attestation_verifier_keys()
        .map_err(CheckError::AttestationInvalid)?;
    let path = witness::monitor_path(expect.origin, "attestation");
    let mut last_error = CheckError::AttestationMissing("no --witness-url served one".into());
    for url in &args.witness_urls {
        let note = match witness::fetch(url, &path).await {
            Ok(Some(note)) => note,
            Ok(None) => continue,
            Err(error) => {
                last_error = CheckError::AttestationMissing(format!("{url}: {error}"));
                continue;
            }
        };
        let result = async {
            let parsed = witness::parse_attestation(&note, &keys)?;
            let extends = extends(log, &expect.head, &parsed.new).await?;
            witness::check_attestation(&parsed, expect, &extends)?;
            Ok::<_, CheckError>(witness::attestation_report(url, &parsed))
        }
        .await;
        match result {
            Ok(report) => return Ok(report),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

/// Gather every piece of head evidence the arguments ask for.
pub async fn gather(args: &LogArgs, report: &AuditReport, key_id: Hash) -> HeadEvidence {
    let Some(head_report) = report.head.as_ref().filter(|_| report.failure.is_none()) else {
        return HeadEvidence::none();
    };
    let head = TreeHead {
        size: head_report.size,
        root: unhex_hash(&head_report.root).expect("report hex"),
    };
    // The live log, witness checkpoints, and attestations are all for the
    // log `args` names, which must be the one the policy governs.
    let log_origin = match args.checkpoint_verifier() {
        Ok(Some(verifier)) => Some(verifier.origin().to_string()),
        _ => args
            .log
            .as_deref()
            .and_then(arbor_proof_file::trillian_locator_origin),
    };
    if let (Some(policy), Some(log)) = (&report.origin, &log_origin) {
        if policy != log {
            let error = CheckError::OriginMismatch(format!(
                "the policy governs log {policy:?}, but --log names {log:?}"
            ));
            return HeadEvidence {
                live: Some(Err(error)),
                ..HeadEvidence::none()
            };
        }
    }
    let log = match &args.log {
        Some(_) => match log::open(args).await {
            Ok(log) => Some(log),
            Err(error) => {
                return HeadEvidence {
                    live: Some(Err(CheckError::LogUnavailable(error))),
                    ..HeadEvidence::none()
                }
            }
        },
        None => None,
    };
    let live = match &log {
        Some(log) => Some(live(log, &head).await),
        None => None,
    };
    let witnesses = witness_checkpoints(args, log.as_ref(), &head).await;
    let attestation = if args.attestation_keys.is_empty() {
        None
    } else {
        let origin = args
            .checkpoint_verifier()
            .ok()
            .flatten()
            .map(|v| v.origin().to_string())
            .unwrap_or_default();
        let expect = AttestationExpect {
            origin: &origin,
            policy_id: report.policy_id.as_deref().and_then(unhex_hash),
            verifier_key_id: key_id,
            start_size: report.trusted_start.size,
            head,
            head_state: head_report.state.as_deref().and_then(unhex_hash),
        };
        Some(attestation(args, log.as_ref(), &expect).await)
    };
    HeadEvidence {
        live,
        witnesses,
        attestation,
    }
}
