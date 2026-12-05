//! Checkpoints: the log's signature and witness cosignatures.

use arbor_tiles::checkpoint::WITNESSES_MAX;
use arbor_tiles::{
    Checkpoint, CheckpointVerifier, KeyError, Note, VerifiedCheckpoint, VerifierKey, WitnessPolicy,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::hex;

/// The keys a reader trusts for one log.
#[derive(Debug, Clone, Deserialize)]
pub struct TrustedLog {
    /// The log's Ed25519 note vkey; its name is the origin.
    pub log_vkey: String,
    /// Witness cosigner vkeys. ML-DSA-44 keys are listed in the report but
    /// cannot count toward the quorum in the browser.
    #[serde(default)]
    pub witness_vkeys: Vec<String>,
    /// Distinct witnesses that must cosign.
    #[serde(default)]
    pub quorum: usize,
}

#[derive(Debug, Deserialize)]
pub struct CheckpointRequest {
    pub trust: TrustedLog,
    pub note: String,
    /// POSIX seconds; cosignatures from after it are rejected.
    pub now_s: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct CheckpointReport {
    pub ok: bool,
    pub error: Option<String>,
    pub origin: String,
    pub size: u64,
    pub root_hex: String,
    pub root_b64: String,
    pub quorum: usize,
    /// Distinct witnesses whose cosignature verified.
    pub cosigned: usize,
    pub signatures: Vec<SignatureLine>,
}

/// One signature line of the note and what became of it.
#[derive(Debug, Serialize)]
pub struct SignatureLine {
    pub name: String,
    pub key_id: String,
    /// `log`, `witness`, `witness_unchecked` (an ML-DSA-44 key the browser
    /// cannot check), or `unknown`.
    pub role: &'static str,
    pub verified: bool,
    /// Cosignature time, POSIX seconds.
    pub timestamp: Option<u64>,
}

/// A trusted log's verifier, plus the witness keys it had to leave out.
pub struct LogVerifier {
    pub verifier: CheckpointVerifier,
    /// Witness keys the browser checks.
    pub witnesses: Vec<VerifierKey>,
    /// `(name, key ID)` of witness keys the browser cannot check.
    pub unchecked: Vec<(String, u32)>,
}

impl LogVerifier {
    pub fn new(trust: &TrustedLog) -> Result<LogVerifier, String> {
        if trust.witness_vkeys.len() > WITNESSES_MAX {
            return Err(format!("more than {WITNESSES_MAX} witness keys"));
        }
        let log_key =
            VerifierKey::parse_vkey(&trust.log_vkey).map_err(|e| format!("log vkey: {e}"))?;
        if log_key.is_cosigner() {
            return Err("the log vkey is a witness cosigner key".into());
        }
        let mut witnesses = Vec::with_capacity(trust.witness_vkeys.len());
        let mut unchecked = Vec::new();
        for vkey in &trust.witness_vkeys {
            match VerifierKey::parse_vkey(vkey) {
                Ok(key) => witnesses.push(key),
                Err(KeyError::UnsupportedType(_)) => unchecked.push(vkey_name_id(vkey)?),
                Err(error) => return Err(format!("witness vkey: {error}")),
            }
        }
        let checkable = witnesses.len();
        if trust.quorum > checkable {
            return Err(format!(
                "quorum {} needs more witnesses than the {checkable} the browser can check",
                trust.quorum
            ));
        }
        let policy =
            WitnessPolicy::new(witnesses.clone(), trust.quorum).map_err(|e| e.to_string())?;
        let origin = log_key.name.clone();
        let verifier = CheckpointVerifier::new(&origin, vec![log_key], policy)
            .map_err(|e| format!("verifier: {e}"))?;
        assert!(verifier.log_keys().len() == 1);
        Ok(LogVerifier {
            verifier,
            witnesses,
            unchecked,
        })
    }

    pub fn verify(&self, note: &str, now_s: Option<u64>) -> Result<VerifiedCheckpoint, String> {
        self.verifier
            .verify(note.as_bytes(), now_s)
            .map_err(|e| e.to_string())
    }
}

/// The name and key ID of a vkey whose algorithm this build cannot parse.
fn vkey_name_id(vkey: &str) -> Result<(String, u32), String> {
    let mut parts = vkey.splitn(3, '+');
    let (Some(name), Some(id_hex)) = (parts.next(), parts.next()) else {
        return Err("witness vkey is malformed".into());
    };
    let key_id = u32::from_str_radix(id_hex, 16).map_err(|_| "witness vkey ID is not hex")?;
    Ok((name.to_string(), key_id))
}

pub fn check(request: &CheckpointRequest) -> CheckpointReport {
    let mut report = CheckpointReport {
        ok: false,
        error: None,
        origin: String::new(),
        size: 0,
        root_hex: String::new(),
        root_b64: String::new(),
        quorum: request.trust.quorum,
        cosigned: 0,
        signatures: Vec::new(),
    };
    let verifier = match LogVerifier::new(&request.trust) {
        Ok(verifier) => verifier,
        Err(error) => {
            report.error = Some(error);
            return report;
        }
    };
    // Describe the note even when it does not verify.
    if let Ok(note) = Note::parse(request.note.as_bytes()) {
        if let Ok(checkpoint) = Checkpoint::parse_text(&note.text) {
            describe(&mut report, &checkpoint);
        }
        report.signatures = note
            .signatures
            .iter()
            .map(|signature| SignatureLine {
                name: signature.name.clone(),
                key_id: format!("{:08x}", signature.key_id),
                role: role(&verifier, signature),
                verified: false,
                timestamp: None,
            })
            .collect();
    }
    match verifier.verify(&request.note, request.now_s) {
        Ok(verified) => mark_verified(&mut report, &verified),
        Err(error) => report.error = Some(error),
    }
    assert!(report.ok == report.error.is_none());
    report
}

fn describe(report: &mut CheckpointReport, checkpoint: &Checkpoint) {
    report.origin = checkpoint.origin.clone();
    report.size = checkpoint.size;
    report.root_hex = hex(&checkpoint.root_hash);
    report.root_b64 = BASE64.encode(checkpoint.root_hash);
}

fn role(verifier: &LogVerifier, signature: &arbor_tiles::note::NoteSignature) -> &'static str {
    let log = &verifier.verifier;
    if log.log_keys().iter().any(|key| key.matches(signature)) {
        return "log";
    }
    if verifier.witnesses.iter().any(|key| key.matches(signature)) {
        return "witness";
    }
    let unchecked = verifier
        .unchecked
        .iter()
        .any(|(name, id)| *name == signature.name && *id == signature.key_id);
    if unchecked {
        return "witness_unchecked";
    }
    "unknown"
}

fn mark_verified(report: &mut CheckpointReport, verified: &VerifiedCheckpoint) {
    describe(report, &verified.checkpoint);
    for line in &mut report.signatures {
        if line.role == "log" {
            line.verified = true;
            continue;
        }
        if let Some(cosignature) = verified
            .cosignatures
            .iter()
            .find(|c| c.name == line.name && format!("{:08x}", c.key_id) == line.key_id)
        {
            assert_eq!(line.role, "witness");
            line.verified = true;
            line.timestamp = Some(cosignature.timestamp);
        }
    }
    let mut names: Vec<&str> = verified
        .cosignatures
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    report.cosigned = names.len();
    assert!(report.cosigned >= report.quorum);
    report.ok = true;
}
