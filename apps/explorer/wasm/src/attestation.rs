//! `arbor-attestation/v1` notes from an attesting witness (`docs/witness.md`).

use arbor_tiles::note::KeyAlgorithm;
use arbor_tiles::{Note, VerifierKey};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::{hex, parse_hash};

/// First line of every attestation.
pub const ATTESTATION_HEADER: &str = "arbor-attestation/v1";
/// Lines in an attestation body, header included.
const ATTESTATION_LINES: usize = 12;

#[derive(Debug, Deserialize)]
pub struct AttestationRequest {
    /// The witness's attestation vkey (`<witness>/arbor-attestation`, Ed25519).
    pub attestation_vkey: String,
    pub note: String,
    /// When set, the attestation must be for this checkpoint (hex root).
    pub expect_size: Option<u64>,
    pub expect_root_hex: Option<String>,
}

/// The fields of a verified attestation.
#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct Attestation {
    pub witness: String,
    pub origin: String,
    pub time_s: u64,
    pub size_old: u64,
    pub root_old_hex: String,
    pub size_new: u64,
    pub root_new_hex: String,
    pub attested_since: u64,
    pub policy_id: String,
    pub state_before_hex: String,
    pub state_after_hex: String,
    pub window_not_before: u64,
    pub window_not_after: u64,
    pub verifier_key_id: String,
    pub proofs: u64,
}

#[derive(Debug, Serialize)]
pub struct AttestationReport {
    pub ok: bool,
    pub error: Option<String>,
    pub attestation: Option<Attestation>,
}

pub fn check(request: &AttestationRequest) -> AttestationReport {
    let result = verify(&request.attestation_vkey, &request.note).and_then(|attestation| {
        if let Some(size) = request.expect_size {
            if attestation.size_new != size {
                return Err(format!(
                    "attests size {}, not the checkpoint's {size}",
                    attestation.size_new
                ));
            }
        }
        if let Some(root) = &request.expect_root_hex {
            parse_hash("expect_root_hex", root)?;
            if attestation.root_new_hex != *root {
                return Err("attests another root than the checkpoint's".into());
            }
        }
        Ok(attestation)
    });
    match result {
        Ok(attestation) => AttestationReport {
            ok: true,
            error: None,
            attestation: Some(attestation),
        },
        Err(error) => AttestationReport {
            ok: false,
            error: Some(error),
            attestation: None,
        },
    }
}

/// Verify the note's signature by `vkey` and parse its body.
pub fn verify(vkey: &str, note: &str) -> Result<Attestation, String> {
    let key = VerifierKey::parse_vkey(vkey).map_err(|e| format!("attestation vkey: {e}"))?;
    let KeyAlgorithm::Ed25519(public) = &key.algorithm else {
        return Err("the attestation vkey is not an Ed25519 note key".into());
    };
    let note = Note::parse(note.as_bytes()).map_err(|e| format!("note: {e}"))?;
    let signature = note
        .signatures
        .iter()
        .find(|signature| key.matches(signature))
        .ok_or("no signature by the attestation key")?;
    let signature = ed25519_dalek::Signature::from_slice(&signature.signature)
        .map_err(|_| "malformed signature")?;
    public
        .verify_strict(note.text.as_bytes(), &signature)
        .map_err(|_| "the attestation signature does not verify")?;
    let attestation = parse(&note.text)?;
    // The key is named after the witness that signs with it.
    if key.name != format!("{}/arbor-attestation", attestation.witness) {
        return Err("the attestation names another witness than its key".into());
    }
    Ok(attestation)
}

/// Parse the attestation body. Strict: exact line order and count.
pub fn parse(text: &str) -> Result<Attestation, String> {
    let lines: Vec<&str> = text
        .strip_suffix('\n')
        .unwrap_or(text)
        .split('\n')
        .collect();
    if lines.len() != ATTESTATION_LINES || lines[0] != ATTESTATION_HEADER {
        return Err("not an arbor-attestation/v1 body".into());
    }
    let field = |index: usize, key: &str, count: usize| -> Result<Vec<&str>, String> {
        let mut parts = lines[index].split(' ');
        if parts.next() != Some(key) {
            return Err(format!("line {} is not `{key}`", index + 1));
        }
        let values: Vec<&str> = parts.collect();
        if values.len() != count {
            return Err(format!("`{key}` takes {count} values"));
        }
        Ok(values)
    };
    let number = |text: &str| -> Result<u64, String> {
        arbor_tiles::checkpoint::parse_decimal(text)
            .ok_or_else(|| format!("{text:?} is not a number"))
    };
    let root = |text: &str| -> Result<String, String> {
        let bytes = BASE64.decode(text).map_err(|_| "root is not base64")?;
        if bytes.len() != 32 {
            return Err("root is not 32 bytes".into());
        }
        Ok(hex(&bytes))
    };
    let old = field(4, "old", 2)?;
    let new = field(5, "new", 2)?;
    let state = field(8, "state", 2)?;
    let window = field(9, "window", 2)?;
    let attestation = Attestation {
        witness: field(1, "witness", 1)?[0].to_string(),
        origin: field(2, "origin", 1)?[0].to_string(),
        time_s: number(field(3, "time", 1)?[0])?,
        size_old: number(old[0])?,
        root_old_hex: root(old[1])?,
        size_new: number(new[0])?,
        root_new_hex: root(new[1])?,
        attested_since: number(field(6, "attested-since", 1)?[0])?,
        policy_id: hex(&parse_hash("policy", field(7, "policy", 1)?[0])?),
        state_before_hex: root(state[0])?,
        state_after_hex: root(state[1])?,
        window_not_before: number(window[0])?,
        window_not_after: number(window[1])?,
        verifier_key_id: hex(&parse_hash("verifier", field(10, "verifier", 1)?[0])?),
        proofs: number(field(11, "proofs", 1)?[0])?,
    };
    if attestation.size_new <= attestation.size_old {
        return Err("an attestation must cover growth".into());
    }
    if attestation.attested_since > attestation.size_old {
        return Err("attested-since is past the old size".into());
    }
    Ok(attestation)
}
