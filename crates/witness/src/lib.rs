//! A C2SP transparency log witness (<https://c2sp.org/tlog-witness>).
//!
//! [`Witness::add_checkpoint`] takes an `add-checkpoint` request body,
//! verifies the checkpoint's log signature, checks the consistency proof from
//! the latest checkpoint it cosigned for that log, persists the new
//! checkpoint, and returns its cosignatures (`cosignature/v1` Ed25519, and
//! ML-DSA-44 when configured). Errors carry the HTTP status the spec requires.
//!
//! The witness does no I/O of its own: state lives behind [`WitnessStore`],
//! time comes in as an argument, and Ed25519 signing is deterministic, so the
//! simulator can drive it exactly. ML-DSA-44 signing is hedged (it mixes in OS
//! randomness, as FIPS 204 recommends), so leave it off in simulations that
//! compare signature bytes.

pub mod attest;
pub mod feed;
#[cfg(feature = "gcp-kms")]
pub mod gcp_kms;
pub mod metrics;
#[cfg(feature = "pkcs11")]
pub mod pkcs11;
pub mod signer;
pub mod store;

use std::collections::BTreeMap;

use arbor_core::{empty_tree_root, verify_consistency, Hash};
use arbor_proof_file::ProofFile;
use arbor_tiles::checkpoint::{
    cosignature_message, parse_decimal, parse_hash, subtree_message, CheckpointError,
};
use arbor_tiles::note::{
    key_id, NoteSignature, NOTE_BYTES_MAX, SIGNATURE_TYPE_COSIGNATURE_ED25519,
    SIGNATURE_TYPE_COSIGNATURE_MLDSA44,
};
use arbor_tiles::{Checkpoint, CheckpointVerifier, Note, VerifierKey};
use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair, ML_DSA_44_SIGNING};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::SigningKey;

pub use attest::{AppendVerifier, AttestConfig, AttestationHead, AttestationKey};
pub use signer::{Checked, Ed25519Signer, SignerError};
pub use store::{origin_hash, DirectoryStore, LogState, MemoryStore, StoreError, WitnessStore};

/// Most consistency proof lines a request may carry (the spec's limit).
pub const PROOF_LINES_MAX: usize = 63;
/// Largest `add-checkpoint` body: the old size line, the proof, and a note.
pub const ADD_CHECKPOINT_BYTES_MAX: usize = 32 + PROOF_LINES_MAX * 45 + 1 + NOTE_BYTES_MAX;
/// Largest `attest-checkpoint` body: an add-checkpoint body and up to
/// `ATTEST_PROOFS_MAX` proof files of about 100 KiB each, with headroom.
pub const ATTEST_REQUEST_BYTES_MAX: usize = 16 << 20;
/// Most logs one witness serves.
pub const LOGS_MAX: usize = 4096;
/// ML-DSA-44 signature size.
const MLDSA44_SIGNATURE_BYTES: usize = arbor_tiles::note::MLDSA44_SIGNATURE_BYTES;

/// Why an `add-checkpoint` request failed, with its HTTP status.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AddError {
    /// 400: the request is malformed or the old size exceeds the checkpoint size.
    #[error("bad request: {0}")]
    BadRequest(String),
    /// 403: no valid signature from a trusted log key, or a known key's signature fails.
    #[error("forbidden: {0}")]
    Forbidden(String),
    /// 404: the witness does not know the checkpoint's origin.
    #[error("unknown log origin {0:?}")]
    UnknownLog(String),
    /// 409: the old size is not the latest cosigned size, which is returned.
    #[error("old size does not match the latest cosigned size {size_stored}")]
    Conflict { size_stored: u64 },
    /// 422: the consistency proof does not verify, or the roots disagree.
    #[error("unprocessable: {0}")]
    Unprocessable(String),
    /// 500: the store failed.
    #[error("store: {0}")]
    Store(String),
    /// 500: the signing key (file, HSM, or KMS) failed; nothing was cosigned or stored.
    #[error("signer: {0}")]
    Signer(String),
}

impl AddError {
    /// A short fixed label for metrics.
    pub fn outcome(&self) -> &'static str {
        match self {
            AddError::BadRequest(_) => "bad_request",
            AddError::Forbidden(_) => "forbidden",
            AddError::UnknownLog(_) => "unknown_log",
            AddError::Conflict { .. } => "conflict",
            AddError::Unprocessable(_) => "unprocessable",
            AddError::Store(_) => "store_error",
            AddError::Signer(_) => "signer_error",
        }
    }

    pub fn http_status(&self) -> u16 {
        match self {
            AddError::BadRequest(_) => 400,
            AddError::Forbidden(_) => 403,
            AddError::UnknownLog(_) => 404,
            AddError::Conflict { .. } => 409,
            AddError::Unprocessable(_) => 422,
            AddError::Store(_) | AddError::Signer(_) => 500,
        }
    }
}

/// A parsed `add-checkpoint` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddRequest {
    pub size_old: u64,
    pub proof: Vec<Hash>,
    /// The signed checkpoint note.
    pub checkpoint: Vec<u8>,
}

impl AddRequest {
    /// Parse `old <N>\n`, up to 63 base64 hash lines, a blank line, and a note.
    pub fn parse(body: &[u8]) -> Result<AddRequest, AddError> {
        let bad = |why: &str| AddError::BadRequest(why.to_string());
        if body.len() > ADD_CHECKPOINT_BYTES_MAX {
            return Err(bad("request too large"));
        }
        let mut rest = body;
        let mut next_line = || -> Result<&str, AddError> {
            let end = rest
                .iter()
                .position(|&b| b == b'\n')
                .ok_or_else(|| bad("unterminated line"))?;
            let line = std::str::from_utf8(&rest[..end]).map_err(|_| bad("not UTF-8"))?;
            rest = &rest[end + 1..];
            Ok(line)
        };
        let old = next_line()?
            .strip_prefix("old ")
            .ok_or_else(|| bad("missing old size line"))?;
        let size_old = parse_decimal(old).ok_or_else(|| bad("invalid old size"))?;
        let mut proof = Vec::with_capacity(PROOF_LINES_MAX);
        // One iteration per proof line plus the blank separator.
        for _ in 0..=PROOF_LINES_MAX {
            let line = next_line()?;
            if line.is_empty() {
                let checkpoint = rest.to_vec();
                assert!(proof.len() <= PROOF_LINES_MAX);
                return Ok(AddRequest {
                    size_old,
                    proof,
                    checkpoint,
                });
            }
            if proof.len() == PROOF_LINES_MAX {
                return Err(bad("more than 63 proof lines"));
            }
            proof.push(parse_hash(line).ok_or_else(|| bad("invalid proof hash"))?);
        }
        Err(bad("more than 63 proof lines"))
    }

    /// Encode a request body.
    pub fn to_body(&self) -> Vec<u8> {
        assert!(self.proof.len() <= PROOF_LINES_MAX);
        let mut body = format!("old {}\n", self.size_old).into_bytes();
        for hash in &self.proof {
            body.extend_from_slice(BASE64.encode(hash).as_bytes());
            body.push(b'\n');
        }
        body.push(b'\n');
        body.extend_from_slice(&self.checkpoint);
        body
    }
}

/// The witness's signing keys.
pub struct WitnessKeys {
    pub name: String,
    cosigner: Box<dyn Ed25519Signer>,
    pub mldsa44: Option<PqdsaKeyPair>,
    attestation: AttestationKey,
}

impl WitnessKeys {
    /// Keys from 32-byte seeds (the FIPS 204 seed for ML-DSA-44).
    pub fn from_seeds(
        name: &str,
        ed25519_seed: [u8; 32],
        mldsa44_seed: Option<[u8; 32]>,
    ) -> Result<WitnessKeys, String> {
        if !arbor_tiles::note::is_valid_key_name(name) {
            return Err(format!("invalid witness name {name:?}"));
        }
        let mldsa44 = match mldsa44_seed {
            Some(seed) => Some(
                PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &seed)
                    .map_err(|e| format!("ML-DSA-44 seed: {e}"))?,
            ),
            None => None,
        };
        Ok(WitnessKeys {
            name: name.to_string(),
            cosigner: Box::new(SigningKey::from_bytes(&ed25519_seed)),
            mldsa44,
            // Derived from the Ed25519 seed, so a file key needs no second file.
            attestation: AttestationKey::derive(name, &ed25519_seed),
        })
    }

    /// Keys held elsewhere (an HSM or KMS): one Ed25519 key cosigns, a different one
    /// signs attestations. ML-DSA-44 stays a file seed or off: HSMs rarely offer it.
    pub fn from_signers(
        name: &str,
        cosigner: Box<dyn Ed25519Signer>,
        attestation: Box<dyn Ed25519Signer>,
        mldsa44_seed: Option<[u8; 32]>,
    ) -> Result<WitnessKeys, String> {
        if cosigner.public_key() == attestation.public_key() {
            return Err("the cosigning and attestation keys must differ".into());
        }
        let mut keys = WitnessKeys::from_seeds(name, [0; 32], mldsa44_seed)?;
        keys.cosigner = cosigner;
        keys.attestation = AttestationKey::new(name, attestation);
        Ok(keys)
    }

    /// The key that signs attestations.
    pub fn attestation_key(&self) -> &AttestationKey {
        &self.attestation
    }

    /// Verifier keys for clients, Ed25519 first.
    pub fn verifier_keys(&self) -> Vec<VerifierKey> {
        let ed25519 = self.cosigner.public_key();
        let mut keys =
            vec![VerifierKey::cosignature_ed25519(&self.name, ed25519).expect("valid name")];
        if let Some(pair) = &self.mldsa44 {
            let public = pair.public_key().as_ref().to_vec();
            keys.push(VerifierKey::cosignature_mldsa44(&self.name, &public).expect("valid key"));
        }
        keys
    }

    /// Cosignature lines for a verified checkpoint at `now_s`.
    fn cosign(
        &self,
        text: &str,
        checkpoint: &Checkpoint,
        now_s: u64,
    ) -> Result<Vec<NoteSignature>, SignerError> {
        let public = self.cosigner.public_key();
        let signature = self
            .cosigner
            .sign(cosignature_message(now_s, text).as_bytes())?;
        let mut body = now_s.to_be_bytes().to_vec();
        body.extend_from_slice(&signature);
        let mut lines = vec![NoteSignature {
            name: self.name.clone(),
            key_id: key_id(&self.name, SIGNATURE_TYPE_COSIGNATURE_ED25519, &public),
            signature: body,
        }];
        // ML-DSA cosignatures do not cover extension lines; do not sign those.
        if let (Some(pair), true) = (&self.mldsa44, checkpoint.extensions.is_empty()) {
            let message = subtree_message(&self.name, now_s, checkpoint, 0, checkpoint.size);
            let mut signature = vec![0u8; MLDSA44_SIGNATURE_BYTES];
            let written = pair.sign(&message, &mut signature).expect("ML-DSA signing");
            assert_eq!(written, MLDSA44_SIGNATURE_BYTES);
            let mut body = now_s.to_be_bytes().to_vec();
            body.extend_from_slice(&signature);
            let public = pair.public_key().as_ref();
            lines.push(NoteSignature {
                name: self.name.clone(),
                key_id: key_id(&self.name, SIGNATURE_TYPE_COSIGNATURE_MLDSA44, public),
                signature: body,
            });
        }
        Ok(lines)
    }
}

/// Format signature lines as they appear in a note.
pub fn format_signatures(signatures: &[NoteSignature]) -> Vec<u8> {
    let mut out = Vec::new();
    for signature in signatures {
        let mut body = signature.key_id.to_be_bytes().to_vec();
        body.extend_from_slice(&signature.signature);
        let line = format!("\u{2014} {} {}\n", signature.name, BASE64.encode(body));
        out.extend_from_slice(line.as_bytes());
    }
    out
}

/// A tlog witness for a fixed set of logs.
pub struct Witness<S> {
    keys: WitnessKeys,
    /// Log verifiers by origin.
    logs: BTreeMap<String, CheckpointVerifier>,
    /// Origins by lowercase hex SHA-256, for monitoring paths.
    origins_by_hash: BTreeMap<String, String>,
    store: S,
    attest: Option<AttestConfig>,
}

/// What a request establishes once its checkpoint verified and is consistent.
struct Transition {
    note: Note,
    checkpoint: Checkpoint,
    stored: Option<LogState>,
}

impl<S: WitnessStore> Witness<S> {
    /// `logs` are verifiers built with the log's keys and no witness policy.
    pub fn new(
        keys: WitnessKeys,
        logs: Vec<CheckpointVerifier>,
        store: S,
    ) -> Result<Witness<S>, String> {
        if logs.len() > LOGS_MAX {
            return Err(format!("more than {LOGS_MAX} logs"));
        }
        let mut by_origin = BTreeMap::new();
        let mut origins_by_hash = BTreeMap::new();
        for log in logs {
            let origin = log.origin().to_string();
            origins_by_hash.insert(origin_hash(&origin), origin.clone());
            if by_origin.insert(origin.clone(), log).is_some() {
                return Err(format!("log {origin:?} configured twice"));
            }
        }
        assert_eq!(by_origin.len(), origins_by_hash.len());
        Ok(Witness {
            keys,
            logs: by_origin,
            origins_by_hash,
            store,
            attest: None,
        })
    }

    /// Also attest proven growth, and for `config.require_proof` logs, cosign
    /// growth only with a valid proof.
    pub fn with_attestation(mut self, config: AttestConfig) -> Result<Witness<S>, String> {
        config.check()?;
        for origin in &config.require_proof {
            if !self.logs.contains_key(origin) {
                return Err(format!(
                    "--require-proof {origin:?} is not a configured log"
                ));
            }
        }
        self.attest = Some(config);
        Ok(self)
    }

    pub fn attestation_key(&self) -> &AttestationKey {
        self.keys.attestation_key()
    }

    pub fn keys(&self) -> &WitnessKeys {
        &self.keys
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    /// The latest cosigned state for a log.
    pub fn state(&self, origin: &str) -> Result<Option<LogState>, StoreError> {
        self.store.load(origin)
    }

    /// The cosigned checkpoint served at `GET <prefix>/<origin hash>/checkpoint`.
    pub fn monitored_checkpoint(
        &self,
        origin_hash_hex: &str,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let Some(origin) = self.origins_by_hash.get(origin_hash_hex) else {
            return Ok(None);
        };
        Ok(self.store.load(origin)?.map(|state| state.note))
    }

    /// Handle an `add-checkpoint` request body at POSIX time `now_s`.
    /// Returns the cosignature lines to send back.
    pub fn add_checkpoint(&self, body: &[u8], now_s: u64) -> Result<Vec<u8>, AddError> {
        let request = AddRequest::parse(body)?;
        self.add(&request, now_s)
    }

    /// [`Witness::add_checkpoint`] for a parsed request.
    pub fn add(&self, request: &AddRequest, now_s: u64) -> Result<Vec<u8>, AddError> {
        let result = self.add_unrecorded(request, now_s);
        metrics::record("add", result.as_ref().err());
        result
    }

    fn add_unrecorded(&self, request: &AddRequest, now_s: u64) -> Result<Vec<u8>, AddError> {
        let transition = self.check(request)?;
        let grows = request.size_old < transition.checkpoint.size;
        let baseline = transition.stored.is_none();
        if grows && !baseline && self.requires_proof(&transition.checkpoint.origin) {
            return Err(AddError::Forbidden(format!(
                "this witness cosigns growth of {} only with an append proof",
                transition.checkpoint.origin
            )));
        }
        // Unproven growth ends the attested chain; no growth keeps it.
        let (head, attestation) = match (&transition.stored, grows) {
            (Some(stored), false) => (stored.head, stored.attestation.clone()),
            _ => (None, None),
        };
        self.commit(request, &transition, now_s, head, attestation)
    }

    /// Handle an attested request: an `add-checkpoint` body plus the proof
    /// files covering the growth. Returns the cosignature lines and the
    /// signed attestation note.
    pub fn attest(
        &self,
        request: &AddRequest,
        proofs: &[ProofFile],
        now_s: u64,
    ) -> Result<(Vec<u8>, Vec<u8>), AddError> {
        let result = self.attest_unrecorded(request, proofs, now_s);
        metrics::record("attest", result.as_ref().err());
        result
    }

    fn attest_unrecorded(
        &self,
        request: &AddRequest,
        proofs: &[ProofFile],
        now_s: u64,
    ) -> Result<(Vec<u8>, Vec<u8>), AddError> {
        let config = self
            .attest
            .as_ref()
            .ok_or_else(|| AddError::BadRequest("this witness does not attest".into()))?;
        let transition = self.check(request)?;
        if request.size_old >= transition.checkpoint.size {
            return Err(AddError::BadRequest("an attestation needs growth".into()));
        }
        let root_old = transition
            .stored
            .as_ref()
            .map_or_else(empty_tree_root, |s| s.root_hash);
        let head = transition.stored.as_ref().and_then(|s| s.head);
        let attested = attest::check_chain(
            config,
            proofs,
            request.size_old,
            &root_old,
            &transition.checkpoint,
            head.as_ref(),
            now_s,
        )
        .map_err(AddError::Unprocessable)?;
        let attestation = self
            .keys
            .attestation_key()
            .sign(
                &self.keys.name,
                &transition.checkpoint,
                request.size_old,
                &root_old,
                &attested,
                config.verifier.key_id(),
                now_s,
            )
            .map_err(|e| AddError::Signer(e.to_string()))?;
        let lines = self.commit(
            request,
            &transition,
            now_s,
            Some(attested.head),
            Some(attestation.clone()),
        )?;
        Ok((lines, attestation))
    }

    /// Handle a `POST /arbor/attest-checkpoint` body:
    /// `{"add_checkpoint": "<tlog-witness body>", "proofs": [<arbor-proof files>]}`.
    /// Returns `{"cosignatures": "<lines>", "attestation": "<signed note>"}`.
    pub fn attest_checkpoint(&self, body: &[u8], now_s: u64) -> Result<Vec<u8>, AddError> {
        let (request, proofs) = parse_attest_request(body)?;
        let (lines, attestation) = self.attest(&request, &proofs, now_s)?;
        let response = AttestResponse {
            cosignatures: String::from_utf8(lines).expect("signature lines are UTF-8"),
            attestation: String::from_utf8(attestation).expect("notes are UTF-8"),
        };
        Ok(serde_json::to_vec(&response).expect("serializable"))
    }

    fn requires_proof(&self, origin: &str) -> bool {
        self.attest
            .as_ref()
            .is_some_and(|config| config.require_proof.iter().any(|o| o == origin))
    }

    /// Verify the checkpoint, the old size, and consistency.
    fn check(&self, request: &AddRequest) -> Result<Transition, AddError> {
        let note =
            Note::parse(&request.checkpoint).map_err(|e| AddError::BadRequest(e.to_string()))?;
        let checkpoint =
            Checkpoint::parse_text(&note.text).map_err(|e| AddError::BadRequest(e.to_string()))?;
        let verifier = self
            .logs
            .get(&checkpoint.origin)
            .ok_or_else(|| AddError::UnknownLog(checkpoint.origin.clone()))?;
        verifier
            .verify(&request.checkpoint, None)
            .map_err(|error| match error {
                CheckpointError::BadSignature { .. } | CheckpointError::NoLogSignature => {
                    AddError::Forbidden(error.to_string())
                }
                other => AddError::BadRequest(other.to_string()),
            })?;
        if request.size_old > checkpoint.size {
            return Err(AddError::BadRequest(format!(
                "old size {} is above the checkpoint size {}",
                request.size_old, checkpoint.size
            )));
        }
        let stored = self
            .store
            .load(&checkpoint.origin)
            .map_err(|e| AddError::Store(e.to_string()))?;
        let size_stored = stored.as_ref().map_or(0, |s| s.size);
        if request.size_old != size_stored {
            return Err(AddError::Conflict { size_stored });
        }
        check_consistency(request, &checkpoint, stored.as_ref())?;
        Ok(Transition {
            note,
            checkpoint,
            stored,
        })
    }

    /// Cosign and persist atomically.
    fn commit(
        &self,
        request: &AddRequest,
        transition: &Transition,
        now_s: u64,
        head: Option<AttestationHead>,
        attestation: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, AddError> {
        let checkpoint = &transition.checkpoint;
        let verifier = &self.logs[&checkpoint.origin];
        let cosignatures = self
            .keys
            .cosign(&transition.note.text, checkpoint, now_s)
            .map_err(|e| AddError::Signer(e.to_string()))?;
        let state = LogState {
            size: checkpoint.size,
            root_hash: checkpoint.root_hash,
            note: cosigned_note(&transition.note, verifier, &cosignatures),
            head,
            attestation,
        };
        self.store
            .compare_and_swap(&checkpoint.origin, request.size_old, &state)
            .map_err(|error| match error {
                StoreError::Conflict { size_stored } => AddError::Conflict { size_stored },
                other => AddError::Store(other.to_string()),
            })?;
        Ok(format_signatures(&cosignatures))
    }

    /// The latest attestation, served at `GET <prefix>/<origin hash>/attestation`.
    pub fn monitored_attestation(
        &self,
        origin_hash_hex: &str,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let Some(origin) = self.origins_by_hash.get(origin_hash_hex) else {
            return Ok(None);
        };
        Ok(self.store.load(origin)?.and_then(|state| state.attestation))
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestRequestWire {
    add_checkpoint: String,
    proofs: Vec<serde_json::Value>,
}

/// The response to an attested request.
#[derive(Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AttestResponse {
    pub cosignatures: String,
    pub attestation: String,
}

/// Parse an `attest-checkpoint` body into the tlog request and proof files.
pub fn parse_attest_request(body: &[u8]) -> Result<(AddRequest, Vec<ProofFile>), AddError> {
    let bad = |why: String| AddError::BadRequest(why);
    if body.len() > ATTEST_REQUEST_BYTES_MAX {
        return Err(bad("request too large".into()));
    }
    let wire: AttestRequestWire =
        serde_json::from_slice(body).map_err(|e| bad(format!("attest request: {e}")))?;
    if wire.proofs.is_empty() || wire.proofs.len() > attest::ATTEST_PROOFS_MAX {
        return Err(bad(format!(
            "send 1 to {} proofs",
            attest::ATTEST_PROOFS_MAX
        )));
    }
    let request = AddRequest::parse(wire.add_checkpoint.as_bytes())?;
    let mut proofs = Vec::with_capacity(wire.proofs.len());
    for (index, value) in wire.proofs.iter().enumerate() {
        let bytes = serde_json::to_vec(value).expect("serializable");
        let file = ProofFile::from_json(&bytes).map_err(|e| bad(format!("proof {index}: {e}")))?;
        proofs.push(file);
    }
    assert_eq!(proofs.len(), wire.proofs.len());
    Ok((request, proofs))
}

/// Encode an `attest-checkpoint` body.
pub fn attest_request_body(request: &AddRequest, proofs: &[ProofFile]) -> Vec<u8> {
    let add_checkpoint = String::from_utf8(request.to_body()).expect("checkpoint notes are UTF-8");
    let proofs: Vec<serde_json::Value> = proofs
        .iter()
        .map(|p| serde_json::from_str(&p.to_json()).expect("proof files are JSON"))
        .collect();
    let body = serde_json::json!({ "add_checkpoint": add_checkpoint, "proofs": proofs });
    serde_json::to_vec(&body).expect("serializable")
}

/// The tlog-witness consistency rules, given the request's old size already
/// matches the stored size.
fn check_consistency(
    request: &AddRequest,
    checkpoint: &Checkpoint,
    stored: Option<&LogState>,
) -> Result<(), AddError> {
    let unprocessable = |why: &str| Err(AddError::Unprocessable(why.to_string()));
    if checkpoint.size == 0 && checkpoint.root_hash != empty_tree_root() {
        return unprocessable("a checkpoint of size 0 must have the empty tree root");
    }
    if request.size_old == 0 {
        if !request.proof.is_empty() {
            return unprocessable("the proof from size 0 must be empty");
        }
        return Ok(());
    }
    let stored = stored.expect("a nonzero stored size has a state");
    assert_eq!(stored.size, request.size_old);
    let consistent = verify_consistency(
        request.size_old,
        checkpoint.size,
        &stored.root_hash,
        &checkpoint.root_hash,
        &request.proof,
    );
    if !consistent {
        return unprocessable("consistency proof does not verify");
    }
    Ok(())
}

/// The checkpoint text with the log signatures that verified and the
/// witness's cosignatures; other signatures are dropped.
fn cosigned_note(
    note: &Note,
    verifier: &CheckpointVerifier,
    cosignatures: &[NoteSignature],
) -> Vec<u8> {
    let log_signatures: Vec<NoteSignature> = note
        .signatures
        .iter()
        .filter(|s| verifier.log_keys().iter().any(|k| k.matches(s)))
        .cloned()
        .collect();
    assert!(!log_signatures.is_empty());
    let mut out = note.text.clone().into_bytes();
    out.push(b'\n');
    out.extend_from_slice(&format_signatures(&log_signatures));
    out.extend_from_slice(&format_signatures(cosignatures));
    out
}

#[cfg(test)]
mod tests;
