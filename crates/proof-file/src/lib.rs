//! The portable Arbor proof file (`arbor-proof`, version 2) and entry receipt
//! file (`arbor-receipt`, version 2). Version 2 carries the statement's
//! `leaf_mode` and, in receipts, the nonce that opens the owner's committed
//! leaf.
//!
//! A proof file is everything an auditor needs to check one batch without
//! talking to the operator: the public [`AppendStatement`], the
//! zero-knowledge Jolt proof, the canonical policy bytes its `policy_id`
//! names, and an [`Anchor`] that ties `root_new` to a tree head the log
//! signed. The full specification is `docs/proof-format.md`.
//!
//! Both formats are JSON with hashes in lowercase hex and the Jolt proof in
//! standard base64. Readers reject unknown fields, unknown formats, and
//! unknown versions, and bound every size before allocating, because these
//! files come from untrusted parties.
//!
//! This crate encodes and decodes. It checks shapes and limits, and that a
//! proof's policy governs its anchored log ([`ProofFile::check_origin`]),
//! never signatures or proofs: `arbor-verify` checks the Jolt proof, and the
//! `arbor` CLI (`crates/cli`) checks anchors and chains.

#[cfg(feature = "disclosure")]
mod disclosure;
#[cfg(feature = "disclosure")]
pub use disclosure::{DisclosureFile, DISCLOSURE_FILE_FORMAT, DISCLOSURE_FILE_VERSION};

use arbor_core::{
    AppendProof, AppendStatement, EntryReceipt, Hash, InclusionProof, LeafMode, Nonce,
    PolicyStatement,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

/// `format` field of a proof file.
pub const PROOF_FILE_FORMAT: &str = "arbor-proof";
/// The proof file version this crate reads and writes.
pub const PROOF_FILE_VERSION: u32 = 2;
/// `format` field of a receipt file.
pub const RECEIPT_FILE_FORMAT: &str = "arbor-receipt";
/// The receipt file version this crate reads and writes.
pub const RECEIPT_FILE_VERSION: u32 = 2;

/// Largest proof or receipt file accepted, in bytes.
pub const FILE_BYTES_MAX: usize = 32 << 20;
/// Largest Jolt proof, in bytes. Matches `arbor_verify::PROOF_BYTES_MAX`.
pub const PROOF_BYTES_MAX: usize = 16 << 20;
/// Largest canonical policy encoding, in bytes. 256 P-256 keys and a full
/// schema take about 17 KiB.
pub const POLICY_BYTES_MAX: usize = 64 * 1024;
/// Largest anchor tree head (signed note or Trillian `LogRootV1`), in bytes.
/// Leaves room for 64 ML-DSA-44 cosignatures.
pub const ANCHOR_BYTES_MAX: usize = 1 << 20;
/// Longest log locator string, in bytes.
pub const LOG_LOCATOR_BYTES_MAX: usize = 1024;
/// Most hashes in a consistency proof: two per tree level.
pub const CONSISTENCY_HASHES_MAX: usize = 128;
/// Most hashes in an inclusion proof: one per tree level.
pub const INCLUSION_HASHES_MAX: usize = 64;
/// Largest entry carried in a receipt. Matches `arbor_log::LEAF_BYTES_MAX`.
pub const ENTRY_BYTES_MAX: usize = 64 * 1024;
/// First statement version whose policy must carry `transition_count`.
const TRANSITION_COUNT_STATEMENT_VERSION: u32 = 8;

/// Why a file does not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    #[error("file is {bytes} bytes, over the {max}-byte limit")]
    TooLarge { bytes: usize, max: usize },
    #[error("not valid JSON for this format: {0}")]
    Json(String),
    #[error("format is {found:?}, expected {expected:?}")]
    WrongFormat {
        expected: &'static str,
        found: String,
    },
    #[error("{format} version {found} is not supported (this build reads version {supported})")]
    UnsupportedVersion {
        format: &'static str,
        found: u32,
        supported: u32,
    },
    #[error("field {field} is not {expected}")]
    BadEncoding {
        field: &'static str,
        expected: &'static str,
    },
    #[error("field {field} has {found} items or bytes, over the limit of {max}")]
    OverLimit {
        field: &'static str,
        found: usize,
        max: usize,
    },
}

/// The origin of a `trillian://host:port/<log id>` locator
/// ([`arbor_policy::trillian_origin`]); `None` for any other locator.
pub fn trillian_locator_origin(locator: &str) -> Option<String> {
    let (_, id) = locator.strip_prefix("trillian://")?.rsplit_once('/')?;
    Some(arbor_policy::trillian_origin(id.parse().ok()?))
}

/// What ties a statement's `root_new` to a tree head the log committed to.
///
/// `consistency` proves that the tree of `statement.tree_size_new` leaves
/// with root `root_new` is a prefix of the anchored tree head. It is empty
/// when the head has exactly `tree_size_new` leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Anchor {
    /// A C2SP signed checkpoint note (tlog-tiles logs: Tessera, Sunlight,
    /// Static CT, Rekor v2), with any witness cosignatures on it.
    Checkpoint {
        /// Where the log is, such as `https://log.example/`. Informational.
        log: String,
        /// The signed note, exactly as the log (and witnesses) served it.
        note: String,
        consistency: Vec<Hash>,
    },
    /// A Trillian `LogRootV1` (TLS encoding). Trillian no longer signs log
    /// roots, so auditors check this one against the live log.
    TrillianLogRoot {
        /// `trillian://host:port/<log id>`. Informational.
        log: String,
        log_root: Vec<u8>,
        consistency: Vec<Hash>,
    },
}

impl Anchor {
    /// The log origin this anchor names: a checkpoint's first line, or
    /// `trillian/<log id>` from a Trillian locator
    /// ([`arbor_policy::trillian_origin`]). `None` when it names none.
    pub fn origin(&self) -> Option<String> {
        match self {
            Anchor::Checkpoint { note, .. } => {
                let origin = note.split('\n').next()?;
                arbor_policy::origin_valid(origin).then(|| origin.to_string())
            }
            Anchor::TrillianLogRoot { log, .. } => trillian_locator_origin(log),
        }
    }

    pub fn consistency(&self) -> &[Hash] {
        match self {
            Anchor::Checkpoint { consistency, .. }
            | Anchor::TrillianLogRoot { consistency, .. } => consistency,
        }
    }

    pub fn log(&self) -> &str {
        match self {
            Anchor::Checkpoint { log, .. } | Anchor::TrillianLogRoot { log, .. } => log,
        }
    }
}

/// One proven batch, as written to and read from an `arbor-proof` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofFile {
    pub statement: AppendStatement,
    /// SHA-256 of the verifier key (`arbor_verify::Verifier::key_id`) the
    /// prover used. Lets a verifier with the wrong key fail with a clear
    /// message; the proof is still checked against the verifier's own key.
    pub verifier_key_id: Hash,
    /// The Jolt proof, `jolt_sdk::serialize_verifier_object` encoding.
    pub proof_bytes: Vec<u8>,
    /// The canonical policy encoding (`arbor_policy::Policy::encode`) whose
    /// hash is `statement.policy.policy_id`. `None` when no policy was checked.
    pub policy_bytes: Option<Vec<u8>>,
    pub anchor: Option<Anchor>,
}

impl ProofFile {
    /// The policy this proof checked, from the bytes it carries, which must
    /// decode and hash to the statement's `policy_id`. `None` when the
    /// statement has no policy.
    pub fn policy(&self) -> Result<Option<arbor_policy::Policy>, String> {
        let Some(statement) = self.statement.policy else {
            return Ok(None);
        };
        let bytes = self
            .policy_bytes
            .as_deref()
            .ok_or("the proof carries no policy bytes")?;
        if arbor_policy::PolicyId::of_bytes(bytes).0 != statement.policy_id {
            return Err("the policy bytes are not the statement's policy_id".into());
        }
        let policy = arbor_policy::Policy::decode(bytes)
            .map_err(|e| format!("the policy bytes do not decode: {e:?}"))?;
        Ok(Some(policy))
    }

    /// Checks that the policy this proof checked governs the anchored log:
    /// its origin is the anchor's. Signed entries name the policy's origin,
    /// so without this an operator could replay another log's signed entries
    /// under a policy that names that log. Passes when the proof has no
    /// policy or no anchor; auditors then compare [`ProofFile::policy`]'s
    /// origin with the log they check the head against.
    pub fn check_origin(&self) -> Result<(), String> {
        let (Some(policy), Some(anchor)) = (self.policy()?, &self.anchor) else {
            return Ok(());
        };
        let log = anchor.origin().ok_or("the anchor names no log origin")?;
        if policy.origin != log {
            return Err(format!(
                "the policy governs log {:?}, but the anchor is log {log:?}",
                policy.origin
            ));
        }
        Ok(())
    }

    /// The bundle `arbor_verify::Verifier::verify_append` takes.
    pub fn append_proof(&self) -> AppendProof {
        AppendProof::new(self.statement, self.proof_bytes.clone())
    }

    /// Pretty-printed JSON, ending in a newline.
    pub fn to_json(&self) -> String {
        assert!(self.proof_bytes.len() <= PROOF_BYTES_MAX);
        let wire = ProofWire {
            format: PROOF_FILE_FORMAT.to_string(),
            version: PROOF_FILE_VERSION,
            statement: StatementWire::from(&self.statement),
            verifier_key_id: hex(&self.verifier_key_id),
            proof: BASE64.encode(&self.proof_bytes),
            policy: self.policy_bytes.as_deref().map(hex),
            anchor: self.anchor.as_ref().map(AnchorWire::from),
        };
        let mut json = serde_json::to_string_pretty(&wire).expect("serializable");
        json.push('\n');
        json
    }

    /// Parse untrusted bytes.
    pub fn from_json(bytes: &[u8]) -> Result<ProofFile, FormatError> {
        check_header(bytes, PROOF_FILE_FORMAT, PROOF_FILE_VERSION)?;
        let wire: ProofWire = parse(bytes)?;
        let proof_bytes = BASE64
            .decode(wire.proof.as_bytes())
            .map_err(|_| bad("proof", "standard base64"))?;
        limit("proof", proof_bytes.len(), PROOF_BYTES_MAX)?;
        let policy_bytes = match &wire.policy {
            Some(text) => {
                limit("policy", text.len() / 2, POLICY_BYTES_MAX)?;
                Some(unhex(text).ok_or_else(|| bad("policy", "hex"))?)
            }
            None => None,
        };
        let file = ProofFile {
            statement: wire.statement.parse()?,
            verifier_key_id: hash("verifier_key_id", &wire.verifier_key_id)?,
            proof_bytes,
            policy_bytes,
            anchor: wire.anchor.map(AnchorWire::parse).transpose()?,
        };
        assert_eq!(file.statement.version, wire.statement.version);
        Ok(file)
    }
}

/// An entry owner's receipt: their entry, its index, and the inclusion path
/// to `statement.root_new`. Check it against a verified proof file whose
/// statement is the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptFile {
    pub statement: AppendStatement,
    pub leaf_index: u64,
    pub inclusion: Vec<Hash>,
    /// The entry bytes. Only the owner receives a receipt.
    pub entry: Vec<u8>,
    /// Opens the committed leaf to `entry`; `None` when the statement's
    /// `leaf_mode` is plain (the log leaf is the entry itself).
    pub nonce: Option<Nonce>,
}

impl ReceiptFile {
    pub fn entry_receipt(&self) -> EntryReceipt {
        EntryReceipt {
            statement: self.statement,
            inclusion: InclusionProof {
                leaf_index: self.leaf_index,
                tree_size: self.statement.tree_size_new,
                hashes: self.inclusion.clone(),
            },
            nonce: self.nonce,
        }
    }

    pub fn to_json(&self) -> String {
        assert!(self.inclusion.len() <= INCLUSION_HASHES_MAX);
        assert!(self.entry.len() <= ENTRY_BYTES_MAX);
        let wire = ReceiptWire {
            format: RECEIPT_FILE_FORMAT.to_string(),
            version: RECEIPT_FILE_VERSION,
            statement: StatementWire::from(&self.statement),
            leaf_index: self.leaf_index,
            inclusion: self.inclusion.iter().map(|h| hex(h)).collect(),
            entry: hex(&self.entry),
            nonce: self.nonce.map(|nonce| hex(&nonce)),
        };
        let mut json = serde_json::to_string_pretty(&wire).expect("serializable");
        json.push('\n');
        json
    }

    pub fn from_json(bytes: &[u8]) -> Result<ReceiptFile, FormatError> {
        check_header(bytes, RECEIPT_FILE_FORMAT, RECEIPT_FILE_VERSION)?;
        let wire: ReceiptWire = parse(bytes)?;
        limit("entry", wire.entry.len() / 2, ENTRY_BYTES_MAX)?;
        Ok(ReceiptFile {
            statement: wire.statement.parse()?,
            leaf_index: wire.leaf_index,
            inclusion: hashes("inclusion", &wire.inclusion, INCLUSION_HASHES_MAX)?,
            entry: unhex(&wire.entry).ok_or_else(|| bad("entry", "hex"))?,
            nonce: wire
                .nonce
                .as_deref()
                .map(|n| hash("nonce", n))
                .transpose()?,
        })
    }
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

/// Decode hex (either case). `None` for odd length or a non-hex digit.
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks(2) {
        out.push(digit(pair[0])? << 4 | digit(pair[1])?);
    }
    Some(out)
}

/// Decode a 32-byte hash from 64 hex digits.
pub fn unhex_hash(text: &str) -> Option<Hash> {
    if text.len() != 64 {
        return None;
    }
    unhex(text)?.try_into().ok()
}

// ---------------------------------------------------------------------------
// Wire structs: the JSON shapes. Kept private so the public types can use
// domain types (Hash, AppendStatement) while the JSON uses hex strings.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct Header {
    format: String,
    version: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofWire {
    format: String,
    version: u32,
    statement: StatementWire,
    verifier_key_id: String,
    proof: String,
    policy: Option<String>,
    anchor: Option<AnchorWire>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptWire {
    format: String,
    version: u32,
    statement: StatementWire,
    leaf_index: u64,
    inclusion: Vec<String>,
    entry: String,
    nonce: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatementWire {
    version: u32,
    tree_size_old: u64,
    tree_size_new: u64,
    root_old: String,
    root_new: String,
    leaf_mode: LeafMode,
    policy: Option<PolicyWire>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyWire {
    policy_id: String,
    state_before: String,
    state_after: String,
    window_not_before: u64,
    window_not_after: u64,
    entry_count: u32,
    /// Absent before statement v5; a v4 file still parses and the verifier
    /// rejects its version precisely.
    #[serde(default)]
    manifest_count: u32,
    /// Required from statement v8 on: `parse` refuses a v8 file without it,
    /// so a proof can never hide governance leaves behind a default of 0.
    /// Absent before v8, where it reads as 0 for display only; the verifier
    /// rejects such a file's version.
    #[serde(default)]
    transition_count: Option<u32>,
    /// Absent before statement v6 (then the same as `policy_id`), as are the
    /// three fields below; the verifier rejects such a file's version.
    #[serde(default)]
    policy_id_after: Option<String>,
    #[serde(default)]
    transition_index: Option<u32>,
    #[serde(default)]
    pending_policy_id: Option<String>,
    #[serde(default)]
    pending_effective_time: u64,
    /// Absent before statement v4; a v3 file still parses and the verifier
    /// rejects its version precisely.
    #[serde(default)]
    entries_pending: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum AnchorWire {
    Checkpoint {
        log: String,
        note: String,
        consistency: Vec<String>,
    },
    TrillianLogRoot {
        log: String,
        log_root: String,
        consistency: Vec<String>,
    },
}

impl From<&AppendStatement> for StatementWire {
    fn from(statement: &AppendStatement) -> StatementWire {
        StatementWire {
            version: statement.version,
            tree_size_old: statement.tree_size_old,
            tree_size_new: statement.tree_size_new,
            root_old: hex(&statement.root_old),
            root_new: hex(&statement.root_new),
            leaf_mode: statement.leaf_mode,
            policy: statement.policy.map(|policy| PolicyWire {
                policy_id: hex(&policy.policy_id),
                state_before: hex(&policy.state_before),
                state_after: hex(&policy.state_after),
                window_not_before: policy.window_not_before,
                window_not_after: policy.window_not_after,
                entry_count: policy.entry_count,
                manifest_count: policy.manifest_count,
                transition_count: Some(policy.transition_count),
                policy_id_after: Some(hex(&policy.policy_id_after)),
                transition_index: policy.transition_index,
                pending_policy_id: policy.pending_policy_id.map(|id| hex(&id)),
                pending_effective_time: policy.pending_effective_time,
                entries_pending: policy.entries_pending,
            }),
        }
    }
}

impl StatementWire {
    /// Shapes only. Version and size checks that decide acceptance belong to
    /// the verifier, so an old or odd statement still parses and gets a
    /// precise rejection there.
    fn parse(&self) -> Result<AppendStatement, FormatError> {
        let policy = match &self.policy {
            Some(policy) => Some(PolicyStatement {
                policy_id: hash("statement.policy.policy_id", &policy.policy_id)?,
                state_before: hash("statement.policy.state_before", &policy.state_before)?,
                state_after: hash("statement.policy.state_after", &policy.state_after)?,
                window_not_before: policy.window_not_before,
                window_not_after: policy.window_not_after,
                entry_count: policy.entry_count,
                manifest_count: policy.manifest_count,
                transition_count: match policy.transition_count {
                    Some(count) => count,
                    None if self.version < TRANSITION_COUNT_STATEMENT_VERSION => 0,
                    None => {
                        return Err(bad(
                            "statement.policy.transition_count",
                            "present (required from statement version 8)",
                        ))
                    }
                },
                policy_id_after: match &policy.policy_id_after {
                    Some(id) => hash("statement.policy.policy_id_after", id)?,
                    None => hash("statement.policy.policy_id", &policy.policy_id)?,
                },
                transition_index: policy.transition_index,
                pending_policy_id: match &policy.pending_policy_id {
                    Some(id) => Some(hash("statement.policy.pending_policy_id", id)?),
                    None => None,
                },
                pending_effective_time: policy.pending_effective_time,
                entries_pending: policy.entries_pending,
            }),
            None => None,
        };
        Ok(AppendStatement {
            version: self.version,
            root_old: hash("statement.root_old", &self.root_old)?,
            root_new: hash("statement.root_new", &self.root_new)?,
            tree_size_old: self.tree_size_old,
            tree_size_new: self.tree_size_new,
            leaf_mode: self.leaf_mode,
            policy,
        })
    }
}

impl From<&Anchor> for AnchorWire {
    fn from(anchor: &Anchor) -> AnchorWire {
        let hexes = |hashes: &[Hash]| hashes.iter().map(|h| hex(h)).collect();
        match anchor {
            Anchor::Checkpoint {
                log,
                note,
                consistency,
            } => AnchorWire::Checkpoint {
                log: log.clone(),
                note: note.clone(),
                consistency: hexes(consistency),
            },
            Anchor::TrillianLogRoot {
                log,
                log_root,
                consistency,
            } => AnchorWire::TrillianLogRoot {
                log: log.clone(),
                log_root: hex(log_root),
                consistency: hexes(consistency),
            },
        }
    }
}

impl AnchorWire {
    fn parse(self) -> Result<Anchor, FormatError> {
        match self {
            AnchorWire::Checkpoint {
                log,
                note,
                consistency,
            } => {
                limit("anchor.log", log.len(), LOG_LOCATOR_BYTES_MAX)?;
                limit("anchor.note", note.len(), ANCHOR_BYTES_MAX)?;
                Ok(Anchor::Checkpoint {
                    log,
                    note,
                    consistency: hashes(
                        "anchor.consistency",
                        &consistency,
                        CONSISTENCY_HASHES_MAX,
                    )?,
                })
            }
            AnchorWire::TrillianLogRoot {
                log,
                log_root,
                consistency,
            } => {
                limit("anchor.log", log.len(), LOG_LOCATOR_BYTES_MAX)?;
                limit("anchor.log_root", log_root.len() / 2, ANCHOR_BYTES_MAX)?;
                Ok(Anchor::TrillianLogRoot {
                    log,
                    log_root: unhex(&log_root).ok_or_else(|| bad("anchor.log_root", "hex"))?,
                    consistency: hashes(
                        "anchor.consistency",
                        &consistency,
                        CONSISTENCY_HASHES_MAX,
                    )?,
                })
            }
        }
    }
}

fn check_header(bytes: &[u8], format: &'static str, version: u32) -> Result<(), FormatError> {
    if bytes.len() > FILE_BYTES_MAX {
        return Err(FormatError::TooLarge {
            bytes: bytes.len(),
            max: FILE_BYTES_MAX,
        });
    }
    let header: Header = parse(bytes)?;
    if header.format != format {
        return Err(FormatError::WrongFormat {
            expected: format,
            found: header.format,
        });
    }
    if header.version != version {
        return Err(FormatError::UnsupportedVersion {
            format,
            found: header.version,
            supported: version,
        });
    }
    Ok(())
}

fn parse<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, FormatError> {
    serde_json::from_slice(bytes).map_err(|error| FormatError::Json(error.to_string()))
}

fn bad(field: &'static str, expected: &'static str) -> FormatError {
    FormatError::BadEncoding { field, expected }
}

fn limit(field: &'static str, found: usize, max: usize) -> Result<(), FormatError> {
    if found > max {
        return Err(FormatError::OverLimit { field, found, max });
    }
    Ok(())
}

fn hash(field: &'static str, text: &str) -> Result<Hash, FormatError> {
    unhex_hash(text).ok_or_else(|| bad(field, "64 hex digits"))
}

fn hashes(field: &'static str, texts: &[String], max: usize) -> Result<Vec<Hash>, FormatError> {
    limit(field, texts.len(), max)?;
    let mut out = Vec::with_capacity(texts.len());
    for text in texts {
        out.push(hash(field, text)?);
    }
    assert_eq!(out.len(), texts.len());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ProofFile {
        ProofFile {
            statement: AppendStatement {
                version: 3,
                root_old: [1; 32],
                root_new: [2; 32],
                tree_size_old: 3,
                tree_size_new: 5,
                leaf_mode: LeafMode::Committed,
                policy: Some(PolicyStatement {
                    policy_id: [3; 32],
                    state_before: [4; 32],
                    state_after: [5; 32],
                    window_not_before: 10,
                    window_not_after: 20,
                    entry_count: 2,
                    manifest_count: 0,
                    transition_count: 0,
                    policy_id_after: [3; 32],
                    transition_index: None,
                    pending_policy_id: None,
                    pending_effective_time: 0,
                    entries_pending: 1,
                }),
            },
            verifier_key_id: [6; 32],
            proof_bytes: vec![7, 8, 9],
            policy_bytes: Some(b"arbor/p1\x00".to_vec()),
            anchor: Some(Anchor::Checkpoint {
                log: "http://localhost:2025/".into(),
                note: "example.com/log\n5\nAAAA\n\n\u{2014} example.com/log abcd\n".into(),
                consistency: vec![[9; 32]],
            }),
        }
    }

    #[test]
    fn round_trips() {
        let mut trillian = sample();
        trillian.anchor = Some(Anchor::TrillianLogRoot {
            log: "trillian://localhost:8090/42".into(),
            log_root: vec![0, 1, 2],
            consistency: vec![],
        });
        trillian.statement.policy = None;
        trillian.policy_bytes = None;
        for file in [sample(), trillian] {
            let json = file.to_json();
            assert_eq!(ProofFile::from_json(json.as_bytes()).unwrap(), file);
        }
        let receipt = ReceiptFile {
            statement: sample().statement,
            leaf_index: 4,
            inclusion: vec![[1; 32], [2; 32]],
            entry: b"entry".to_vec(),
            nonce: Some([7; 32]),
        };
        let json = receipt.to_json();
        assert!(json.contains("\"leaf_mode\": \"committed\""), "{json}");
        assert_eq!(ReceiptFile::from_json(json.as_bytes()).unwrap(), receipt);
        assert_eq!(receipt.entry_receipt().inclusion.tree_size, 5);
        assert_eq!(receipt.entry_receipt().nonce, Some([7; 32]));
    }

    #[test]
    fn the_policy_must_govern_the_anchored_log() {
        // F3. Catches a verifier that trusts the policy's origin without
        // comparing it with the log the proof is anchored to: an operator of
        // log B running a policy that names log A could replay A's signed
        // entries into B.
        let with_policy = |origin: &str, anchor: Anchor| {
            let bytes = arbor_policy::Policy::new(origin).encode();
            let mut file = sample();
            let policy = file.statement.policy.as_mut().unwrap();
            policy.policy_id = arbor_policy::PolicyId::of_bytes(&bytes).0;
            file.policy_bytes = Some(bytes);
            file.anchor = Some(anchor);
            file
        };
        let checkpoint = sample().anchor.unwrap();
        let trillian = Anchor::TrillianLogRoot {
            log: "trillian://localhost:8090/42".into(),
            log_root: vec![],
            consistency: vec![],
        };
        assert_eq!(checkpoint.origin().as_deref(), Some("example.com/log"));
        assert_eq!(trillian.origin().as_deref(), Some("trillian/42"));
        assert_eq!(
            with_policy("example.com/log", checkpoint.clone()).check_origin(),
            Ok(())
        );
        assert_eq!(
            with_policy("trillian/42", trillian.clone()).check_origin(),
            Ok(())
        );
        for (origin, anchor) in [
            ("example.com/other", checkpoint.clone()),
            ("example.com/log/", checkpoint.clone()),
            ("trillian/43", trillian.clone()),
            ("example.com/log", trillian),
        ] {
            let file = with_policy(origin, anchor);
            assert!(file.check_origin().is_err(), "{origin}");
        }
        // Bytes that are not the statement's policy prove nothing.
        let mut swapped = with_policy("example.com/log", checkpoint);
        swapped.statement.policy.as_mut().unwrap().policy_id = [3; 32];
        assert!(swapped.check_origin().is_err());
        swapped.policy_bytes = None;
        assert!(swapped.check_origin().is_err());
    }

    #[test]
    fn a_current_statement_without_transition_count_is_rejected() {
        // Catches a wire default of 0 in the current version: a proof file
        // could then hide its governance leaves behind a missing field.
        let mut file = sample();
        file.statement.version = arbor_core::APPEND_STATEMENT_VERSION;
        file.statement.policy.as_mut().unwrap().transition_count = 1;
        assert_eq!(
            ProofFile::from_json(file.to_json().as_bytes()),
            Ok(file.clone())
        );
        let receipt = ReceiptFile {
            statement: file.statement,
            leaf_index: 4,
            inclusion: vec![[1; 32]],
            entry: b"entry".to_vec(),
            nonce: Some([7; 32]),
        };
        let stripped = |json: String| {
            let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
            let policy = value["statement"]["policy"].as_object_mut().unwrap();
            assert_eq!(policy.remove("transition_count"), Some(1.into()));
            value
        };
        let missing = bad(
            "statement.policy.transition_count",
            "present (required from statement version 8)",
        );
        let mut value = stripped(file.to_json());
        assert_eq!(
            ProofFile::from_json(value.to_string().as_bytes()),
            Err(missing.clone())
        );
        assert_eq!(
            ReceiptFile::from_json(stripped(receipt.to_json()).to_string().as_bytes()),
            Err(missing.clone())
        );
        // Null is not a count either.
        value["statement"]["policy"]["transition_count"] = serde_json::Value::Null;
        assert_eq!(
            ProofFile::from_json(value.to_string().as_bytes()),
            Err(missing.clone())
        );
        // A version 7 file predates the field: it parses with 0 for display,
        // and the verifier rejects its version.
        value["statement"]["version"] = 7.into();
        let old = ProofFile::from_json(value.to_string().as_bytes()).unwrap();
        assert_eq!(old.statement.policy.unwrap().transition_count, 0);
        assert_eq!(old.statement.version, 7);
    }

    #[test]
    fn json_uses_hex_and_base64() {
        let json = sample().to_json();
        assert!(json.contains("\"format\": \"arbor-proof\""), "{json}");
        assert!(json.contains("\"version\": 2"), "{json}");
        assert!(json.contains(&"02".repeat(32)), "{json}");
        assert!(json.contains("\"proof\": \"BwgJ\""), "{json}");
        assert!(json.contains("\"kind\": \"checkpoint\""), "{json}");
    }

    #[test]
    fn rejects_other_formats_versions_and_unknown_fields() {
        let mut value: serde_json::Value = serde_json::from_str(&sample().to_json()).unwrap();
        value["version"] = 1.into();
        assert_eq!(
            ProofFile::from_json(value.to_string().as_bytes()),
            Err(FormatError::UnsupportedVersion {
                format: PROOF_FILE_FORMAT,
                found: 1,
                supported: 2
            })
        );
        value["version"] = 2.into();
        value["format"] = "arbor-receipt".into();
        assert!(matches!(
            ProofFile::from_json(value.to_string().as_bytes()),
            Err(FormatError::WrongFormat { .. })
        ));
        value["format"] = "arbor-proof".into();
        value["leaves"] = serde_json::json!(["00"]);
        assert!(matches!(
            ProofFile::from_json(value.to_string().as_bytes()),
            Err(FormatError::Json(_))
        ));
        let mut value: serde_json::Value = serde_json::from_str(&sample().to_json()).unwrap();
        value["anchor"]["extra"] = 1.into();
        assert!(matches!(
            ProofFile::from_json(value.to_string().as_bytes()),
            Err(FormatError::Json(_))
        ));
    }

    #[test]
    fn rejects_bad_encodings_and_oversized_fields() {
        let base: serde_json::Value = serde_json::from_str(&sample().to_json()).unwrap();
        let cases: [(&str, serde_json::Value); 5] = [
            ("/statement/root_new", "02".repeat(31).into()),
            ("/statement/root_old", "zz".repeat(32).into()),
            ("/proof", "not base64!".into()),
            ("/policy", "abc".into()),
            (
                "/anchor/consistency",
                serde_json::json!(vec!["00".repeat(32); 129]),
            ),
        ];
        for (pointer, replacement) in cases {
            let mut value = base.clone();
            *value.pointer_mut(pointer).unwrap() = replacement;
            let result = ProofFile::from_json(value.to_string().as_bytes());
            assert!(
                matches!(
                    result,
                    Err(FormatError::BadEncoding { .. } | FormatError::OverLimit { .. })
                ),
                "{pointer}: {result:?}"
            );
        }
        let huge = vec![b' '; FILE_BYTES_MAX + 1];
        assert!(matches!(
            ProofFile::from_json(&huge),
            Err(FormatError::TooLarge { .. })
        ));
    }

    #[test]
    fn hex_round_trips_and_rejects_garbage() {
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(unhex(&hex(&bytes)).unwrap(), bytes);
        assert_eq!(unhex("ABcd"), Some(vec![0xab, 0xcd]));
        assert_eq!(unhex("abc"), None);
        assert_eq!(unhex("g0"), None);
        assert_eq!(unhex_hash(&"ab".repeat(32)), Some([0xab; 32]));
        assert_eq!(unhex_hash(&"ab".repeat(33)), None);
    }
}
