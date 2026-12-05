//! The portable disclosure file (`arbor-disclosure`, version 1): one
//! zero-knowledge disclosure proof and the public statement it proves.
//!
//! A disclosure answers one question about a private log (a balance, or
//! totals over a range) and reveals the answer and nothing else. The file is
//! meaningful only together with the append proof files of the chain it
//! links to; `arbor verify-disclosure` checks both. Specified in
//! `docs/proof-format.md`.

use arbor_core::Hash;
use arbor_disclosure::DisclosureStatement;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::{bad, check_header, hash, hex, limit, parse, FormatError, PROOF_BYTES_MAX};

/// `format` field of a disclosure file.
pub const DISCLOSURE_FILE_FORMAT: &str = "arbor-disclosure";
/// The disclosure file version this crate reads and writes.
pub const DISCLOSURE_FILE_VERSION: u32 = 1;

/// One disclosure proof, as written to and read from an `arbor-disclosure` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisclosureFile {
    /// The public statement, in `arbor-disclosure`'s own serde encoding
    /// (hashes as arrays of 32 numbers). Carried as-is so the statement the
    /// proof was checked against is exactly the one the guest committed.
    pub statement: DisclosureStatement,
    /// SHA-256 of the disclosure verifier key
    /// (`arbor_verify::DisclosureVerifier::key_id`) the prover used.
    pub disclosure_key_id: Hash,
    /// SHA-256 of the append verifier key of the chain the claim is about.
    /// The disclosure links only to append proofs made under this key.
    pub append_key_id: Hash,
    /// The Jolt proof, `jolt_sdk::serialize_verifier_object` encoding.
    pub proof_bytes: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DisclosureWire {
    format: String,
    version: u32,
    statement: DisclosureStatement,
    disclosure_key_id: String,
    append_key_id: String,
    proof: String,
}

impl DisclosureFile {
    /// Pretty-printed JSON, ending in a newline.
    pub fn to_json(&self) -> String {
        assert!(self.proof_bytes.len() <= PROOF_BYTES_MAX);
        assert!(!self.proof_bytes.is_empty());
        let wire = DisclosureWire {
            format: DISCLOSURE_FILE_FORMAT.to_string(),
            version: DISCLOSURE_FILE_VERSION,
            statement: self.statement.clone(),
            disclosure_key_id: hex(&self.disclosure_key_id),
            append_key_id: hex(&self.append_key_id),
            proof: BASE64.encode(&self.proof_bytes),
        };
        let mut json = serde_json::to_string_pretty(&wire).expect("serializable");
        json.push('\n');
        json
    }

    /// Parse untrusted bytes. The statement's own version is left to the
    /// verifier, which rejects it precisely.
    pub fn from_json(bytes: &[u8]) -> Result<DisclosureFile, FormatError> {
        check_header(bytes, DISCLOSURE_FILE_FORMAT, DISCLOSURE_FILE_VERSION)?;
        let wire: DisclosureWire = parse(bytes)?;
        limit("proof", wire.proof.len() / 4 * 3, PROOF_BYTES_MAX)?;
        let proof_bytes = BASE64
            .decode(wire.proof.as_bytes())
            .map_err(|_| bad("proof", "standard base64"))?;
        limit("proof", proof_bytes.len(), PROOF_BYTES_MAX)?;
        let file = DisclosureFile {
            statement: wire.statement,
            disclosure_key_id: hash("disclosure_key_id", &wire.disclosure_key_id)?,
            append_key_id: hash("append_key_id", &wire.append_key_id)?,
            proof_bytes,
        };
        assert!(file.proof_bytes.len() <= PROOF_BYTES_MAX);
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbor_core::LeafMode;
    use arbor_disclosure::{
        BalanceBound, BalanceClaim, Claim, FieldMatch, Filter, RangeClaim, Totals,
    };

    fn balance() -> DisclosureFile {
        DisclosureFile {
            statement: DisclosureStatement {
                version: arbor_disclosure::DISCLOSURE_STATEMENT_VERSION,
                query_policy_id: [5; 32],
                claim: Claim::Balance(BalanceClaim {
                    state: [4; 32],
                    account: 1001,
                    bound: BalanceBound::AtLeast(0),
                }),
            },
            disclosure_key_id: [1; 32],
            append_key_id: [2; 32],
            proof_bytes: vec![7, 8, 9],
        }
    }

    fn range() -> DisclosureFile {
        let mut file = balance();
        file.statement.claim = Claim::Range(RangeClaim {
            root_old: [1; 32],
            root_new: [2; 32],
            tree_size_old: 0,
            tree_size_new: 4,
            leaf_mode: LeafMode::Committed,
            filter: Filter {
                field: Some(FieldMatch {
                    tag: 1,
                    value: b"Payroll".to_vec(),
                }),
                ..Filter::ANY
            },
            totals: Totals {
                entries_matched: 2,
                entries_unreadable: 0,
                leaves_manifest: 0,
                debits: 820_000,
                credits: 820_000,
            },
        });
        file
    }

    #[test]
    fn round_trips() {
        for file in [balance(), range()] {
            let json = file.to_json();
            assert_eq!(DisclosureFile::from_json(json.as_bytes()), Ok(file));
            assert!(json.contains("\"format\": \"arbor-disclosure\""));
        }
    }

    #[test]
    fn rejects_other_formats_versions_and_fields() {
        let json = balance().to_json();
        let other = json.replace("arbor-disclosure", "arbor-proof");
        assert!(matches!(
            DisclosureFile::from_json(other.as_bytes()),
            Err(FormatError::WrongFormat { .. })
        ));
        let newer = json.replace(
            "\"version\": 1,\n  \"statement\"",
            "\"version\": 2,\n  \"statement\"",
        );
        assert!(matches!(
            DisclosureFile::from_json(newer.as_bytes()),
            Err(FormatError::UnsupportedVersion { found: 2, .. })
        ));
        let extra = json.replacen('{', "{\n  \"extra\": 1,", 1);
        assert!(matches!(
            DisclosureFile::from_json(extra.as_bytes()),
            Err(FormatError::Json(_))
        ));
        let key = json.replace(&hex(&[1; 32]), "zz");
        assert!(matches!(
            DisclosureFile::from_json(key.as_bytes()),
            Err(FormatError::BadEncoding { .. })
        ));
    }
}
