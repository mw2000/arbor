//! Witnesses: cosigned checkpoints fetched from `arbor-witness` monitoring
//! endpoints (`--witness-url`), and `arbor-attestation/v1` notes
//! (`--require-attestation`).
//!
//! Fetching is in [`fetch`]; everything else is pure so tests can drive it.

use arbor_core::Hash;
use arbor_proof_file::hex;
use arbor_tiles::note::KeyAlgorithm;
use arbor_tiles::{CheckpointVerifier, Note, VerifierKey};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::check::{CheckError, CosignerReport, TreeHead};

/// Most `--witness-url` values.
pub const WITNESS_URLS_MAX: usize = 16;
/// Largest note fetched from a witness, in bytes (64 ML-DSA cosignatures fit).
pub const WITNESS_NOTE_BYTES_MAX: usize = 1 << 20;
/// First line of an attestation note.
pub const ATTESTATION_HEADER: &str = "arbor-attestation/v1";
/// Lines in an attestation's text: the header and eleven fields.
const ATTESTATION_LINES: usize = 12;

/// The path below a witness prefix where it serves a log's latest cosigned
/// checkpoint (`checkpoint`) or attestation (`attestation`).
pub fn monitor_path(origin: &str, resource: &str) -> String {
    let digest = Sha256::digest(origin.as_bytes());
    format!("{}/{resource}", hex(&digest))
}

/// What one witness URL showed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WitnessCheckpointReport {
    pub url: String,
    pub size: Option<u64>,
    pub cosigners: Vec<CosignerReport>,
    /// Whether these cosigners vouch for a tree head that contains the head.
    pub counted: bool,
    /// Why not, when not counted.
    pub reason: Option<String>,
}

/// Verify a witness's cosigned checkpoint note with the log key and every
/// trusted witness key. Returns its tree head and verified cosigners.
pub fn witness_note_head(
    note: &[u8],
    verifier: &CheckpointVerifier,
) -> Result<(TreeHead, Vec<CosignerReport>), String> {
    let verified = verifier.verify(note, None).map_err(|e| e.to_string())?;
    let cosigners = verified
        .cosignatures
        .iter()
        .map(|c| CosignerReport {
            name: c.name.clone(),
            key_id: format!("{:08x}", c.key_id),
            timestamp: c.timestamp,
        })
        .collect();
    let head = TreeHead {
        size: verified.size(),
        root: *verified.root_hash(),
    };
    Ok((head, cosigners))
}

/// How a tree head another party vouched for relates to the audited head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Extends {
    /// It contains the head (equal, or consistent and larger).
    Yes,
    /// It is smaller: the party has not seen the head yet.
    Behind,
    /// It is larger, and nothing here can check its consistency.
    Unknown(String),
}

/// A parsed, signature-verified attestation note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    pub signer: String,
    pub witness: String,
    pub origin: String,
    pub time: u64,
    pub old: TreeHead,
    pub new: TreeHead,
    pub attested_since: u64,
    pub policy_id: Hash,
    pub state_before: Hash,
    pub state_after: Hash,
    pub window: [u64; 2],
    pub verifier_key_id: Hash,
    pub proofs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AttestationReport {
    pub url: String,
    pub signer: String,
    pub witness: String,
    pub size: u64,
    pub root: String,
    pub attested_since: u64,
    pub policy_id: String,
    pub time: u64,
}

/// Verify the note's signature by one of `keys` and parse its text.
pub fn parse_attestation(note: &[u8], keys: &[VerifierKey]) -> Result<Attestation, CheckError> {
    let invalid = |why: &str| CheckError::AttestationInvalid(why.to_string());
    let parsed = Note::parse(note).map_err(|e| CheckError::AttestationInvalid(e.to_string()))?;
    let mut signer = None;
    for signature in &parsed.signatures {
        let Some(key) = keys.iter().find(|k| k.matches(signature)) else {
            continue;
        };
        let KeyAlgorithm::Ed25519(public) = &key.algorithm else {
            return Err(invalid("attestation keys are Ed25519 (type 0x01) keys"));
        };
        let sig = ed25519_dalek::Signature::from_slice(&signature.signature)
            .map_err(|_| invalid("malformed signature"))?;
        public
            .verify_strict(parsed.text.as_bytes(), &sig)
            .map_err(|_| invalid(&format!("signature by {} does not verify", key.name)))?;
        signer = Some(key.name.clone());
        break;
    }
    let signer = signer.ok_or_else(|| invalid("no trusted attestation key signed it"))?;
    let lines: Vec<&str> = parsed
        .text
        .strip_suffix('\n')
        .unwrap_or(&parsed.text)
        .split('\n')
        .take(ATTESTATION_LINES + 1)
        .collect();
    if lines.len() != ATTESTATION_LINES || lines[0] != ATTESTATION_HEADER {
        return Err(invalid("not an arbor-attestation/v1 note"));
    }
    let field = |index: usize, name: &str| -> Result<Vec<&str>, CheckError> {
        let rest = lines[index]
            .strip_prefix(name)
            .and_then(|r| r.strip_prefix(' '))
            .ok_or_else(|| invalid(&format!("line {} is not `{name}`", index + 1)))?;
        Ok(rest.split(' ').collect())
    };
    let number = |text: &str| text.parse::<u64>().map_err(|_| invalid("bad number"));
    let b64_hash = |text: &str| -> Result<Hash, CheckError> {
        BASE64
            .decode(text)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| invalid("bad base64 hash"))
    };
    let hex_hash =
        |text: &str| arbor_proof_file::unhex_hash(text).ok_or_else(|| invalid("bad hex hash"));
    let one = |parts: Vec<&str>| -> Result<String, CheckError> {
        match parts[..] {
            [only] => Ok(only.to_string()),
            _ => Err(invalid("expected one value")),
        }
    };
    let pair = |parts: Vec<&str>| -> Result<(String, String), CheckError> {
        match parts[..] {
            [a, b] => Ok((a.to_string(), b.to_string())),
            _ => Err(invalid("expected two values")),
        }
    };
    let (old_size, old_root) = pair(field(4, "old")?)?;
    let (new_size, new_root) = pair(field(5, "new")?)?;
    let (state_before, state_after) = pair(field(8, "state")?)?;
    let (window_start, window_end) = pair(field(9, "window")?)?;
    Ok(Attestation {
        signer,
        witness: one(field(1, "witness")?)?,
        origin: one(field(2, "origin")?)?,
        time: number(&one(field(3, "time")?)?)?,
        old: TreeHead {
            size: number(&old_size)?,
            root: b64_hash(&old_root)?,
        },
        new: TreeHead {
            size: number(&new_size)?,
            root: b64_hash(&new_root)?,
        },
        attested_since: number(&one(field(6, "attested-since")?)?)?,
        policy_id: hex_hash(&one(field(7, "policy")?)?)?,
        state_before: b64_hash(&state_before)?,
        state_after: b64_hash(&state_after)?,
        window: [number(&window_start)?, number(&window_end)?],
        verifier_key_id: hex_hash(&one(field(10, "verifier")?)?)?,
        proofs: number(&one(field(11, "proofs")?)?)?,
    })
}

/// What the audited chain established, for matching an attestation.
pub struct AttestationExpect<'a> {
    pub origin: &'a str,
    pub policy_id: Option<Hash>,
    pub verifier_key_id: Hash,
    /// The tree size the audit started from.
    pub start_size: u64,
    pub head: TreeHead,
    pub head_state: Option<Hash>,
}

/// The attestation is for this log, policy, and program, covers every leaf
/// from the audit's start, and ends at the head or a tree that contains it
/// (`extends`, which the caller checked).
pub fn check_attestation(
    attestation: &Attestation,
    expect: &AttestationExpect<'_>,
    extends: &Extends,
) -> Result<(), CheckError> {
    let mismatch = |why: String| Err(CheckError::AttestationMismatch(why));
    if attestation.origin != expect.origin {
        return mismatch(format!("it is for log {}", attestation.origin));
    }
    if Some(attestation.policy_id) != expect.policy_id {
        return mismatch(format!("it attests policy {}", hex(&attestation.policy_id)));
    }
    if attestation.verifier_key_id != expect.verifier_key_id {
        return mismatch(format!(
            "it was checked with verifier key {}",
            hex(&attestation.verifier_key_id)
        ));
    }
    if attestation.attested_since > expect.start_size {
        return mismatch(format!(
            "it covers leaves from {} only, after the audit's start {}",
            attestation.attested_since, expect.start_size
        ));
    }
    match extends {
        Extends::Yes => {}
        Extends::Behind => {
            return Err(CheckError::AttestationMissing(format!(
                "the latest attestation ends at size {}, before the head {}",
                attestation.new.size, expect.head.size
            )))
        }
        Extends::Unknown(why) => return Err(CheckError::AttestationMissing(why.clone())),
    }
    if attestation.new.size == expect.head.size
        && expect
            .head_state
            .is_some_and(|s| s != attestation.state_after)
    {
        return mismatch("its policy state differs from the chain's".into());
    }
    Ok(())
}

pub fn attestation_report(url: &str, attestation: &Attestation) -> AttestationReport {
    AttestationReport {
        url: url.to_string(),
        signer: attestation.signer.clone(),
        witness: attestation.witness.clone(),
        size: attestation.new.size,
        root: hex(&attestation.new.root),
        attested_since: attestation.attested_since,
        policy_id: hex(&attestation.policy_id),
        time: attestation.time,
    }
}

/// GET a monitoring resource from a witness. `Ok(None)` for 404.
pub async fn fetch(url: &str, path: &str) -> Result<Option<Vec<u8>>, String> {
    use arbor_tiles::Fetcher as _;
    let fetcher = arbor_tiles::HttpFetcher::new(url).map_err(|e| e.to_string())?;
    match fetcher.fetch(path, WITNESS_NOTE_BYTES_MAX).await {
        Ok(bytes) => Ok(Some(bytes)),
        Err(arbor_tiles::FetchError::NotFound(_)) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbor_tiles::testing::{cosign, sign_checkpoint, signing_key};
    use ed25519_dalek::Signer as _;

    const ORIGIN: &str = "example.com/bank";
    const ATTESTER: &str = "witness.example/w1/arbor-attestation";

    fn attestation_note(new_size: u64, since: u64, policy: Hash, seed: u8) -> Vec<u8> {
        let text = format!(
            "{ATTESTATION_HEADER}\nwitness witness.example/w1\norigin {ORIGIN}\ntime 100\n\
             old 0 {}\nnew {new_size} {}\nattested-since {since}\npolicy {}\nstate {} {}\n\
             window 1 2\nverifier {}\nproofs 2\n",
            BASE64.encode([0u8; 32]),
            BASE64.encode([5u8; 32]),
            hex(&policy),
            BASE64.encode([1u8; 32]),
            BASE64.encode([2u8; 32]),
            hex(&[7u8; 32]),
        );
        let signer = signing_key(seed);
        let key = VerifierKey::ed25519(ATTESTER, signer.verifying_key().to_bytes()).unwrap();
        let mut body = key.key_id.to_be_bytes().to_vec();
        body.extend_from_slice(&signer.sign(text.as_bytes()).to_bytes());
        format!("{text}\n\u{2014} {ATTESTER} {}\n", BASE64.encode(body)).into_bytes()
    }

    fn key() -> VerifierKey {
        VerifierKey::ed25519(ATTESTER, signing_key(4).verifying_key().to_bytes()).unwrap()
    }

    fn expect() -> AttestationExpect<'static> {
        AttestationExpect {
            origin: ORIGIN,
            policy_id: Some([3; 32]),
            verifier_key_id: [7; 32],
            start_size: 0,
            head: TreeHead {
                size: 4,
                root: [5; 32],
            },
            head_state: Some([2; 32]),
        }
    }

    #[test]
    fn attestation_parses_verifies_and_matches() {
        let attestation = parse_attestation(&attestation_note(4, 0, [3; 32], 4), &[key()]).unwrap();
        assert_eq!(attestation.new.size, 4);
        assert_eq!(attestation.signer, ATTESTER);
        assert_eq!(
            check_attestation(&attestation, &expect(), &Extends::Yes),
            Ok(())
        );
    }

    #[test]
    fn attestation_failures_have_their_codes() {
        let code = |note: Vec<u8>, extends: Extends| {
            let result = parse_attestation(&note, &[key()])
                .and_then(|a| check_attestation(&a, &expect(), &extends));
            result.unwrap_err().code()
        };
        // Signed by a key the auditor does not trust.
        assert_eq!(
            code(attestation_note(4, 0, [3; 32], 9), Extends::Yes),
            "attestation_invalid"
        );
        // Tampered text.
        let mut tampered = attestation_note(4, 0, [3; 32], 4);
        tampered[30] ^= 1;
        assert_eq!(code(tampered, Extends::Yes), "attestation_invalid");
        // Another policy, or a chain that started after the audit's start.
        assert_eq!(
            code(attestation_note(4, 0, [8; 32], 4), Extends::Yes),
            "attestation_mismatch"
        );
        let mut late = expect();
        late.start_size = 0;
        let attestation = parse_attestation(&attestation_note(4, 2, [3; 32], 4), &[key()]).unwrap();
        assert_eq!(
            check_attestation(&attestation, &late, &Extends::Yes)
                .unwrap_err()
                .code(),
            "attestation_mismatch"
        );
        // Behind the head.
        assert_eq!(
            code(attestation_note(3, 0, [3; 32], 4), Extends::Behind),
            "attestation_missing"
        );
        // A cosigned checkpoint is not an attestation.
        let checkpoint = arbor_tiles::Checkpoint {
            origin: ORIGIN.into(),
            size: 4,
            root_hash: [5; 32],
            extensions: vec![],
        };
        let note = sign_checkpoint(&checkpoint, ATTESTER, &signing_key(4));
        assert_eq!(code(note, Extends::Yes), "attestation_invalid");
    }

    #[test]
    fn witness_notes_report_verified_cosigners() {
        let log_signer = signing_key(1);
        let log_key = VerifierKey::ed25519(ORIGIN, log_signer.verifying_key().to_bytes()).unwrap();
        let witness = VerifierKey::cosignature_ed25519(
            "w.example/a",
            signing_key(9).verifying_key().to_bytes(),
        )
        .unwrap();
        let verifier = CheckpointVerifier::new(
            ORIGIN,
            vec![log_key],
            arbor_tiles::WitnessPolicy::new(vec![witness], 0).unwrap(),
        )
        .unwrap();
        let checkpoint = arbor_tiles::Checkpoint {
            origin: ORIGIN.into(),
            size: 9,
            root_hash: [6; 32],
            extensions: vec![],
        };
        let note = cosign(
            &sign_checkpoint(&checkpoint, ORIGIN, &log_signer),
            "w.example/a",
            &signing_key(9),
            50,
        );
        let (head, cosigners) = witness_note_head(&note, &verifier).unwrap();
        assert_eq!(head.size, 9);
        assert_eq!(cosigners.len(), 1);
        assert_eq!(cosigners[0].name, "w.example/a");
        // A cosignature by an untrusted witness is ignored, not counted.
        let other = cosign(
            &sign_checkpoint(&checkpoint, ORIGIN, &log_signer),
            "w.example/b",
            &signing_key(8),
            50,
        );
        assert!(witness_note_head(&other, &verifier).unwrap().1.is_empty());
        assert_eq!(
            monitor_path("example.com/log/testdata", "checkpoint").len(),
            64 + 11
        );
    }
}
