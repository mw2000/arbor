//! Checkpoints (<https://c2sp.org/tlog-checkpoint>) and witness cosignatures
//! (<https://c2sp.org/tlog-cosignature>).
//!
//! [`CheckpointVerifier`] turns untrusted checkpoint bytes into a
//! [`VerifiedCheckpoint`]: the note parses, the origin matches, a trusted log
//! key signed it, every signature from a known key verifies, and a quorum of
//! trusted witnesses cosigned it.

use arbor_core::{Hash, HASH_BYTES};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use p256::ecdsa::signature::Verifier as _;

use crate::note::{is_valid_key_name, KeyAlgorithm, Note, NoteError, NoteSignature, VerifierKey};

/// Most extension lines accepted after the root hash.
pub const EXTENSION_LINES_MAX: usize = 16;
/// Most witnesses a policy can name.
pub const WITNESSES_MAX: usize = 64;
/// Most log keys a verifier accepts (for key rotation).
pub const LOG_KEYS_MAX: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CheckpointError {
    #[error("note: {0}")]
    Note(#[from] NoteError),
    #[error("checkpoint text must have origin, size, and root hash lines")]
    MissingLines,
    #[error("checkpoint has an empty line")]
    EmptyLine,
    #[error("checkpoint has more than {max} extension lines")]
    TooManyExtensions { max: usize },
    #[error("invalid origin")]
    InvalidOrigin,
    #[error("tree size is not a canonical decimal u64")]
    InvalidSize,
    #[error("root hash is not canonical base64 of 32 bytes")]
    InvalidRootHash,
    #[error("origin {found:?} does not match the expected {expected:?}")]
    OriginMismatch { expected: String, found: String },
    #[error("signature by {name} failed to verify")]
    BadSignature { name: String },
    #[error("no trusted log key signed the checkpoint")]
    NoLogSignature,
    #[error("RFC 6962 signed checkpoints must not have extension lines")]
    Rfc6962WithExtensions,
    #[error("only {verified} of the required {quorum} witnesses cosigned")]
    WitnessQuorum { verified: usize, quorum: usize },
    #[error("cosignature by {name} is timestamped {timestamp}, after {now}")]
    CosignatureInFuture {
        name: String,
        timestamp: u64,
        now: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("quorum {quorum} is larger than the {witnesses} witnesses")]
    QuorumTooLarge { quorum: usize, witnesses: usize },
    #[error("more than {max} keys")]
    TooManyKeys { max: usize },
    #[error("a verifier needs at least one log key")]
    NoLogKey,
    #[error("witness keys must be Ed25519 cosignature (0x04) keys")]
    NotCosignatureKey,
    #[error("two keys share a name and key ID")]
    DuplicateKey,
}

/// The note text of a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub size: u64,
    pub root_hash: Hash,
    pub extensions: Vec<String>,
}

impl Checkpoint {
    /// Parse checkpoint note text (which ends in a newline).
    pub fn parse_text(text: &str) -> Result<Checkpoint, CheckpointError> {
        let body = text
            .strip_suffix('\n')
            .ok_or(CheckpointError::MissingLines)?;
        let lines: Vec<&str> = body.split('\n').take(3 + EXTENSION_LINES_MAX + 1).collect();
        if lines.len() < 3 {
            return Err(CheckpointError::MissingLines);
        }
        if lines.len() > 3 + EXTENSION_LINES_MAX {
            return Err(CheckpointError::TooManyExtensions {
                max: EXTENSION_LINES_MAX,
            });
        }
        if lines.iter().any(|line| line.is_empty()) {
            return Err(CheckpointError::EmptyLine);
        }
        if !is_valid_key_name(lines[0]) {
            return Err(CheckpointError::InvalidOrigin);
        }
        let size = parse_decimal(lines[1]).ok_or(CheckpointError::InvalidSize)?;
        let root_hash = parse_hash(lines[2]).ok_or(CheckpointError::InvalidRootHash)?;
        Ok(Checkpoint {
            origin: lines[0].to_string(),
            size,
            root_hash,
            extensions: lines[3..].iter().map(|line| line.to_string()).collect(),
        })
    }

    /// The note text: origin, size, base64 root hash, extensions, each newline-terminated.
    pub fn to_text(&self) -> String {
        let mut text = format!(
            "{}\n{}\n{}\n",
            self.origin,
            self.size,
            BASE64.encode(self.root_hash)
        );
        for line in &self.extensions {
            text.push_str(line);
            text.push('\n');
        }
        text
    }
}

/// Canonical ASCII decimal: digits only, no leading zeros, fits in u64.
pub fn parse_decimal(s: &str) -> Option<u64> {
    let canonical = !s.is_empty()
        && s.len() <= 20
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    if !canonical {
        return None;
    }
    s.parse::<u64>().ok()
}

/// Canonical base64 of exactly 32 bytes.
pub fn parse_hash(s: &str) -> Option<Hash> {
    // 32 bytes encode to exactly 44 base64 characters; check before decoding.
    if s.len() != 44 {
        return None;
    }
    let bytes = BASE64.decode(s).ok()?;
    let hash: Hash = bytes.try_into().ok()?;
    assert_eq!(hash.len(), HASH_BYTES);
    Some(hash)
}

/// Which witnesses to trust and how many must cosign.
#[derive(Debug, Clone, Default)]
pub struct WitnessPolicy {
    witnesses: Vec<VerifierKey>,
    quorum: usize,
}

impl WitnessPolicy {
    /// No witnesses required.
    pub fn none() -> WitnessPolicy {
        WitnessPolicy::default()
    }

    /// Require `quorum` distinct witnesses out of `witnesses` to cosign.
    pub fn new(witnesses: Vec<VerifierKey>, quorum: usize) -> Result<WitnessPolicy, PolicyError> {
        if witnesses.len() > WITNESSES_MAX {
            return Err(PolicyError::TooManyKeys { max: WITNESSES_MAX });
        }
        if quorum > witnesses.len() {
            return Err(PolicyError::QuorumTooLarge {
                quorum,
                witnesses: witnesses.len(),
            });
        }
        let all_cosigners = witnesses.iter().all(VerifierKey::is_cosigner);
        if !all_cosigners {
            return Err(PolicyError::NotCosignatureKey);
        }
        check_unique(&witnesses)?;
        Ok(WitnessPolicy { witnesses, quorum })
    }

    pub fn quorum(&self) -> usize {
        self.quorum
    }

    pub fn witnesses(&self) -> &[VerifierKey] {
        &self.witnesses
    }
}

fn check_unique(keys: &[VerifierKey]) -> Result<(), PolicyError> {
    for (i, a) in keys.iter().enumerate() {
        if keys[i + 1..]
            .iter()
            .any(|b| a.name == b.name && a.key_id == b.key_id)
        {
            return Err(PolicyError::DuplicateKey);
        }
    }
    Ok(())
}

/// A witness cosignature that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cosignature {
    pub name: String,
    pub key_id: u32,
    /// POSIX seconds at which the witness cosigned.
    pub timestamp: u64,
}

/// A checkpoint whose log signature and witness quorum verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCheckpoint {
    pub checkpoint: Checkpoint,
    /// Witness cosignatures that verified, including any beyond the quorum.
    pub cosignatures: Vec<Cosignature>,
    /// When the log signed, in milliseconds since the epoch, if its signature
    /// algorithm carries a time (RFC 6962 does; Ed25519 log signatures do not).
    pub log_timestamp_ms: Option<u64>,
    /// The note bytes as received, for storing or forwarding.
    pub note: Vec<u8>,
}

impl VerifiedCheckpoint {
    pub fn size(&self) -> u64 {
        self.checkpoint.size
    }

    pub fn root_hash(&self) -> &Hash {
        &self.checkpoint.root_hash
    }
}

/// Verifies checkpoints for one log.
#[derive(Debug, Clone)]
pub struct CheckpointVerifier {
    origin: String,
    log_keys: Vec<VerifierKey>,
    witnesses: WitnessPolicy,
}

impl CheckpointVerifier {
    pub fn new(
        origin: &str,
        log_keys: Vec<VerifierKey>,
        witnesses: WitnessPolicy,
    ) -> Result<CheckpointVerifier, PolicyError> {
        if log_keys.is_empty() {
            return Err(PolicyError::NoLogKey);
        }
        if log_keys.len() > LOG_KEYS_MAX {
            return Err(PolicyError::TooManyKeys { max: LOG_KEYS_MAX });
        }
        let mut all = log_keys.clone();
        all.extend(witnesses.witnesses.iter().cloned());
        check_unique(&all)?;
        Ok(CheckpointVerifier {
            origin: origin.to_string(),
            log_keys,
            witnesses,
        })
    }

    pub fn log_keys(&self) -> &[VerifierKey] {
        &self.log_keys
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Verify untrusted checkpoint bytes.
    ///
    /// `now` is the caller's current POSIX time; when given, cosignatures
    /// timestamped after it are rejected. The verifier reads no clock itself.
    pub fn verify(
        &self,
        input: &[u8],
        now: Option<u64>,
    ) -> Result<VerifiedCheckpoint, CheckpointError> {
        let note = Note::parse(input)?;
        let checkpoint = Checkpoint::parse_text(&note.text)?;
        if checkpoint.origin != self.origin {
            return Err(CheckpointError::OriginMismatch {
                expected: self.origin.clone(),
                found: checkpoint.origin,
            });
        }

        let mut log_signed = false;
        let mut log_timestamp_ms = None;
        let mut cosignatures: Vec<Cosignature> = Vec::new();
        for signature in &note.signatures {
            if let Some(key) = self.log_keys.iter().find(|k| k.matches(signature)) {
                let timestamp = verify_signature(key, &note.text, &checkpoint, signature)?;
                log_timestamp_ms = log_timestamp_ms.or(timestamp);
                log_signed = true;
            } else if let Some(key) = self
                .witnesses
                .witnesses
                .iter()
                .find(|k| k.matches(signature))
            {
                let timestamp = verify_signature(key, &note.text, &checkpoint, signature)?;
                let timestamp = timestamp.expect("cosignature keys always carry a timestamp");
                if let Some(now) = now {
                    if timestamp > now {
                        return Err(CheckpointError::CosignatureInFuture {
                            name: key.name.clone(),
                            timestamp,
                            now,
                        });
                    }
                }
                cosignatures.push(Cosignature {
                    name: key.name.clone(),
                    key_id: key.key_id,
                    timestamp,
                });
            }
            // Signatures from unknown keys are ignored, as the spec requires.
        }
        if !log_signed {
            return Err(CheckpointError::NoLogSignature);
        }
        // Witness policy keys are unique by (name, id); count distinct names.
        let mut names: Vec<&str> = cosignatures.iter().map(|c| c.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        if names.len() < self.witnesses.quorum {
            return Err(CheckpointError::WitnessQuorum {
                verified: names.len(),
                quorum: self.witnesses.quorum,
            });
        }
        Ok(VerifiedCheckpoint {
            checkpoint,
            cosignatures,
            log_timestamp_ms,
            note: input.to_vec(),
        })
    }
}

/// Verify one signature from a known key. Returns its timestamp, if the
/// algorithm has one.
fn verify_signature(
    key: &VerifierKey,
    text: &str,
    checkpoint: &Checkpoint,
    signature: &NoteSignature,
) -> Result<Option<u64>, CheckpointError> {
    assert!(key.matches(signature));
    let bad = || CheckpointError::BadSignature {
        name: key.name.clone(),
    };
    match &key.algorithm {
        KeyAlgorithm::Ed25519(public) => {
            let sig =
                ed25519_dalek::Signature::from_slice(&signature.signature).map_err(|_| bad())?;
            public
                .verify_strict(text.as_bytes(), &sig)
                .map_err(|_| bad())?;
            Ok(None)
        }
        KeyAlgorithm::CosignatureEd25519(public) => {
            if signature.signature.len() != 8 + 64 {
                return Err(bad());
            }
            let (time, sig) = signature.signature.split_at(8);
            let timestamp = u64::from_be_bytes(time.try_into().expect("8 bytes"));
            let sig = ed25519_dalek::Signature::from_slice(sig).map_err(|_| bad())?;
            let message = cosignature_message(timestamp, text);
            public
                .verify_strict(message.as_bytes(), &sig)
                .map_err(|_| bad())?;
            Ok(Some(timestamp))
        }
        #[cfg(feature = "ml-dsa")]
        KeyAlgorithm::CosignatureMlDsa44(public) => {
            use crate::note::MLDSA44_SIGNATURE_BYTES;
            use aws_lc_rs::signature::{UnparsedPublicKey, ML_DSA_44};
            if signature.signature.len() != 8 + MLDSA44_SIGNATURE_BYTES {
                return Err(bad());
            }
            let (time, sig) = signature.signature.split_at(8);
            let timestamp = u64::from_be_bytes(time.try_into().expect("8 bytes"));
            // Extension lines are not covered by ML-DSA cosignatures.
            let message = subtree_message(&key.name, timestamp, checkpoint, 0, checkpoint.size);
            UnparsedPublicKey::new(&ML_DSA_44, public)
                .verify(&message, sig)
                .map_err(|_| bad())?;
            Ok(Some(timestamp))
        }
        KeyAlgorithm::Rfc6962Ecdsa(public) => {
            if !checkpoint.extensions.is_empty() {
                return Err(CheckpointError::Rfc6962WithExtensions);
            }
            let (timestamp, der) =
                parse_rfc6962_note_signature(&signature.signature).ok_or_else(bad)?;
            let sig = p256::ecdsa::Signature::from_der(der).map_err(|_| bad())?;
            let message = tree_head_signature_input(timestamp, checkpoint);
            public.verify(&message, &sig).map_err(|_| bad())?;
            Ok(Some(timestamp))
        }
    }
}

/// The `cosignature/v1` signed message for an Ed25519 checkpoint cosignature.
pub fn cosignature_message(timestamp: u64, checkpoint_text: &str) -> String {
    format!("cosignature/v1\ntime {timestamp}\n{checkpoint_text}")
}

/// The `CosignedSubtree` structure ML-DSA-44 cosignatures sign
/// (<https://c2sp.org/tlog-cosignature>): label, cosigner name, timestamp,
/// origin, `[start, end)`, and the root hash of that range.
pub fn subtree_message(
    cosigner_name: &str,
    timestamp: u64,
    checkpoint: &Checkpoint,
    start: u64,
    end: u64,
) -> Vec<u8> {
    let name = cosigner_name.as_bytes();
    let origin = checkpoint.origin.as_bytes();
    assert!(!name.is_empty() && name.len() <= 255);
    assert!(!origin.is_empty() && origin.len() <= 255);
    assert!(start <= end);
    let mut message = Vec::with_capacity(12 + 1 + name.len() + 8 + 1 + origin.len() + 16 + 32);
    message.extend_from_slice(b"subtree/v1\n\0");
    message.push(name.len() as u8);
    message.extend_from_slice(name);
    message.extend_from_slice(&timestamp.to_be_bytes());
    message.push(origin.len() as u8);
    message.extend_from_slice(origin);
    message.extend_from_slice(&start.to_be_bytes());
    message.extend_from_slice(&end.to_be_bytes());
    message.extend_from_slice(&checkpoint.root_hash);
    assert_eq!(message.len(), message.capacity());
    message
}

/// Split an `RFC6962NoteSignature` into its timestamp and DER ECDSA signature.
/// The `DigitallySigned` must be SHA-256 (4) with ECDSA (3) and no trailing bytes.
fn parse_rfc6962_note_signature(bytes: &[u8]) -> Option<(u64, &[u8])> {
    if bytes.len() < 8 + 4 {
        return None;
    }
    let timestamp = u64::from_be_bytes(bytes[..8].try_into().ok()?);
    let (hash_algorithm, signature_algorithm) = (bytes[8], bytes[9]);
    let length = u16::from_be_bytes([bytes[10], bytes[11]]) as usize;
    let der = &bytes[12..];
    let valid = hash_algorithm == 4 && signature_algorithm == 3 && der.len() == length;
    valid.then_some((timestamp, der))
}

/// RFC 6962 `TreeHeadSignature` input: v1, tree_hash, timestamp, size, root.
pub fn tree_head_signature_input(timestamp: u64, checkpoint: &Checkpoint) -> Vec<u8> {
    let mut message = Vec::with_capacity(2 + 8 + 8 + HASH_BYTES);
    message.extend_from_slice(&[0, 1]);
    message.extend_from_slice(&timestamp.to_be_bytes());
    message.extend_from_slice(&checkpoint.size.to_be_bytes());
    message.extend_from_slice(&checkpoint.root_hash);
    message
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{cosign, sign_checkpoint, signing_key, TestLog};

    fn checkpoint(origin: &str, size: u64) -> Checkpoint {
        Checkpoint {
            origin: origin.into(),
            size,
            root_hash: [7u8; 32],
            extensions: vec![],
        }
    }

    #[test]
    fn parses_spec_example_text() {
        let text =
            "example.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n";
        let parsed = Checkpoint::parse_text(text).unwrap();
        assert_eq!(parsed.origin, "example.com/behind-the-sofa");
        assert_eq!(parsed.size, 20852163);
        assert_eq!(parsed.to_text(), text);
    }

    #[test]
    fn rejects_malformed_text() {
        let hash = "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=";
        let cases = [
            (format!("o\n1\n{hash}"), CheckpointError::MissingLines),
            ("o\n1\n".to_string(), CheckpointError::MissingLines),
            (format!("o\n01\n{hash}\n"), CheckpointError::InvalidSize),
            (format!("o\n-1\n{hash}\n"), CheckpointError::InvalidSize),
            (
                format!("o\n18446744073709551616\n{hash}\n"),
                CheckpointError::InvalidSize,
            ),
            (format!("o\n1\n{hash}\n\nx\n"), CheckpointError::EmptyLine),
            ("o\n1\nCsUY\n".to_string(), CheckpointError::InvalidRootHash),
            (format!("o p\n1\n{hash}\n"), CheckpointError::InvalidOrigin),
        ];
        for (text, expected) in cases {
            assert_eq!(
                Checkpoint::parse_text(&text),
                Err(expected),
                "text {text:?}"
            );
        }
        let many = format!("o\n1\n{hash}\n{}", "x\n".repeat(EXTENSION_LINES_MAX + 1));
        assert!(matches!(
            Checkpoint::parse_text(&many),
            Err(CheckpointError::TooManyExtensions { .. })
        ));
        assert_eq!(
            Checkpoint::parse_text(&format!("o\n0\n{hash}\n"))
                .unwrap()
                .size,
            0
        );
    }

    #[test]
    fn verifies_log_signature_and_witness_quorum() {
        let log = TestLog::new("example.com/log");
        let witnesses: Vec<_> = (0..3).map(|i| signing_key(10 + i)).collect();
        let witness_keys: Vec<_> = witnesses
            .iter()
            .enumerate()
            .map(|(i, k)| {
                VerifierKey::cosignature_ed25519(&format!("w{i}"), k.verifying_key().to_bytes())
                    .unwrap()
            })
            .collect();
        let policy = WitnessPolicy::new(witness_keys, 2).unwrap();
        let verifier = CheckpointVerifier::new(&log.origin, vec![log.key()], policy).unwrap();

        let cp = checkpoint(&log.origin, 5);
        let mut note = sign_checkpoint(&cp, &log.name, &log.signer);
        let one = verifier.verify(&note, None);
        assert_eq!(
            one,
            Err(CheckpointError::WitnessQuorum {
                verified: 0,
                quorum: 2
            })
        );

        note = cosign(&note, "w0", &witnesses[0], 100);
        // The same witness twice under a different key ID does not count twice;
        // an unknown key is ignored.
        note = cosign(&note, "w0", &signing_key(99), 100);
        assert_eq!(
            verifier.verify(&note, None),
            Err(CheckpointError::WitnessQuorum {
                verified: 1,
                quorum: 2
            })
        );
        note = cosign(&note, "w2", &witnesses[2], 200);
        let verified = verifier.verify(&note, Some(200)).unwrap();
        assert_eq!(verified.size(), 5);
        assert_eq!(verified.cosignatures.len(), 2);
        assert_eq!(verified.cosignatures[1].timestamp, 200);
        assert!(matches!(
            verifier.verify(&note, Some(199)),
            Err(CheckpointError::CosignatureInFuture {
                timestamp: 200,
                now: 199,
                ..
            })
        ));
    }

    #[test]
    fn rejects_wrong_origin_bad_and_missing_log_signature() {
        let log = TestLog::new("example.com/log");
        let verifier =
            CheckpointVerifier::new(&log.origin, vec![log.key()], WitnessPolicy::none()).unwrap();

        let other = sign_checkpoint(&checkpoint("example.com/other", 5), &log.name, &log.signer);
        assert!(matches!(
            verifier.verify(&other, None),
            Err(CheckpointError::OriginMismatch { .. })
        ));

        let unsigned =
            sign_checkpoint(&checkpoint(&log.origin, 5), "someone.else", &signing_key(3));
        assert_eq!(
            verifier.verify(&unsigned, None),
            Err(CheckpointError::NoLogSignature)
        );

        // Change the size after signing: the known key's signature must fail.
        let good = sign_checkpoint(&checkpoint(&log.origin, 5), &log.name, &log.signer);
        let tampered = String::from_utf8(good)
            .unwrap()
            .replacen("\n5\n", "\n6\n", 1);
        assert_eq!(
            verifier.verify(tampered.as_bytes(), None),
            Err(CheckpointError::BadSignature {
                name: log.name.clone()
            })
        );
    }

    #[test]
    fn a_witness_signature_over_another_checkpoint_fails() {
        let log = TestLog::new("example.com/log");
        let witness = signing_key(10);
        let key =
            VerifierKey::cosignature_ed25519("w", witness.verifying_key().to_bytes()).unwrap();
        let policy = WitnessPolicy::new(vec![key], 1).unwrap();
        let verifier = CheckpointVerifier::new(&log.origin, vec![log.key()], policy).unwrap();

        let small = sign_checkpoint(&checkpoint(&log.origin, 5), &log.name, &log.signer);
        let cosigned_small = String::from_utf8(cosign(&small, "w", &witness, 1)).unwrap();
        let witness_line = cosigned_small.lines().last().unwrap();
        let big = String::from_utf8(sign_checkpoint(
            &checkpoint(&log.origin, 6),
            &log.name,
            &log.signer,
        ))
        .unwrap();
        let spliced = format!("{big}{witness_line}\n");
        assert_eq!(
            verifier.verify(spliced.as_bytes(), None),
            Err(CheckpointError::BadSignature { name: "w".into() })
        );
    }

    #[test]
    fn policy_rejects_bad_configuration() {
        let log = TestLog::new("example.com/log");
        let w = VerifierKey::cosignature_ed25519("w", signing_key(1).verifying_key().to_bytes())
            .unwrap();
        assert!(matches!(
            WitnessPolicy::new(vec![w.clone()], 2),
            Err(PolicyError::QuorumTooLarge { .. })
        ));
        assert_eq!(
            WitnessPolicy::new(vec![w.clone(), w], 1).unwrap_err(),
            PolicyError::DuplicateKey
        );
        assert_eq!(
            WitnessPolicy::new(vec![log.key()], 1).unwrap_err(),
            PolicyError::NotCosignatureKey
        );
        assert_eq!(
            CheckpointVerifier::new("o", vec![], WitnessPolicy::none()).unwrap_err(),
            PolicyError::NoLogKey
        );
    }

    #[test]
    fn verifies_rfc6962_ecdsa_signatures() {
        use p256::ecdsa::signature::Signer as _;
        use p256::pkcs8::EncodePublicKey as _;

        let secret = p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
        let spki = secret.verifying_key().to_public_key_der().unwrap();
        let key = VerifierKey::rfc6962("ct.example/log", spki.as_bytes()).unwrap();
        let verifier =
            CheckpointVerifier::new("ct.example/log", vec![key.clone()], WitnessPolicy::none())
                .unwrap();

        let make_with = |cp: &Checkpoint, signed: u64, encoded: u64| {
            let sig: p256::ecdsa::Signature = secret.sign(&tree_head_signature_input(signed, cp));
            let der = sig.to_der();
            let mut body = key.key_id.to_be_bytes().to_vec();
            body.extend_from_slice(&encoded.to_be_bytes());
            body.extend_from_slice(&[4, 3]);
            body.extend_from_slice(&(der.as_bytes().len() as u16).to_be_bytes());
            body.extend_from_slice(der.as_bytes());
            format!(
                "{}\n\u{2014} ct.example/log {}\n",
                cp.to_text(),
                BASE64.encode(body)
            )
        };
        let make = |cp: &Checkpoint, timestamp: u64| make_with(cp, timestamp, timestamp);
        let cp = checkpoint("ct.example/log", 9);
        assert!(verifier.verify(make(&cp, 1234).as_bytes(), None).is_ok());

        let mut with_extension = cp.clone();
        with_extension.extensions.push("ext".into());
        assert_eq!(
            verifier.verify(make(&with_extension, 1234).as_bytes(), None),
            Err(CheckpointError::Rfc6962WithExtensions)
        );
        // A signature over a different timestamp than the one encoded fails.
        let swapped = make_with(&cp, 1234, 1235);
        assert!(matches!(
            verifier.verify(swapped.as_bytes(), None),
            Err(CheckpointError::BadSignature { .. })
        ));
    }

    /// A vector produced by filippo.io/torchwood with Go's crypto/mldsa
    /// (seed 0x07 * 32). Regenerate with crates/tiles/testdata/interop/main.go.
    #[cfg(feature = "ml-dsa")]
    #[test]
    fn verifies_mldsa44_cosignature_from_torchwood() {
        let vector = include_str!("../testdata/mldsa44-torchwood.txt");
        let (vkey, note) = vector.split_once('\n').unwrap();
        let key = VerifierKey::parse_vkey(vkey).unwrap();
        assert_eq!(key.to_vkey().unwrap(), vkey);
        // The same FIPS 204 seed gives the same public key in AWS-LC.
        let pair = aws_lc_rs::signature::PqdsaKeyPair::from_seed(
            &aws_lc_rs::signature::ML_DSA_44_SIGNING,
            &[7u8; 32],
        )
        .unwrap();
        let ours = VerifierKey::cosignature_mldsa44(
            "witness.example/pq",
            aws_lc_rs::signature::KeyPair::public_key(&pair).as_ref(),
        )
        .unwrap();
        assert_eq!(ours, key);

        // The checkpoint is not signed by a log key; use a throwaway log key
        // and check only the cosignature, which must verify on its own.
        let log = TestLog::new("example.com/log");
        let note = String::from_utf8(cosign_log(note.as_bytes(), &log)).unwrap();
        let policy = WitnessPolicy::new(vec![key], 1).unwrap();
        let verifier = CheckpointVerifier::new(&log.origin, vec![log.key()], policy).unwrap();
        let verified = verifier.verify(note.as_bytes(), None).unwrap();
        assert_eq!(verified.cosignatures.len(), 1);
        assert_eq!(verified.size(), 5);

        // Flip one bit of the ML-DSA signature, then of the size.
        let line = note
            .lines()
            .find(|l| l.contains("witness.example/pq"))
            .unwrap();
        let encoded = line.rsplit(' ').next().unwrap();
        let mut raw = BASE64.decode(encoded).unwrap();
        raw[100] ^= 1;
        let tampered = note.replace(encoded, &BASE64.encode(&raw));
        assert_eq!(
            verifier.verify(tampered.as_bytes(), None),
            Err(CheckpointError::BadSignature {
                name: "witness.example/pq".into()
            })
        );
    }

    /// Add a log signature to a note that has only a cosignature.
    #[cfg(feature = "ml-dsa")]
    fn cosign_log(note: &[u8], log: &TestLog) -> Vec<u8> {
        let note = std::str::from_utf8(note).unwrap();
        let split = note.rfind("\n\n").unwrap();
        let text = &note[..split + 1];
        let signed = sign_checkpoint(
            &Checkpoint::parse_text(text).unwrap(),
            &log.name,
            &log.signer,
        );
        let signed = String::from_utf8(signed).unwrap();
        format!("{signed}{}", &note[split + 2..]).into_bytes()
    }
}
