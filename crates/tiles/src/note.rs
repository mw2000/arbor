//! Signed notes (<https://c2sp.org/signed-note>) and verifier keys.
//!
//! A note is UTF-8 text followed by a blank line and one or more signature
//! lines of the form `— <key name> base64(key ID || signature)`. Everything
//! here parses untrusted bytes, so every size and count is bounded and any
//! deviation from the spec is rejected.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use sha2::{Digest, Sha256};

/// Largest note accepted, in bytes. Large enough for 16 ML-DSA-44 signatures
/// (about 3.3 KB of base64 each) plus the text, as the spec requires.
pub const NOTE_BYTES_MAX: usize = 128 * 1024;
/// Most signature lines accepted on one note. The spec requires at least 16.
pub const NOTE_SIGNATURES_MAX: usize = 32;
const _: () = assert!(NOTE_SIGNATURES_MAX <= arbor_log::COSIGNERS_MAX);
/// Longest key name accepted, in bytes (the cosigner name limit).
pub const KEY_NAME_BYTES_MAX: usize = 255;
/// Longest signature accepted after its 4-byte key ID (ML-DSA-44 plus a timestamp).
pub const SIGNATURE_BYTES_MAX: usize = 4096;

const SIGNATURE_PREFIX: &str = "\u{2014} ";

/// Signature type identifier bytes assigned by the signed-note spec.
pub const SIGNATURE_TYPE_ED25519: u8 = 0x01;
pub const SIGNATURE_TYPE_COSIGNATURE_ED25519: u8 = 0x04;
pub const SIGNATURE_TYPE_RFC6962: u8 = 0x05;
pub const SIGNATURE_TYPE_COSIGNATURE_MLDSA44: u8 = 0x06;

/// ML-DSA-44 public key and signature sizes (FIPS 204).
pub const MLDSA44_PUBLIC_KEY_BYTES: usize = 1312;
pub const MLDSA44_SIGNATURE_BYTES: usize = 2420;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoteError {
    #[error("note is {size} bytes, more than the {max} byte limit")]
    TooLarge { size: usize, max: usize },
    #[error("note is not valid UTF-8")]
    NotUtf8,
    #[error("note contains a control character other than newline")]
    ControlCharacter,
    #[error("note has no blank line separating text from signatures")]
    MissingSeparator,
    #[error("note has no signatures")]
    NoSignatures,
    #[error("note has more than {max} signatures")]
    TooManySignatures { max: usize },
    #[error("malformed signature line")]
    MalformedSignatureLine,
    #[error("invalid key name")]
    InvalidKeyName,
    #[error("signature is not canonical base64")]
    InvalidBase64,
    #[error("signature is shorter than its key ID or longer than {max} bytes")]
    InvalidSignatureLength { max: usize },
    #[error("two signatures share the key name and key ID")]
    DuplicateSignature,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("verifier key must have the form name+hex(id)+base64(type||key)")]
    Malformed,
    #[error("invalid key name")]
    InvalidKeyName,
    #[error("key ID is not 8 lowercase hex digits")]
    InvalidKeyId,
    #[error("key material is not canonical base64")]
    InvalidBase64,
    #[error("unsupported signature type {0:#04x}")]
    UnsupportedType(u8),
    #[error("invalid public key")]
    InvalidPublicKey,
    #[error("key ID does not match the key name and public key")]
    KeyIdMismatch,
}

/// One signature line of a note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteSignature {
    pub name: String,
    pub key_id: u32,
    /// Signature bytes after the 4-byte key ID.
    pub signature: Vec<u8>,
}

/// A parsed, not yet verified, signed note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// The signed text, including its final newline.
    pub text: String,
    pub signatures: Vec<NoteSignature>,
}

impl Note {
    /// Parse a signed note. Does not verify any signature.
    pub fn parse(input: &[u8]) -> Result<Note, NoteError> {
        if input.len() > NOTE_BYTES_MAX {
            return Err(NoteError::TooLarge {
                size: input.len(),
                max: NOTE_BYTES_MAX,
            });
        }
        let message = std::str::from_utf8(input).map_err(|_| NoteError::NotUtf8)?;
        if message.bytes().any(|b| b < 0x20 && b != b'\n') {
            return Err(NoteError::ControlCharacter);
        }
        // The text is separated from the signatures by the last blank line.
        let split = message.rfind("\n\n").ok_or(NoteError::MissingSeparator)?;
        let text = &message[..split + 1];
        let signature_block = &message[split + 2..];
        if signature_block.is_empty() {
            return Err(NoteError::NoSignatures);
        }
        if !signature_block.ends_with('\n') {
            return Err(NoteError::MalformedSignatureLine);
        }

        let mut signatures: Vec<NoteSignature> = Vec::new();
        for line in signature_block[..signature_block.len() - 1].split('\n') {
            if signatures.len() == NOTE_SIGNATURES_MAX {
                return Err(NoteError::TooManySignatures {
                    max: NOTE_SIGNATURES_MAX,
                });
            }
            let signature = parse_signature_line(line)?;
            let duplicate = signatures
                .iter()
                .any(|s| s.name == signature.name && s.key_id == signature.key_id);
            if duplicate {
                return Err(NoteError::DuplicateSignature);
            }
            signatures.push(signature);
        }
        assert!(!signatures.is_empty());
        assert!(text.ends_with('\n'));
        Ok(Note {
            text: text.to_string(),
            signatures,
        })
    }
}

fn parse_signature_line(line: &str) -> Result<NoteSignature, NoteError> {
    let rest = line
        .strip_prefix(SIGNATURE_PREFIX)
        .ok_or(NoteError::MalformedSignatureLine)?;
    let (name, encoded) = rest
        .split_once(' ')
        .ok_or(NoteError::MalformedSignatureLine)?;
    if !is_valid_key_name(name) {
        return Err(NoteError::InvalidKeyName);
    }
    let decoded = BASE64
        .decode(encoded)
        .map_err(|_| NoteError::InvalidBase64)?;
    if decoded.len() <= 4 || decoded.len() > 4 + SIGNATURE_BYTES_MAX {
        return Err(NoteError::InvalidSignatureLength {
            max: SIGNATURE_BYTES_MAX,
        });
    }
    let key_id = u32::from_be_bytes([decoded[0], decoded[1], decoded[2], decoded[3]]);
    Ok(NoteSignature {
        name: name.to_string(),
        key_id,
        signature: decoded[4..].to_vec(),
    })
}

/// Key names are non-empty and contain no Unicode spaces, `+`, or control characters.
pub fn is_valid_key_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= KEY_NAME_BYTES_MAX
        && !name
            .chars()
            .any(|c| c.is_whitespace() || c == '+' || c.is_control())
}

/// `SHA-256(name || 0x0A || signature type || public key)[:4]`, big endian.
pub fn key_id(name: &str, signature_type: u8, public_key: &[u8]) -> u32 {
    let mut hasher = Sha256::new();
    hasher.update(name.as_bytes());
    hasher.update([b'\n', signature_type]);
    hasher.update(public_key);
    let digest = hasher.finalize();
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

/// The public key material and algorithm of a verifier key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// 0x01: Ed25519 over the note text. Used by logs.
    Ed25519(ed25519_dalek::VerifyingKey),
    /// 0x04: timestamped Ed25519 checkpoint cosignature (`cosignature/v1`).
    CosignatureEd25519(ed25519_dalek::VerifyingKey),
    /// 0x05: RFC 6962 `TreeHeadSignature` with ECDSA P-256, used by Static CT logs.
    Rfc6962Ecdsa(p256::ecdsa::VerifyingKey),
    /// 0x06: timestamped ML-DSA-44 checkpoint cosignature over `subtree/v1`.
    /// Holds the 1312-byte public key.
    #[cfg(feature = "ml-dsa")]
    CosignatureMlDsa44(Box<[u8]>),
}

/// A trusted key: name, key ID, and algorithm with public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierKey {
    pub name: String,
    pub key_id: u32,
    pub algorithm: KeyAlgorithm,
}

impl VerifierKey {
    /// Parse a `name+hex(id)+base64(type||key)` vkey (types 0x01 and 0x04).
    /// Rejects a key ID that does not match the name and key.
    pub fn parse_vkey(vkey: &str) -> Result<VerifierKey, KeyError> {
        let mut parts = vkey.splitn(3, '+');
        let (Some(name), Some(id_hex), Some(encoded)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(KeyError::Malformed);
        };
        if !is_valid_key_name(name) {
            return Err(KeyError::InvalidKeyName);
        }
        let id_valid = id_hex.len() == 8
            && id_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !id_valid {
            return Err(KeyError::InvalidKeyId);
        }
        let key_id = u32::from_str_radix(id_hex, 16).map_err(|_| KeyError::InvalidKeyId)?;
        let material = BASE64
            .decode(encoded)
            .map_err(|_| KeyError::InvalidBase64)?;
        let (&signature_type, public_key) = material.split_first().ok_or(KeyError::Malformed)?;
        let algorithm = match signature_type {
            SIGNATURE_TYPE_ED25519 => KeyAlgorithm::Ed25519(parse_ed25519(public_key)?),
            SIGNATURE_TYPE_COSIGNATURE_ED25519 => {
                KeyAlgorithm::CosignatureEd25519(parse_ed25519(public_key)?)
            }
            #[cfg(feature = "ml-dsa")]
            SIGNATURE_TYPE_COSIGNATURE_MLDSA44 => {
                KeyAlgorithm::CosignatureMlDsa44(parse_mldsa44(public_key)?)
            }
            other => return Err(KeyError::UnsupportedType(other)),
        };
        if key_id != self::key_id(name, signature_type, public_key) {
            return Err(KeyError::KeyIdMismatch);
        }
        Ok(VerifierKey {
            name: name.to_string(),
            key_id,
            algorithm,
        })
    }

    /// An Ed25519 log key (type 0x01) with the recommended key ID.
    pub fn ed25519(name: &str, public_key: [u8; 32]) -> Result<VerifierKey, KeyError> {
        Self::from_ed25519(name, SIGNATURE_TYPE_ED25519, public_key)
    }

    /// An Ed25519 cosigner key (type 0x04) with the recommended key ID.
    pub fn cosignature_ed25519(name: &str, public_key: [u8; 32]) -> Result<VerifierKey, KeyError> {
        Self::from_ed25519(name, SIGNATURE_TYPE_COSIGNATURE_ED25519, public_key)
    }

    fn from_ed25519(name: &str, kind: u8, public_key: [u8; 32]) -> Result<VerifierKey, KeyError> {
        if !is_valid_key_name(name) {
            return Err(KeyError::InvalidKeyName);
        }
        let key = parse_ed25519(&public_key)?;
        let algorithm = if kind == SIGNATURE_TYPE_ED25519 {
            KeyAlgorithm::Ed25519(key)
        } else {
            KeyAlgorithm::CosignatureEd25519(key)
        };
        let key_id = key_id(name, kind, &public_key);
        Ok(VerifierKey {
            name: name.to_string(),
            key_id,
            algorithm,
        })
    }

    /// An ML-DSA-44 cosigner key (type 0x06) with the recommended key ID.
    #[cfg(feature = "ml-dsa")]
    pub fn cosignature_mldsa44(name: &str, public_key: &[u8]) -> Result<VerifierKey, KeyError> {
        if !is_valid_key_name(name) {
            return Err(KeyError::InvalidKeyName);
        }
        let algorithm = KeyAlgorithm::CosignatureMlDsa44(parse_mldsa44(public_key)?);
        let key_id = key_id(name, SIGNATURE_TYPE_COSIGNATURE_MLDSA44, public_key);
        Ok(VerifierKey {
            name: name.to_string(),
            key_id,
            algorithm,
        })
    }

    /// The `name+hex(id)+base64(type||key)` encoding of this key, for
    /// cosigner (0x04, 0x06) and Ed25519 log (0x01) keys.
    pub fn to_vkey(&self) -> Option<String> {
        let (signature_type, public_key): (u8, &[u8]) = match &self.algorithm {
            KeyAlgorithm::Ed25519(key) => (SIGNATURE_TYPE_ED25519, key.as_bytes()),
            KeyAlgorithm::CosignatureEd25519(key) => {
                (SIGNATURE_TYPE_COSIGNATURE_ED25519, key.as_bytes())
            }
            #[cfg(feature = "ml-dsa")]
            KeyAlgorithm::CosignatureMlDsa44(key) => (SIGNATURE_TYPE_COSIGNATURE_MLDSA44, key),
            KeyAlgorithm::Rfc6962Ecdsa(_) => return None,
        };
        let mut material = Vec::with_capacity(1 + public_key.len());
        material.push(signature_type);
        material.extend_from_slice(public_key);
        Some(format!(
            "{}+{:08x}+{}",
            self.name,
            self.key_id,
            BASE64.encode(material)
        ))
    }

    /// Whether this is a witness cosigner key (types 0x04 and 0x06).
    pub fn is_cosigner(&self) -> bool {
        match &self.algorithm {
            KeyAlgorithm::CosignatureEd25519(_) => true,
            #[cfg(feature = "ml-dsa")]
            KeyAlgorithm::CosignatureMlDsa44(_) => true,
            KeyAlgorithm::Ed25519(_) | KeyAlgorithm::Rfc6962Ecdsa(_) => false,
        }
    }

    /// A Static CT log key (type 0x05) from its DER SubjectPublicKeyInfo, as
    /// published in CT log lists. The key ID commits to the RFC 6962 LogID.
    pub fn rfc6962(name: &str, spki_der: &[u8]) -> Result<VerifierKey, KeyError> {
        use p256::pkcs8::DecodePublicKey as _;
        if !is_valid_key_name(name) {
            return Err(KeyError::InvalidKeyName);
        }
        let key = p256::ecdsa::VerifyingKey::from_public_key_der(spki_der)
            .map_err(|_| KeyError::InvalidPublicKey)?;
        let log_id: [u8; 32] = Sha256::digest(spki_der).into();
        let key_id = key_id(name, SIGNATURE_TYPE_RFC6962, &log_id);
        Ok(VerifierKey {
            name: name.to_string(),
            key_id,
            algorithm: KeyAlgorithm::Rfc6962Ecdsa(key),
        })
    }

    /// Whether `signature` claims to be from this key (same name and key ID).
    pub fn matches(&self, signature: &NoteSignature) -> bool {
        self.name == signature.name && self.key_id == signature.key_id
    }
}

#[cfg(feature = "ml-dsa")]
fn parse_mldsa44(public_key: &[u8]) -> Result<Box<[u8]>, KeyError> {
    if public_key.len() != MLDSA44_PUBLIC_KEY_BYTES {
        return Err(KeyError::InvalidPublicKey);
    }
    Ok(public_key.into())
}

fn parse_ed25519(public_key: &[u8]) -> Result<ed25519_dalek::VerifyingKey, KeyError> {
    let bytes: [u8; 32] = public_key
        .try_into()
        .map_err(|_| KeyError::InvalidPublicKey)?;
    ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| KeyError::InvalidPublicKey)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Example from https://c2sp.org/signed-note#example.
    const SPEC_VKEY: &str = "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k";
    const SPEC_NOTE: &str = "This is an example message.\n\n\u{2014} example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n";

    #[test]
    fn spec_example_vkey_and_note_verify() {
        let key = VerifierKey::parse_vkey(SPEC_VKEY).unwrap();
        assert_eq!(key.key_id, 0x530d903a);
        let note = Note::parse(SPEC_NOTE.as_bytes()).unwrap();
        assert_eq!(note.text, "This is an example message.\n");
        assert_eq!(note.signatures.len(), 1);
        assert!(key.matches(&note.signatures[0]));
        let KeyAlgorithm::Ed25519(public) = key.algorithm else {
            panic!("not ed25519")
        };
        let signature =
            ed25519_dalek::Signature::from_slice(&note.signatures[0].signature).unwrap();
        public
            .verify_strict(note.text.as_bytes(), &signature)
            .unwrap();
    }

    #[test]
    fn vkey_with_wrong_id_is_rejected() {
        let wrong = SPEC_VKEY.replace("530d903a", "530d903b");
        assert_eq!(
            VerifierKey::parse_vkey(&wrong),
            Err(KeyError::KeyIdMismatch)
        );
        let upper = SPEC_VKEY.replace("530d903a", "530D903A");
        assert_eq!(VerifierKey::parse_vkey(&upper), Err(KeyError::InvalidKeyId));
    }

    #[test]
    fn real_witness_vkeys_parse() {
        // Published at https://witness.stagemole.eu/about and https://transparency.dev/witnesses/.
        for vkey in [
            "witness.stagemole.eu+67f7aea0+BEqSG3yu9YrmcM3BHvQYTxwFj3uSWakQepafafpUqklv",
            "staging.witness.transparency.goog/ring-any-bells+2e1a8dc9+BG5JTpLc3FJtwzgh1Uv+Qelz9qeOH2bfWjS1s0s+y4rL",
        ] {
            let key = VerifierKey::parse_vkey(vkey).unwrap();
            assert!(matches!(key.algorithm, KeyAlgorithm::CosignatureEd25519(_)));
        }
    }

    #[test]
    fn malformed_notes_are_rejected() {
        let sig = "\u{2014} example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=";
        let cases: &[(String, NoteError)] = &[
            ("text\n".to_string(), NoteError::MissingSeparator),
            ("text\n\n".to_string(), NoteError::NoSignatures),
            (format!("text\n\n{sig}"), NoteError::MalformedSignatureLine),
            (format!("te\txt\n\n{sig}\n"), NoteError::ControlCharacter),
            (
                format!("text\n\n{sig}\n{sig}\n"),
                NoteError::DuplicateSignature,
            ),
            (
                "text\n\n- example.com/foo AAAAAAA=\n".to_string(),
                NoteError::MalformedSignatureLine,
            ),
            (
                "text\n\n\u{2014} a+b AAAAAAA=\n".to_string(),
                NoteError::InvalidKeyName,
            ),
            (
                "text\n\n\u{2014} a AAAA\n".to_string(),
                NoteError::InvalidSignatureLength {
                    max: SIGNATURE_BYTES_MAX,
                },
            ),
            // Non-canonical base64: trailing bits set in the last character.
            (
                "text\n\n\u{2014} a AAAAAAB=\n".to_string(),
                NoteError::InvalidBase64,
            ),
            (
                "text\n\n\u{2014} a AAAAAAA\n".to_string(),
                NoteError::InvalidBase64,
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(
                Note::parse(input.as_bytes()).as_ref(),
                Err(expected),
                "input {input:?}"
            );
        }
        assert_eq!(Note::parse(&[0xff, b'\n', b'\n']), Err(NoteError::NotUtf8));
    }

    #[test]
    fn note_text_may_contain_blank_lines() {
        let input = "a\n\nb\n\n\u{2014} k AAAAAAA=\n";
        let note = Note::parse(input.as_bytes()).unwrap();
        assert_eq!(note.text, "a\n\nb\n");
    }

    #[test]
    fn signature_and_size_limits_are_enforced() {
        let mut input = String::from("text\n\n");
        for i in 0..=NOTE_SIGNATURES_MAX {
            input.push_str(&format!("\u{2014} k{i} AAAAAAA=\n"));
        }
        assert_eq!(
            Note::parse(input.as_bytes()),
            Err(NoteError::TooManySignatures {
                max: NOTE_SIGNATURES_MAX
            })
        );
        let huge = vec![b'a'; NOTE_BYTES_MAX + 1];
        assert!(matches!(
            Note::parse(&huge),
            Err(NoteError::TooLarge { .. })
        ));
    }
}
