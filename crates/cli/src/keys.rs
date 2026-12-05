//! Entry signing keys: generate, store, load, and sign the policy envelope.
//!
//! A signing key file is JSON (`arbor-signing-key`, version 1) holding the
//! 32-byte secret. A public key is one line, `p256:<x||y hex>` or
//! `ed25519:<hex>`, which policies list as allowed signers.

use arbor_policy::{EntryBuilder, SignerKey};
use arbor_proof_file::{hex, unhex};
use serde::{Deserialize, Serialize};

const KEY_FILE_FORMAT: &str = "arbor-signing-key";
const KEY_FILE_VERSION: u32 = 1;
/// Largest key file or public key text accepted, in bytes.
pub const KEY_TEXT_BYTES_MAX: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Scheme {
    /// ECDSA P-256 over SHA-256, low s: HSMs and cloud KMS keys.
    P256,
    /// Ed25519 (strict verification): service keys.
    Ed25519,
}

impl Scheme {
    pub fn name(self) -> &'static str {
        match self {
            Scheme::P256 => "p256",
            Scheme::Ed25519 => "ed25519",
        }
    }
}

/// A key that signs entries.
pub enum EntrySigner {
    P256(p256::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    format: String,
    version: u32,
    scheme: String,
    secret: String,
    public: String,
}

impl EntrySigner {
    /// A fresh key from OS randomness.
    pub fn generate(scheme: Scheme) -> Result<EntrySigner, String> {
        // A random 32-byte string is a valid P-256 scalar except with
        // probability about 2^-32; retry a bounded number of times.
        for _ in 0..8 {
            let mut secret = [0u8; 32];
            getrandom::getrandom(&mut secret).map_err(|e| format!("OS randomness: {e}"))?;
            if let Ok(signer) = EntrySigner::from_secret(scheme, &secret) {
                return Ok(signer);
            }
        }
        Err("could not generate a valid key".into())
    }

    pub fn from_secret(scheme: Scheme, secret: &[u8; 32]) -> Result<EntrySigner, String> {
        Ok(match scheme {
            Scheme::P256 => EntrySigner::P256(
                p256::ecdsa::SigningKey::from_bytes(secret.into())
                    .map_err(|_| "secret is not a valid P-256 scalar".to_string())?,
            ),
            Scheme::Ed25519 => EntrySigner::Ed25519(ed25519_dalek::SigningKey::from_bytes(secret)),
        })
    }

    pub fn scheme(&self) -> Scheme {
        match self {
            EntrySigner::P256(_) => Scheme::P256,
            EntrySigner::Ed25519(_) => Scheme::Ed25519,
        }
    }

    /// The key a policy allowlists.
    pub fn public_key(&self) -> SignerKey {
        match self {
            EntrySigner::P256(key) => {
                let point = key.verifying_key().to_encoded_point(false);
                let mut xy = [0u8; 64];
                xy.copy_from_slice(&point.as_bytes()[1..]);
                SignerKey::P256(xy)
            }
            EntrySigner::Ed25519(key) => SignerKey::Ed25519(key.verifying_key().to_bytes()),
        }
    }

    /// Sign an entry envelope and return the leaf bytes.
    pub fn sign(&self, entry: &EntryBuilder) -> Vec<u8> {
        let leaf = entry.build(&self.public_key().id(), |message| self.sign_bytes(message));
        assert!(arbor_policy::Entry::parse(&leaf).is_ok());
        leaf
    }

    /// An entry this key will vouch for in a manifest instead of signing it:
    /// its signer ID with an all-zero signature.
    pub fn pending(&self, entry: &EntryBuilder) -> Vec<u8> {
        let leaf = entry.build(&self.public_key().id(), |_| [0; 64]);
        assert!(arbor_policy::Entry::parse(&leaf).is_ok());
        leaf
    }

    /// Sign raw bytes: an entry envelope's or a manifest's signed message.
    pub fn sign_bytes(&self, message: &[u8]) -> [u8; 64] {
        match self {
            EntrySigner::P256(key) => {
                use p256::ecdsa::signature::Signer as _;
                let signature: p256::ecdsa::Signature = key.sign(message);
                // The policy accepts only low-s signatures.
                arbor_policy::rules::p256::normalize_s(&signature.to_bytes().into())
            }
            EntrySigner::Ed25519(key) => {
                use ed25519_dalek::Signer as _;
                key.sign(message).to_bytes()
            }
        }
    }

    pub fn to_file_json(&self) -> String {
        let secret = match self {
            EntrySigner::P256(key) => key.to_bytes().to_vec(),
            EntrySigner::Ed25519(key) => key.to_bytes().to_vec(),
        };
        let file = KeyFile {
            format: KEY_FILE_FORMAT.into(),
            version: KEY_FILE_VERSION,
            scheme: self.scheme().name().into(),
            secret: hex(&secret),
            public: format_public_key(&self.public_key()),
        };
        let mut json = serde_json::to_string_pretty(&file).expect("serializable");
        json.push('\n');
        json
    }

    pub fn from_file_json(text: &str) -> Result<EntrySigner, String> {
        if text.len() > KEY_TEXT_BYTES_MAX {
            return Err("key file is too large".into());
        }
        let file: KeyFile =
            serde_json::from_str(text).map_err(|e| format!("not an arbor signing key: {e}"))?;
        if file.format != KEY_FILE_FORMAT || file.version != KEY_FILE_VERSION {
            return Err(format!(
                "unsupported key file {} version {}",
                file.format, file.version
            ));
        }
        let scheme = match file.scheme.as_str() {
            "p256" => Scheme::P256,
            "ed25519" => Scheme::Ed25519,
            other => return Err(format!("unknown key scheme {other:?}")),
        };
        let secret: [u8; 32] = unhex(&file.secret)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or("secret is not 32 bytes of hex")?;
        let signer = EntrySigner::from_secret(scheme, &secret)?;
        if format_public_key(&signer.public_key()) != file.public {
            return Err("key file's public key does not match its secret".into());
        }
        Ok(signer)
    }
}

/// `p256:<128 hex>`, `secp256k1:<128 hex>`, or `ed25519:<64 hex>`.
pub fn format_public_key(key: &SignerKey) -> String {
    match key {
        SignerKey::P256(xy) => format!("p256:{}", hex(xy)),
        SignerKey::Secp256k1(xy) => format!("secp256k1:{}", hex(xy)),
        SignerKey::Ed25519(key) => format!("ed25519:{}", hex(key)),
    }
}

/// Parse a public key: `p256:<hex>` (64-byte x||y, 65-byte SEC1
/// uncompressed, or 33-byte compressed), `ed25519:<hex>`, a PEM
/// `PUBLIC KEY` (P-256, as cloud KMS exports it), or an arbor signing key
/// file (its public half).
pub fn parse_public_key(text: &str) -> Result<SignerKey, String> {
    if text.len() > KEY_TEXT_BYTES_MAX {
        return Err("public key text is too large".into());
    }
    let text = text.trim();
    if text.starts_with("-----BEGIN PUBLIC KEY-----") {
        use p256::pkcs8::DecodePublicKey as _;
        let key = p256::ecdsa::VerifyingKey::from_public_key_pem(text)
            .map_err(|e| format!("PEM is not a P-256 public key: {e}"))?;
        return Ok(p256_key(&key));
    }
    if text.starts_with('{') {
        return Ok(EntrySigner::from_file_json(text)?.public_key());
    }
    let (scheme, encoded) = text
        .split_once(':')
        .ok_or("public key must look like p256:<hex> or ed25519:<hex>")?;
    let bytes = unhex(encoded).ok_or("public key is not hex")?;
    match scheme {
        "ed25519" => {
            let key: [u8; 32] = bytes.try_into().map_err(|_| "Ed25519 keys are 32 bytes")?;
            ed25519_dalek::VerifyingKey::from_bytes(&key)
                .map_err(|_| "not a valid Ed25519 public key")?;
            Ok(SignerKey::Ed25519(key))
        }
        "p256" => {
            let sec1 = if bytes.len() == 64 {
                [&[0x04], bytes.as_slice()].concat()
            } else {
                bytes
            };
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|_| "not a valid P-256 public key")?;
            Ok(p256_key(&key))
        }
        // Allowlist only: the CLI does not generate or sign with secp256k1 keys.
        "secp256k1" => {
            let xy: [u8; 64] = bytes
                .try_into()
                .map_err(|_| "secp256k1 keys are 64 bytes, x || y")?;
            arbor_policy::rules::secp256k1::Key::parse(&xy)
                .ok_or("not a valid secp256k1 public key")?;
            Ok(SignerKey::Secp256k1(xy))
        }
        other => Err(format!("unknown key scheme {other:?}")),
    }
}

fn p256_key(key: &p256::ecdsa::VerifyingKey) -> SignerKey {
    let point = key.to_encoded_point(false);
    let mut xy = [0u8; 64];
    xy.copy_from_slice(&point.as_bytes()[1..]);
    SignerKey::P256(xy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_files_round_trip_and_sign_valid_entries() {
        for scheme in [Scheme::P256, Scheme::Ed25519] {
            let signer = EntrySigner::generate(scheme).unwrap();
            let loaded = EntrySigner::from_file_json(&signer.to_file_json()).unwrap();
            assert_eq!(loaded.public_key(), signer.public_key());
            let public = format_public_key(&signer.public_key());
            assert_eq!(parse_public_key(&public).unwrap(), signer.public_key());

            let policy = arbor_policy::Policy {
                signer: Some(arbor_policy::SignerRule::new(vec![signer.public_key()])),
                ..arbor_policy::Policy::new("example.com/keys")
            };
            let leaf =
                loaded.sign(&EntryBuilder::new(policy.origin_id(), 1, 5).field(1, b"x".to_vec()));
            let result = arbor_policy::check_batch(
                &policy.encode(),
                arbor_policy::State::default(),
                &[0; 32],
                &[1; 32],
                arbor_policy::Window::ANY,
                &[leaf],
            );
            assert!(result.is_ok(), "{scheme:?}: {result:?}");
        }
    }

    #[test]
    fn tampered_key_file_is_rejected() {
        let signer = EntrySigner::generate(Scheme::Ed25519).unwrap();
        let other = EntrySigner::generate(Scheme::Ed25519).unwrap();
        let json = signer.to_file_json().replace(
            &format_public_key(&signer.public_key()),
            &format_public_key(&other.public_key()),
        );
        assert!(EntrySigner::from_file_json(&json).is_err());
    }

    #[test]
    fn p256_public_key_forms_agree() {
        let EntrySigner::P256(key) = EntrySigner::generate(Scheme::P256).unwrap() else {
            unreachable!()
        };
        let compressed = hex(key.verifying_key().to_encoded_point(true).as_bytes());
        let uncompressed = hex(key.verifying_key().to_encoded_point(false).as_bytes());
        use p256::pkcs8::EncodePublicKey as _;
        let pem = key
            .verifying_key()
            .to_public_key_pem(p256::pkcs8::LineEnding::LF)
            .unwrap();
        let a = parse_public_key(&format!("p256:{compressed}")).unwrap();
        let b = parse_public_key(&format!("p256:{uncompressed}")).unwrap();
        let c = parse_public_key(&pem).unwrap();
        assert_eq!(a, b);
        assert_eq!(b, c);
        assert!(parse_public_key("p256:00").is_err());
        assert!(parse_public_key("rsa:00").is_err());
    }
}
