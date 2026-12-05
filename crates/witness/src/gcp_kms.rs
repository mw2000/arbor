//! Ed25519 keys in Google Cloud KMS (feature `gcp-kms`): a `CryptoKeyVersion` with
//! algorithm `EC_SIGN_ED25519` (pure EdDSA), protection level HSM or SOFTWARE.
//!
//! Uses the REST API: `GET …/{version}/publicKey` once at startup, then
//! `POST …/{version}:asymmetricSign` per signature. Access tokens come from the GCE/GKE
//! metadata server (Workload Identity), cached until shortly before they expire.
//! Wrap the signer in [`crate::Checked`] so every signature is verified before use.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::Deserialize;

use crate::signer::{Ed25519Signer, SignerError, MESSAGE_BYTES_MAX};

pub const KMS_ENDPOINT: &str = "https://cloudkms.googleapis.com";
pub const METADATA_TOKEN_URL: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";
/// Longest key version resource name accepted.
pub const KEY_NAME_BYTES_MAX: usize = 512;
/// Largest KMS or metadata response read.
pub const RESPONSE_BYTES_MAX: u64 = 64 * 1024;
/// How long one KMS call may take.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// Refresh a token this long before it expires.
const TOKEN_MARGIN: Duration = Duration::from_secs(60);
/// The DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410), before the 32-byte key.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn unavailable(what: &str, error: impl std::fmt::Display) -> SignerError {
    SignerError::Unavailable(format!("gcp kms {what}: {error}"))
}

/// Where tokens and keys come from; overridable so tests can stand in for Google.
#[derive(Clone, Debug)]
pub struct Endpoints {
    pub kms: String,
    pub metadata_token: String,
}

impl Default for Endpoints {
    fn default() -> Endpoints {
        Endpoints {
            kms: KMS_ENDPOINT.into(),
            metadata_token: METADATA_TOKEN_URL.into(),
        }
    }
}

pub struct GcpKmsSigner {
    /// `projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/V`.
    name: String,
    endpoints: Endpoints,
    agent: ureq::Agent,
    token: Mutex<Option<(String, Instant)>>,
    public: [u8; 32],
}

#[derive(Deserialize)]
struct TokenReply {
    access_token: String,
    expires_in: u64,
}

#[derive(Deserialize)]
struct PublicKeyReply {
    pem: String,
    algorithm: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignReply {
    signature: String,
    name: String,
}

impl GcpKmsSigner {
    pub fn open(name: &str, endpoints: Endpoints) -> Result<GcpKmsSigner, SignerError> {
        let valid = name.len() <= KEY_NAME_BYTES_MAX
            && name.starts_with("projects/")
            && name.contains("/cryptoKeyVersions/")
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b));
        if !valid {
            return Err(unavailable(
                "key name",
                "want projects/…/cryptoKeyVersions/N",
            ));
        }
        let mut signer = GcpKmsSigner {
            name: name.to_string(),
            endpoints,
            agent: ureq::AgentBuilder::new().timeout(CALL_TIMEOUT).build(),
            token: Mutex::new(None),
            public: [0; 32],
        };
        let reply: PublicKeyReply =
            signer.call("GET", &format!("{}/publicKey", signer.name), None)?;
        if reply.algorithm != "EC_SIGN_ED25519" {
            return Err(unavailable(
                "key",
                format!("algorithm is {}, not EC_SIGN_ED25519", reply.algorithm),
            ));
        }
        signer.public = spki_ed25519(&reply.pem)?;
        Ok(signer)
    }

    fn access_token(&self) -> Result<String, SignerError> {
        let mut cached = self.token.lock().expect("token lock");
        if let Some((token, expires)) = cached.as_ref() {
            if Instant::now() + TOKEN_MARGIN < *expires {
                return Ok(token.clone());
            }
        }
        let response = self
            .agent
            .get(&self.endpoints.metadata_token)
            .set("Metadata-Flavor", "Google")
            .call()
            .map_err(|e| unavailable("metadata token", e))?;
        let reply: TokenReply = read_json(response)?;
        let expires = Instant::now() + Duration::from_secs(reply.expires_in);
        *cached = Some((reply.access_token.clone(), expires));
        Ok(reply.access_token)
    }

    fn call<T: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<T, SignerError> {
        let url = format!("{}/v1/{path}", self.endpoints.kms);
        let request = self
            .agent
            .request(method, &url)
            .set("Authorization", &format!("Bearer {}", self.access_token()?));
        let response = match body {
            Some(body) => request.send_json(body),
            None => request.call(),
        }
        .map_err(|e| unavailable(method, e))?;
        read_json(response)
    }
}

fn read_json<T: for<'de> Deserialize<'de>>(response: ureq::Response) -> Result<T, SignerError> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take(RESPONSE_BYTES_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| unavailable("read reply", e))?;
    if bytes.len() as u64 > RESPONSE_BYTES_MAX {
        return Err(unavailable("read reply", "too large"));
    }
    serde_json::from_slice(&bytes).map_err(|e| unavailable("parse reply", e))
}

/// The 32-byte key in an Ed25519 SubjectPublicKeyInfo PEM.
fn spki_ed25519(pem: &str) -> Result<[u8; 32], SignerError> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = BASE64
        .decode(body.trim())
        .map_err(|e| unavailable("public key", e))?;
    match der.strip_prefix(&ED25519_SPKI_PREFIX[..]) {
        Some(key) if key.len() == 32 => Ok(key.try_into().expect("32 bytes")),
        _ => Err(unavailable(
            "public key",
            "not an Ed25519 SubjectPublicKeyInfo",
        )),
    }
}

impl Ed25519Signer for GcpKmsSigner {
    fn public_key(&self) -> [u8; 32] {
        self.public
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignerError> {
        if message.len() > MESSAGE_BYTES_MAX {
            return Err(SignerError::TooLong(message.len()));
        }
        let reply: SignReply = self.call(
            "POST",
            &format!("{}:asymmetricSign", self.name),
            Some(serde_json::json!({ "data": BASE64.encode(message) })),
        )?;
        // A reply for another key version is a misrouted request, not a signature.
        if reply.name != self.name {
            return Err(unavailable("sign", format!("reply is for {}", reply.name)));
        }
        let signature = BASE64
            .decode(reply.signature)
            .map_err(|e| unavailable("sign", e))?;
        signature.try_into().map_err(|_| SignerError::BadSignature)
    }
}
