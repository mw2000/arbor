//! The Google Cloud KMS signer against a stand-in for the metadata server and the KMS
//! REST API (it speaks the same JSON; a real key needs a GCP project).
#![cfg(feature = "gcp-kms")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use arbor_witness::gcp_kms::{Endpoints, GcpKmsSigner};
use arbor_witness::{Checked, Ed25519Signer, SignerError};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::{SigningKey, Verifier as _};

const NAME: &str = "projects/p/locations/global/keyRings/r/cryptoKeys/witness/cryptoKeyVersions/1";

struct Fake {
    url: String,
    token_fetches: Arc<AtomicUsize>,
}

/// Serves the metadata token, the public key of `reported`, and signatures by `signing`.
fn fake_google(reported: SigningKey, signing: SigningKey) -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let token_fetches = Arc::new(AtomicUsize::new(0));
    let fetches = Arc::clone(&token_fetches);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let path = line.split(' ').nth(1).unwrap().to_string();
            let (mut length, mut auth) = (0usize, String::new());
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).unwrap();
                if header.trim().is_empty() {
                    break;
                }
                let (key, value) = header.split_once(':').unwrap();
                match key.to_ascii_lowercase().as_str() {
                    "content-length" => length = value.trim().parse().unwrap(),
                    "authorization" => auth = value.trim().to_string(),
                    _ => {}
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let reply = if path.ends_with("/token") {
                fetches.fetch_add(1, Ordering::SeqCst);
                serde_json::json!({ "access_token": "tok", "expires_in": 3600, "token_type": "Bearer" })
            } else if auth != "Bearer tok" {
                serde_json::json!({ "error": "unauthenticated" })
            } else if path.ends_with("/publicKey") {
                let mut der = vec![
                    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
                ];
                der.extend_from_slice(&reported.verifying_key().to_bytes());
                let pem = format!(
                    "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                    BASE64.encode(der)
                );
                serde_json::json!({ "pem": pem, "algorithm": "EC_SIGN_ED25519", "name": NAME })
            } else if path.ends_with(":asymmetricSign") {
                let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let data = BASE64.decode(request["data"].as_str().unwrap()).unwrap();
                let signature = ed25519_dalek::Signer::sign(&signing, &data).to_bytes();
                serde_json::json!({ "signature": BASE64.encode(signature), "name": NAME })
            } else {
                serde_json::json!({})
            };
            let text = reply.to_string();
            let status = if reply.get("error").is_some() {
                "401 Unauthorized"
            } else {
                "200 OK"
            };
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                text.len()
            )
            .unwrap();
        }
    });
    Fake { url, token_fetches }
}

fn endpoints(fake: &Fake) -> Endpoints {
    Endpoints {
        kms: fake.url.clone(),
        metadata_token: format!(
            "{}/computeMetadata/v1/instance/service-accounts/default/token",
            fake.url
        ),
    }
}

#[test]
fn signs_with_a_kms_key_and_caches_the_token() {
    let key = SigningKey::from_bytes(&[7; 32]);
    let fake = fake_google(key.clone(), key.clone());
    let signer = Checked::new(GcpKmsSigner::open(NAME, endpoints(&fake)).unwrap()).unwrap();
    assert_eq!(signer.public_key(), key.verifying_key().to_bytes());
    for message in [&b"cosignature/v1\ntime 1\n"[..], b"arbor-attestation/v1\n"] {
        let signature = signer.sign(message).unwrap();
        key.verifying_key()
            .verify(message, &ed25519_dalek::Signature::from_bytes(&signature))
            .unwrap();
    }
    // One token for the public key, the self-test, and both signatures.
    assert_eq!(fake.token_fetches.load(Ordering::SeqCst), 1);
}

#[test]
fn refuses_a_kms_that_signs_with_another_key() {
    let fake = fake_google(
        SigningKey::from_bytes(&[7; 32]),
        SigningKey::from_bytes(&[8; 32]),
    );
    let signer = GcpKmsSigner::open(NAME, endpoints(&fake)).unwrap();
    assert!(matches!(
        Checked::new(signer),
        Err(SignerError::BadSignature)
    ));
    assert!(GcpKmsSigner::open("keys/not-a-version", endpoints(&fake)).is_err());
}
