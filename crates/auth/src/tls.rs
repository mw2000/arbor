//! TLS for the gRPC service: server identity, optional mTLS client CA, and the rule that
//! bearer tokens never travel in plaintext.

use std::path::Path;

use tonic::transport::{Certificate, Identity, ServerTlsConfig};

use crate::Policy;

/// Choose rustls's crypto provider before any TLS use. A binary that links both ring
/// (tonic) and aws-lc-rs (reqwest, axum-server) otherwise panics at the first handshake.
/// aws-lc-rs also offers the post-quantum hybrid key exchange (X25519MLKEM768).
/// Idempotent: a provider already installed stays.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    assert!(rustls::crypto::CryptoProvider::get_default().is_some());
}

/// Largest PEM file read (certificate chains, keys, CA bundles).
pub const PEM_BYTES_MAX: u64 = 1 << 20;

pub fn read_pem(path: &Path) -> Result<Vec<u8>, String> {
    let size = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if size > PEM_BYTES_MAX {
        return Err(format!("{}: over {PEM_BYTES_MAX} bytes", path.display()));
    }
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The server's TLS settings from its flags. No certificate means plaintext, and then a
/// client CA is an error: it would look like mTLS while checking nothing.
pub fn server_tls(
    cert: Option<&Path>,
    key: Option<&Path>,
    client_ca: Option<&Path>,
) -> Result<Option<ServerTlsConfig>, String> {
    let (cert, key) = match (cert, key) {
        (None, None) => {
            if client_ca.is_some() {
                return Err("--tls-client-ca needs --tls-cert and --tls-key".into());
            }
            return Ok(None);
        }
        (Some(cert), Some(key)) => (cert, key),
        _ => return Err("--tls-cert and --tls-key go together".into()),
    };
    let mut config =
        ServerTlsConfig::new().identity(Identity::from_pem(read_pem(cert)?, read_pem(key)?));
    if let Some(ca) = client_ca {
        // Optional: callers may instead use a bearer token, or be anonymous. The policy
        // decides what each may do; a certificate that does not chain to this CA fails the
        // handshake.
        config = config
            .client_ca_root(Certificate::from_pem(read_pem(ca)?))
            .client_auth_optional(true);
    }
    Ok(Some(config))
}

/// Refuse to serve bearer tokens over plaintext unless the operator says the network
/// is private (a sidecar or mesh terminates TLS).
pub fn check_transport(policy: &Policy, tls: bool, allow_plaintext: bool) -> Result<(), String> {
    if policy.uses_tokens() && !tls && !allow_plaintext {
        return Err(
            "the auth config has bearer tokens but TLS is off; add --tls-cert and \
                    --tls-key, or --auth-allow-plaintext behind a TLS-terminating proxy"
                .into(),
        );
    }
    Ok(())
}
