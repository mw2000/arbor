//! TLS for the gRPC service: server identity, optional mTLS client CA, and the rule that
//! bearer tokens never travel in plaintext.

use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::RootCertStore;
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

// ---------------------------------------------------------------------------
// mTLS for the prover worker protocol (synchronous rustls over raw TCP)
// ---------------------------------------------------------------------------

/// Most certificates read from one PEM file (a chain or a CA bundle).
pub const PEM_CERTS_MAX: usize = 16;
/// Most `--tls-client-name` entries a worker accepts.
pub const CLIENT_NAMES_MAX: usize = 16;

fn pem_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let pem = read_pem(path)?;
    let mut certs = Vec::new();
    for cert in CertificateDer::pem_slice_iter(&pem) {
        if certs.len() == PEM_CERTS_MAX {
            return Err(format!(
                "{}: more than {PEM_CERTS_MAX} certificates",
                path.display()
            ));
        }
        certs.push(cert.map_err(|e| format!("{}: {e}", path.display()))?);
    }
    if certs.is_empty() {
        return Err(format!("{}: no certificate", path.display()));
    }
    Ok(certs)
}

fn pem_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    PrivateKeyDer::from_pem_slice(&read_pem(path)?).map_err(|e| format!("{}: {e}", path.display()))
}

fn pem_roots(path: &Path) -> Result<Arc<RootCertStore>, String> {
    let mut roots = RootCertStore::empty();
    for cert in pem_certs(path)? {
        roots
            .add(cert)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    assert!(!roots.is_empty());
    Ok(Arc::new(roots))
}

/// The service's side of the prover protocol: trust workers whose certificates chain to
/// `ca` (checked against each worker address's host name), and present `cert` and `key`.
pub fn prover_client_config(
    ca: &Path,
    cert: &Path,
    key: &Path,
) -> Result<Arc<rustls::ClientConfig>, String> {
    install_crypto_provider();
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(pem_roots(ca)?)
        .with_client_auth_cert(pem_certs(cert)?, pem_key(key)?)
        .map_err(|e| format!("client certificate: {e}"))?;
    Ok(Arc::new(config))
}

/// A worker's side of the prover protocol: present `cert` and `key`, and require a client
/// certificate that chains to `client_ca`. With `client_names`, the certificate must also
/// carry one of them as a DNS name (see [`check_client_name`]).
pub fn prover_server_config(
    cert: &Path,
    key: &Path,
    client_ca: &Path,
) -> Result<Arc<rustls::ServerConfig>, String> {
    install_crypto_provider();
    let verifier = rustls::server::WebPkiClientVerifier::builder(pem_roots(client_ca)?)
        .build()
        .map_err(|e| format!("client CA: {e}"))?;
    let config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(pem_certs(cert)?, pem_key(key)?)
        .map_err(|e| format!("server certificate: {e}"))?;
    Ok(Arc::new(config))
}

/// After a handshake under [`prover_server_config`]: accept the client only if `names` is
/// empty or its end-entity certificate is valid for one of them (a DNS subject alt name).
pub fn check_client_name(
    connection: &rustls::ServerConnection,
    names: &[String],
) -> Result<(), String> {
    assert!(names.len() <= CLIENT_NAMES_MAX);
    if names.is_empty() {
        return Ok(());
    }
    let chain = connection
        .peer_certificates()
        .ok_or("no client certificate")?;
    let leaf = chain.first().ok_or("empty client certificate chain")?;
    let leaf =
        webpki::EndEntityCert::try_from(leaf).map_err(|e| format!("client certificate: {e}"))?;
    for name in names {
        let name = ServerName::try_from(name.as_str()).map_err(|e| format!("{name}: {e}"))?;
        if leaf.verify_is_valid_for_subject_name(&name).is_ok() {
            return Ok(());
        }
    }
    Err(format!("client certificate names none of {names:?}"))
}
