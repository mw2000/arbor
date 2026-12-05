//! Client side: connect to an authenticated Arbor service over TLS and send a bearer
//! token with every call.

use std::path::Path;

use tonic::metadata::{Ascii, MetadataValue};
use tonic::service::Interceptor;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use tonic::{Request, Status};

use crate::tls::read_pem;
use crate::TOKEN_BYTES_MAX;

/// Adds `authorization: Bearer <token>` to each call; without a token, adds nothing.
#[derive(Clone, Default)]
pub struct Bearer(Option<MetadataValue<Ascii>>);

impl Bearer {
    pub fn new(token: Option<&str>) -> Result<Bearer, String> {
        let Some(token) = token else {
            return Ok(Bearer(None));
        };
        if token.is_empty() || token.len() > TOKEN_BYTES_MAX {
            return Err(format!("a token is 1..={TOKEN_BYTES_MAX} bytes"));
        }
        let value = format!("Bearer {token}")
            .parse()
            .map_err(|_| "a token must be printable ASCII".to_string())?;
        Ok(Bearer(Some(value)))
    }

    /// A token from a file (a Kubernetes secret mount), trimmed of surrounding whitespace.
    pub fn from_file(path: Option<&Path>) -> Result<Bearer, String> {
        let Some(path) = path else {
            return Ok(Bearer(None));
        };
        let text = String::from_utf8(read_pem(path)?)
            .map_err(|_| format!("{}: not UTF-8", path.display()))?;
        Bearer::new(Some(text.trim()))
    }
}

impl Interceptor for Bearer {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        if let Some(value) = &self.0 {
            request
                .metadata_mut()
                .insert("authorization", value.clone());
        }
        Ok(request)
    }
}

/// A channel to `url`. An `https` URL needs `ca`, the CA that issued the server's
/// certificate (no system roots are consulted); `identity` is an optional mTLS client
/// certificate and key in PEM.
pub fn endpoint(
    url: &str,
    ca: Option<&Path>,
    identity: Option<(&Path, &Path)>,
) -> Result<Endpoint, String> {
    let mut endpoint = Channel::from_shared(url.to_string()).map_err(|e| e.to_string())?;
    if url.starts_with("https://") {
        let ca = ca.ok_or_else(|| format!("{url}: an https URL needs the server's CA"))?;
        let mut tls = ClientTlsConfig::new().ca_certificate(Certificate::from_pem(read_pem(ca)?));
        if let Some((cert, key)) = identity {
            tls = tls.identity(Identity::from_pem(read_pem(cert)?, read_pem(key)?));
        }
        endpoint = endpoint.tls_config(tls).map_err(|e| e.to_string())?;
    } else if ca.is_some() || identity.is_some() {
        return Err(format!("{url}: TLS options need an https:// URL"));
    }
    Ok(endpoint)
}
