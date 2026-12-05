//! The tower layer that authenticates and authorizes every gRPC call to the Arbor
//! service before the handler runs.
//!
//! Credentials: `authorization: Bearer <token>` metadata, or the mTLS client
//! certificate. Unknown methods are refused. For GetJobStatus and GetReceipt the layer
//! reads the job ID from the (small, unary) request body and puts the bytes back.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Buf;
use http_body_util::{BodyExt, Full, Limited};
use tonic::body::BoxBody;
use tonic::transport::server::{TcpConnectInfo, TlsConnectInfo};
use tonic::Status;
use tower::{Layer, Service};
use tracing::warn;

use crate::{Action, Denied, JobOwner, Policy, Role};

/// Largest GetJobStatus or GetReceipt request body read to find the job ID.
pub const JOB_REQUEST_BYTES_MAX: usize = 1024;
const SURFACE: &str = "grpc";

/// What a method needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Role(Role),
    JobStatus,
    Receipt,
}

/// The Arbor service's methods. Anything else is refused.
pub fn method(path: &str) -> Option<Method> {
    let name = path.strip_prefix("/arbor.Arbor/")?;
    Some(match name {
        "QueueLeaves" | "ProveAppend" | "SubmitAppend" => Method::Role(Role::Submit),
        "VerifyAppendProof"
        | "GetInclusionProof"
        | "VerifyInclusionProof"
        | "GetConsistencyProof"
        | "VerifyConsistencyProof"
        | "GetTreeState"
        | "GetStoredProof"
        | "ListStoredProofs" => Method::Role(Role::Read),
        "GetJobStatus" => Method::JobStatus,
        "GetReceipt" => Method::Receipt,
        _ => return None,
    })
}

/// The job ID (field 1, a string) of a GetJobStatus or GetReceipt request in one
/// uncompressed gRPC frame. Protobuf keeps the last value of a repeated singular field,
/// so this does too: authorizing the first while the handler reads the last would let
/// a request name someone else's job.
pub fn job_id_from_frame(frame: &[u8]) -> Option<String> {
    let (&compressed, rest) = frame.split_first()?;
    if compressed != 0 || rest.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes(rest[..4].try_into().ok()?) as usize;
    let mut message = &rest[4..];
    if message.len() != len {
        return None;
    }
    let mut job_id = None;
    while !message.is_empty() {
        let key = varint(&mut message)?;
        let (field, wire) = (key >> 3, key & 7);
        match wire {
            0 => {
                varint(&mut message)?;
            }
            1 => message = message.get(8..)?,
            5 => message = message.get(4..)?,
            2 => {
                let len = usize::try_from(varint(&mut message)?).ok()?;
                let value = message.get(..len)?;
                if field == 1 {
                    job_id = Some(std::str::from_utf8(value).ok()?.to_string());
                }
                message = &message[len..];
            }
            _ => return None,
        }
    }
    // An absent field is the empty string, which names no job.
    Some(job_id.unwrap_or_default())
}

fn varint(input: &mut &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = input.split_first()?;
        *input = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

#[derive(Clone)]
pub struct AuthLayer {
    policy: Arc<Policy>,
}

impl AuthLayer {
    pub fn new(policy: Policy) -> AuthLayer {
        crate::init();
        AuthLayer {
            policy: Arc::new(policy),
        }
    }
}

impl<S> Layer<S> for AuthLayer {
    type Service = Auth<S>;

    fn layer(&self, inner: S) -> Auth<S> {
        Auth {
            inner,
            policy: Arc::clone(&self.policy),
        }
    }
}

#[derive(Clone)]
pub struct Auth<S> {
    inner: S,
    policy: Arc<Policy>,
}

type BoxFuture<T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send>>;

impl<S> Service<http::Request<BoxBody>> for Auth<S>
where
    S: Service<http::Request<BoxBody>, Response = http::Response<BoxBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = http::Response<BoxBody>;
    type Error = S::Error;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: http::Request<BoxBody>) -> Self::Future {
        // The clone is ready only if polled; swap so the ready one serves this call.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let policy = Arc::clone(&self.policy);
        Box::pin(async move {
            match admit(&policy, request).await {
                Ok(request) => inner.call(request).await,
                Err(denied) => {
                    denied.count(SURFACE);
                    Ok(status(denied).into_http())
                }
            }
        })
    }
}

fn status(denied: Denied) -> Status {
    match denied {
        Denied::BadCredentials | Denied::Unauthenticated => {
            Status::unauthenticated(denied.reason())
        }
        Denied::Malformed => Status::invalid_argument(denied.reason()),
        Denied::UnknownMethod => Status::unimplemented(denied.reason()),
        Denied::MissingRole | Denied::NotOwner => Status::permission_denied(denied.reason()),
    }
}

/// Authorize one call; on success return the request to pass on, with its body intact.
async fn admit(
    policy: &Policy,
    request: http::Request<BoxBody>,
) -> Result<http::Request<BoxBody>, Denied> {
    let method = method(request.uri().path()).ok_or(Denied::UnknownMethod)?;
    let bearer = bearer_header(request.headers())?;
    let cert = request
        .extensions()
        .get::<TlsConnectInfo<TcpConnectInfo>>()
        .and_then(|info| info.peer_certs())
        .and_then(|certs| certs.first().map(|c| c.to_vec()));
    let principal = policy.authenticate(bearer.as_deref(), cert.as_deref())?;
    let (parts, body) = request.into_parts();
    let mut request = match method {
        Method::Role(role) => {
            policy.authorize(principal, Action::Call(role))?;
            http::Request::from_parts(parts, body)
        }
        Method::JobStatus | Method::Receipt => {
            let bytes = Limited::new(body, JOB_REQUEST_BYTES_MAX)
                .collect()
                .await
                .map_err(|_| Denied::Malformed)?
                .to_bytes();
            let job_id = job_id_from_frame(bytes.chunk()).ok_or(Denied::Malformed)?;
            let action = if method == Method::JobStatus {
                Action::JobStatus { job_id: &job_id }
            } else {
                Action::Receipt { job_id: &job_id }
            };
            policy.authorize(principal, action).inspect_err(|_| {
                warn!(
                    principal = principal.map(|p| p.name.as_str()),
                    job_id, "job access refused"
                );
            })?;
            http::Request::from_parts(parts, tonic::body::boxed(Full::new(bytes)))
        }
    };
    // Submissions by a known principal are its own jobs.
    if let Some(principal) = principal {
        request
            .extensions_mut()
            .insert(JobOwner(principal.name.clone()));
    }
    Ok(request)
}

/// The bearer token, if any. A malformed authorization header is refused, not ignored.
pub fn bearer_header(headers: &http::HeaderMap) -> Result<Option<String>, Denied> {
    let mut values = headers.get_all(http::header::AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Denied::BadCredentials);
    }
    let text = value.to_str().map_err(|_| Denied::BadCredentials)?;
    let token = text.strip_prefix("Bearer ").ok_or(Denied::BadCredentials)?;
    Ok(Some(token.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(message: &[u8]) -> Vec<u8> {
        let mut out = vec![0];
        out.extend_from_slice(&(message.len() as u32).to_be_bytes());
        out.extend_from_slice(message);
        out
    }

    fn field1(value: &str) -> Vec<u8> {
        let mut out = vec![0x0a, value.len() as u8];
        out.extend_from_slice(value.as_bytes());
        out
    }

    #[test]
    fn job_id_is_the_last_field_1_like_prost() {
        let mut message = field1("alice~1");
        message.extend_from_slice(&[0x10, 0x05]); // index = 5
        message.extend_from_slice(&field1("bob~2"));
        assert_eq!(
            job_id_from_frame(&frame(&message)).as_deref(),
            Some("bob~2")
        );
        assert_eq!(
            job_id_from_frame(&frame(&[0x10, 0x01])).as_deref(),
            Some("")
        );
        // Compressed, truncated, or trailing bytes: refused.
        let mut compressed = frame(&field1("a"));
        compressed[0] = 1;
        assert_eq!(job_id_from_frame(&compressed), None);
        let good = frame(&field1("alice~1"));
        assert_eq!(job_id_from_frame(&good[..good.len() - 1]), None);
        let mut long = good.clone();
        long.push(0);
        assert_eq!(job_id_from_frame(&long), None);
        assert_eq!(job_id_from_frame(&frame(&[0x0a, 0x09, b'a'])), None);
    }

    #[test]
    fn every_service_method_is_mapped() {
        let proto = include_str!("../../server/proto/arbor.proto");
        let rpcs: Vec<&str> = proto
            .lines()
            .filter_map(|line| line.trim().strip_prefix("rpc "))
            .map(|rest| rest.split('(').next().unwrap().trim())
            .collect();
        for rpc in rpcs {
            assert!(
                method(&format!("/arbor.Arbor/{rpc}")).is_some(),
                "{rpc} is unmapped"
            );
        }
        assert_eq!(method("/arbor.Arbor/Shutdown"), None);
        assert_eq!(method("/other.Svc/GetTreeState"), None);
    }
}
