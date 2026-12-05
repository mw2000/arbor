//! The auth layer on a real tonic server over TLS: tokens, mTLS client certificates,
//! roles, and job ownership, with a stand-in for the Arbor service that reports what
//! reached it.

use std::convert::Infallible;
use std::task::{Context, Poll};

use arbor_auth::grpc::AuthLayer;
use arbor_auth::{sha256_hex, JobOwner, Policy};
use http_body_util::{BodyExt, Full};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use tonic::body::BoxBody;
use tonic::server::NamedService;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity, Server};
use tower::Service;

/// Stands in for `ArborServer`: answers OK, echoing the body and the job owner it saw.
#[derive(Clone)]
struct Echo;

impl NamedService for Echo {
    const NAME: &'static str = "arbor.Arbor";
}

impl Service<http::Request<BoxBody>> for Echo {
    type Response = http::Response<BoxBody>;
    type Error = Infallible;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Infallible>> + Send>,
    >;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<BoxBody>) -> Self::Future {
        Box::pin(async move {
            let owner = request.extensions().get::<JobOwner>().map(|o| o.0.clone());
            let body = request.into_body().collect().await.unwrap().to_bytes();
            let response = http::Response::builder()
                .header("grpc-status", "0")
                .header("x-owner", owner.unwrap_or_default())
                .header("x-body-len", body.len().to_string())
                .body(tonic::body::boxed(Full::new(body)))
                .unwrap();
            Ok(response)
        })
    }
}

struct Pki {
    ca_pem: String,
    server: (String, String),
    clients: Vec<(String, String, Vec<u8>)>,
}

fn pki(clients: usize) -> Pki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issue = |name: &str| {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec![name.to_string()])
            .unwrap()
            .signed_by(&key, &ca, &ca_key)
            .unwrap();
        (cert.pem(), key.serialize_pem(), cert.der().to_vec())
    };
    let (server_cert, server_key, _) = issue("localhost");
    Pki {
        ca_pem: ca.pem(),
        server: (server_cert, server_key),
        clients: (0..clients).map(|i| issue(&format!("client{i}"))).collect(),
    }
}

async fn serve(policy: &str, pki: &Pki) -> String {
    arbor_auth::tls::install_crypto_provider();
    let tls = tonic::transport::ServerTlsConfig::new()
        .identity(Identity::from_pem(&pki.server.0, &pki.server.1))
        .client_ca_root(Certificate::from_pem(&pki.ca_pem))
        .client_auth_optional(true);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = Server::builder()
        .tls_config(tls)
        .unwrap()
        .layer(AuthLayer::new(Policy::parse(policy).unwrap()))
        .add_service(Echo);
    tokio::spawn(
        router.serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener)),
    );
    format!("https://localhost:{}", addr.port())
}

async fn connect(url: &str, pki: &Pki, client: Option<usize>) -> Channel {
    let mut tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(&pki.ca_pem))
        .domain_name("localhost");
    if let Some(i) = client {
        tls = tls.identity(Identity::from_pem(&pki.clients[i].0, &pki.clients[i].1));
    }
    let port = url.rsplit(':').next().unwrap();
    Channel::from_shared(format!("https://127.0.0.1:{port}"))
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .unwrap()
}

/// `(grpc-status, owner the service saw)` for one call with a job ID in field 1.
async fn call(
    channel: &mut Channel,
    method: &str,
    token: Option<&str>,
    job_id: &str,
) -> (String, String) {
    let mut message = vec![0x0a, job_id.len() as u8];
    message.extend_from_slice(job_id.as_bytes());
    let mut frame = vec![0];
    frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
    frame.extend_from_slice(&message);
    let frame_len = frame.len();
    let mut request = http::Request::builder()
        .method("POST")
        .uri(format!("https://localhost/arbor.Arbor/{method}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let request = request
        .body(tonic::body::boxed(Full::new(bytes::Bytes::from(frame))))
        .unwrap();
    std::future::poll_fn(|cx| channel.poll_ready(cx))
        .await
        .unwrap();
    let response = channel.call(request).await.unwrap();
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default()
    };
    let status = header("grpc-status");
    if status == "0" {
        // The body reached the service whole.
        assert_eq!(header("x-body-len"), frame_len.to_string());
    }
    (status, header("x-owner"))
}

const OK: &str = "0";
const UNIMPLEMENTED: &str = "12";
const UNAUTHENTICATED: &str = "16";
const PERMISSION_DENIED: &str = "7";

#[tokio::test]
async fn roles_tokens_certificates_and_job_ownership() {
    let pki = pki(3);
    let policy = format!(
        r#"
        anonymous = ["read"]
        [[principal]]
        name = "teller"
        roles = ["submit"]
        token_sha256 = ["{teller}"]
        [[principal]]
        name = "other-bank"
        roles = ["submit"]
        cert_sha256 = ["{other}"]
        [[principal]]
        name = "examiner"
        roles = ["read", "audit"]
        token_sha256 = ["{examiner}"]
        owners = ["teller"]
        [[principal]]
        name = "regulator"
        roles = ["audit", "disclose"]
        cert_sha256 = ["{regulator}"]
        owners = ["*"]
        "#,
        teller = sha256_hex(b"teller-token"),
        examiner = sha256_hex(b"examiner-token"),
        other = sha256_hex(&pki.clients[0].2),
        regulator = sha256_hex(&pki.clients[1].2),
    );
    let url = serve(&policy, &pki).await;
    let mut anonymous = connect(&url, &pki, None).await;
    let mut other_bank = connect(&url, &pki, Some(0)).await;
    let mut regulator = connect(&url, &pki, Some(1)).await;
    let mut unlisted_cert = connect(&url, &pki, Some(2)).await;

    // Public reads are anonymous; submitting is not.
    assert_eq!(call(&mut anonymous, "GetTreeState", None, "").await.0, OK);
    assert_eq!(
        call(&mut anonymous, "SubmitAppend", None, "").await.0,
        UNAUTHENTICATED
    );
    assert_eq!(
        call(&mut unlisted_cert, "SubmitAppend", None, "").await.0,
        UNAUTHENTICATED
    );
    // A wrong token is refused even where anonymous callers are allowed.
    assert_eq!(
        call(&mut anonymous, "GetTreeState", Some("guess"), "")
            .await
            .0,
        UNAUTHENTICATED
    );
    // Unknown methods are refused, never passed through.
    assert_eq!(
        call(&mut anonymous, "Shutdown", None, "").await.0,
        UNIMPLEMENTED
    );

    // Submissions carry the submitter as the job owner: by token and by certificate.
    assert_eq!(
        call(&mut anonymous, "SubmitAppend", Some("teller-token"), "").await,
        (OK.into(), "teller".into())
    );
    assert_eq!(
        call(&mut other_bank, "SubmitAppend", None, "").await,
        (OK.into(), "other-bank".into())
    );
    // The examiner can audit but not submit.
    assert_eq!(
        call(&mut anonymous, "SubmitAppend", Some("examiner-token"), "")
            .await
            .0,
        PERMISSION_DENIED
    );

    let teller_job = "teller~5f0e6f3c-0000-4000-8000-000000000001";
    let other_job = "other-bank~5f0e6f3c-0000-4000-8000-000000000002";
    let legacy_job = "5f0e6f3c-0000-4000-8000-000000000003";
    let cases = [
        // (who, method, job, expected)
        ("teller", "GetReceipt", teller_job, OK),
        ("teller", "GetJobStatus", teller_job, OK),
        ("teller", "GetReceipt", other_job, PERMISSION_DENIED),
        ("teller", "GetJobStatus", legacy_job, PERMISSION_DENIED),
        ("other-bank", "GetReceipt", other_job, OK),
        ("other-bank", "GetJobStatus", teller_job, PERMISSION_DENIED),
        // Audit reaches status for listed owners; receipts need disclose.
        ("examiner", "GetJobStatus", teller_job, OK),
        ("examiner", "GetJobStatus", other_job, PERMISSION_DENIED),
        ("examiner", "GetReceipt", teller_job, PERMISSION_DENIED),
        // "*" reaches every job, including ones from before auth.
        ("regulator", "GetReceipt", other_job, OK),
        ("regulator", "GetJobStatus", legacy_job, OK),
        ("regulator", "GetReceipt", legacy_job, OK),
        ("anonymous", "GetJobStatus", teller_job, UNAUTHENTICATED),
        // A job ID that only looks like the caller's is someone else's.
        (
            "teller",
            "GetReceipt",
            "teller-x~5f0e6f3c",
            PERMISSION_DENIED,
        ),
        (
            "teller",
            "GetReceipt",
            "other-bank~teller~1",
            PERMISSION_DENIED,
        ),
    ];
    for (who, method, job, expected) in cases {
        let (channel, token) = match who {
            "teller" => (&mut anonymous, Some("teller-token")),
            "examiner" => (&mut anonymous, Some("examiner-token")),
            "other-bank" => (&mut other_bank, None),
            "regulator" => (&mut regulator, None),
            _ => (&mut anonymous, None),
        };
        let (status, _) = call(channel, method, token, job).await;
        assert_eq!(status, expected, "{who} {method} {job}");
    }
}

#[tokio::test]
async fn certificates_outside_the_ca_fail_the_handshake() {
    let pki = pki(0);
    let stranger = pki_client_from_other_ca();
    let url = serve("anonymous = [\"read\"]", &pki).await;
    let port = url.rsplit(':').next().unwrap();
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(&pki.ca_pem))
        .domain_name("localhost")
        .identity(Identity::from_pem(&stranger.0, &stranger.1));
    let mut channel = Channel::from_shared(format!("https://127.0.0.1:{port}"))
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect_lazy();
    let request = http::Request::builder()
        .uri("https://localhost/arbor.Arbor/GetTreeState")
        .header("content-type", "application/grpc")
        .body(tonic::body::boxed(Full::new(bytes::Bytes::from_static(&[
            0, 0, 0, 0, 0,
        ]))))
        .unwrap();
    let ready = std::future::poll_fn(|cx| channel.poll_ready(cx)).await;
    let failed = match ready {
        Err(_) => true,
        Ok(()) => channel.call(request).await.is_err(),
    };
    assert!(
        failed,
        "a client certificate from another CA must not connect"
    );
}

fn pki_client_from_other_ca() -> (String, String) {
    let other = pki(1);
    (other.clients[0].0.clone(), other.clients[0].1.clone())
}

#[test]
fn config_errors_are_caught_at_load() {
    let token = sha256_hex(b"t");
    let bad = [
        // Names that could collide with the job ID separator or overflow 64-byte IDs.
        format!("[[principal]]\nname = \"a~b\"\nroles = []\ntoken_sha256 = [\"{token}\"]"),
        format!(
            "[[principal]]\nname = \"{}\"\nroles = []\ntoken_sha256 = [\"{token}\"]",
            "a".repeat(25)
        ),
        format!("[[principal]]\nname = \"Upper\"\nroles = []\ntoken_sha256 = [\"{token}\"]"),
        // No credential; a malformed digest; a typo'd field; a token shared by two principals.
        "[[principal]]\nname = \"a\"\nroles = []".to_string(),
        "[[principal]]\nname = \"a\"\nroles = []\ntoken_sha256 = [\"abc\"]".to_string(),
        format!("[[principal]]\nname = \"a\"\nrole = []\ntoken_sha256 = [\"{token}\"]"),
        format!(
            "[[principal]]\nname = \"a\"\nroles = []\ntoken_sha256 = [\"{token}\"]\n\
             [[principal]]\nname = \"b\"\nroles = []\ntoken_sha256 = [\"{token}\"]"
        ),
        // Anonymous callers own nothing, so they can never audit or disclose.
        "anonymous = [\"disclose\"]".to_string(),
    ];
    for config in bad {
        assert!(Policy::parse(&config).is_err(), "accepted:\n{config}");
    }
}
