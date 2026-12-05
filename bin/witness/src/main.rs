//! Arbor tlog-witness server (<https://c2sp.org/tlog-witness>).
//!
//! Push mode: logs POST checkpoints with consistency proofs to `/add-checkpoint`.
//! Pull mode: `--follow ORIGIN=URL` fetches a tile log's checkpoint, builds the
//! consistency proof from tiles, and cosigns it, so logs that do not call this
//! witness (public CT, Rekor v2) can be witnessed too. Monitors read cosigned
//! checkpoints at `GET /<sha256(origin) hex>/checkpoint`.
//!
//! Attesting (`--verifier-key` and `--policy`): `POST /arbor/attest-checkpoint`
//! takes an add-checkpoint body plus Arbor proof files, verifies the proofs
//! with arbor-verify, and returns the cosignatures and a signed attestation
//! that the growth followed an allowed policy. `--require-proof ORIGIN` makes
//! the witness cosign that log's growth only this way. Monitors read the
//! latest attestation at `GET /<sha256(origin) hex>/attestation`.
//!
//! ```sh
//! arbor-witness keygen /var/lib/arbor-witness/key        # once
//! arbor-witness serve --name witness.example/w1 --key /var/lib/arbor-witness/key \
//!   --store /var/lib/arbor-witness/state \
//!   --log-vkey 'example.com/log/testdata+33d7b496+AeHTu4Q3hEIMHNqc6fASMsq3rKNx280NI+oO5xCFkkSx'
//! ```
//!
//! `arbor-witness attest --log-url URL --log-vkey VKEY --witness-url URL --proofs DIR` sends
//! an operator's proof files to an attesting witness.
//!
//! This binary is the only place the witness reads the wall clock.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arbor_tiles::{
    CheckpointVerifier, EntryFormat, HttpFetcher, TileLog, VerifierKey, WitnessPolicy,
};
use arbor_witness::attest::JoltVerifier;
use arbor_witness::feed::{feed_once, FeedOutcome};
use arbor_witness::{
    AddError, AttestConfig, DirectoryStore, Witness, WitnessKeys, ADD_CHECKPOINT_BYTES_MAX,
    ATTEST_REQUEST_BYTES_MAX,
};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as UrlPath, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use clap::{Parser, Subcommand};
use tracing::{info, warn};

/// Key file: an Ed25519 seed and an ML-DSA-44 seed, 32 bytes each.
const KEY_FILE_BYTES: usize = 64;
/// Most logs followed in pull mode.
const FOLLOWED_LOGS_MAX: usize = 64;

#[derive(Parser)]
#[command(name = "arbor-witness", about = "C2SP tlog-witness server")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Write a new key file (Ed25519 and ML-DSA-44 seeds) and print its vkeys.
    Keygen {
        path: PathBuf,
        #[arg(long)]
        name: Option<String>,
    },
    /// Print the vkeys of an existing key file: cosigners, then the attestation key.
    Vkeys {
        path: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// Serve the witness.
    Serve(Box<Serve>),
    /// Send an operator's proof files to an attesting witness: for each proof
    /// whose anchor checkpoint is exactly where it ends, POST the checkpoint,
    /// a consistency proof built from tiles, and the proofs since the
    /// witness's stored size to `/arbor/attest-checkpoint`.
    Attest(Attest),
}

#[derive(Parser)]
struct Attest {
    /// The log's tlog-tiles monitoring URL.
    #[arg(long)]
    log_url: String,
    /// The log's Ed25519 vkey; its name is the origin.
    #[arg(long)]
    log_vkey: String,
    /// The attesting witness's base URL.
    #[arg(long)]
    witness_url: String,
    /// Directory of `arbor-proof` files (what `arbor prove --out-dir` writes).
    #[arg(long)]
    proofs: PathBuf,
    /// Bearer token file for a witness that requires `submit` (see `serve --auth-config`).
    #[arg(long)]
    witness_token_file: Option<PathBuf>,
    /// CA (PEM) for an https:// witness URL with a private CA.
    #[arg(long)]
    witness_ca: Option<PathBuf>,
}

#[derive(Parser)]
struct Serve {
    #[arg(long, default_value = "[::]:7380")]
    listen: String,
    /// Witness name, such as witness.example.com/w1.
    #[arg(long)]
    name: String,
    /// Key file from `keygen` (for --signer file).
    #[arg(long, required_if_eq("signer", "file"))]
    key: Option<PathBuf>,
    /// Where the Ed25519 keys live: `file` (development), `pkcs11` (an HSM), or
    /// `gcp-kms` (Google Cloud KMS). With an HSM or KMS, ML-DSA-44 cosigning is off.
    #[arg(long, value_enum, default_value_t = SignerKind::File)]
    signer: SignerKind,
    /// PKCS#11 module, such as /usr/lib/softhsm/libsofthsm2.so.
    #[arg(long, required_if_eq("signer", "pkcs11"))]
    pkcs11_module: Option<PathBuf>,
    /// PKCS#11 token label.
    #[arg(long, required_if_eq("signer", "pkcs11"))]
    pkcs11_token: Option<String>,
    /// File holding the token's user PIN (a mounted secret).
    #[arg(long, required_if_eq("signer", "pkcs11"))]
    pkcs11_pin_file: Option<PathBuf>,
    /// Label of the Ed25519 key pair that cosigns checkpoints.
    #[arg(long, default_value = "arbor-witness-cosign")]
    pkcs11_cosign_label: String,
    /// Label of the Ed25519 key pair that signs attestations (must differ).
    #[arg(long, default_value = "arbor-witness-attest")]
    pkcs11_attest_label: String,
    /// Cloud KMS key version that cosigns: projects/…/cryptoKeyVersions/N (EC_SIGN_ED25519).
    #[arg(long, required_if_eq("signer", "gcp-kms"))]
    gcp_kms_cosign_key: Option<String>,
    /// Cloud KMS key version that signs attestations (must differ).
    #[arg(long, required_if_eq("signer", "gcp-kms"))]
    gcp_kms_attest_key: Option<String>,
    /// Directory for per-log state.
    #[arg(long)]
    store: PathBuf,
    /// Also cosign with ML-DSA-44.
    #[arg(long, default_value_t = true)]
    mldsa: bool,
    /// A log's Ed25519 vkey (signature type 0x01); its key name is the origin.
    #[arg(long = "log-vkey")]
    log_vkeys: Vec<String>,
    /// A Static CT log: ORIGIN=BASE64(DER SubjectPublicKeyInfo) from the CT log list.
    #[arg(long = "log-ct")]
    log_cts: Vec<String>,
    /// Pull mode: ORIGIN=MONITORING_URL of a configured log to follow.
    #[arg(long = "follow")]
    follows: Vec<String>,
    /// Seconds between pull-mode fetches.
    #[arg(long, default_value_t = 60)]
    follow_interval_s: u64,
    /// Arbor verifier key file (arbor_verify::Verifier::key_bytes). Enables attesting.
    #[arg(long)]
    verifier_key: Option<PathBuf>,
    /// An allowed policy ID (hex SHA-256 of the canonical policy encoding).
    #[arg(long = "policy")]
    policies: Vec<String>,
    /// A log whose growth is cosigned only with a valid append proof.
    #[arg(long = "require-proof")]
    require_proof: Vec<String>,
    /// TLS certificate chain (PEM). Without it, the witness serves plaintext HTTP.
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// TLS private key (PEM) for --tls-cert.
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Who may call which endpoint (crates/auth): POSTs need `submit`, checkpoint and
    /// attestation reads need `read`; /metrics stays open. Without it, all are open.
    #[arg(long)]
    auth_config: Option<PathBuf>,
    /// Allow bearer tokens over plaintext HTTP, behind a TLS-terminating proxy.
    #[arg(long, default_value_t = false)]
    auth_allow_plaintext: bool,
}

/// The role each witness endpoint needs.
fn witness_roles(method: &axum::http::Method, path: &str) -> Option<arbor_auth::Role> {
    if path == "/metrics" {
        return None;
    }
    Some(if method == axum::http::Method::POST {
        arbor_auth::Role::Submit
    } else {
        arbor_auth::Role::Read
    })
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    arbor_auth::tls::install_crypto_provider();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    match Args::parse().command {
        Command::Keygen { path, name } => keygen(&path, name.as_deref()),
        Command::Vkeys { path, name } => print_vkeys(&load_keys(&path, &name, true)?),
        Command::Serve(serve) => run(*serve).await,
        Command::Attest(attest) => send_attestations(attest).await,
    }
}

fn keygen(path: &Path, name: Option<&str>) -> Result<(), Box<dyn std::error::Error>> {
    if path.exists() {
        return Err(format!("{} exists; refusing to overwrite a key", path.display()).into());
    }
    let mut seeds = [0u8; KEY_FILE_BYTES];
    aws_lc_rs::rand::fill(&mut seeds).map_err(|_| "no OS randomness")?;
    std::fs::write(path, seeds)?;
    let keys = load_keys(path, name.unwrap_or("witness.example/unnamed"), true)?;
    print_vkeys(&keys)
}

fn print_vkeys(keys: &WitnessKeys) -> Result<(), Box<dyn std::error::Error>> {
    for key in keys.verifier_keys() {
        println!("{}", key.to_vkey().expect("cosigner keys encode"));
    }
    let attestation = keys.attestation_key().verifier_key();
    println!("{}", attestation.to_vkey().expect("Ed25519 keys encode"));
    Ok(())
}

fn load_keys(
    path: &Path,
    name: &str,
    mldsa: bool,
) -> Result<WitnessKeys, Box<dyn std::error::Error>> {
    let bytes = std::fs::read(path)?;
    let seeds: [u8; KEY_FILE_BYTES] = bytes
        .try_into()
        .map_err(|_| format!("key file must be {KEY_FILE_BYTES} bytes"))?;
    let ed25519: [u8; 32] = seeds[..32].try_into().expect("32 bytes");
    let mldsa44: [u8; 32] = seeds[32..].try_into().expect("32 bytes");
    Ok(WitnessKeys::from_seeds(
        name,
        ed25519,
        mldsa.then_some(mldsa44),
    )?)
}

fn log_verifiers(
    serve: &Serve,
) -> Result<Vec<(CheckpointVerifier, EntryFormat)>, Box<dyn std::error::Error>> {
    let mut logs = Vec::with_capacity(serve.log_vkeys.len() + serve.log_cts.len());
    for vkey in &serve.log_vkeys {
        let key = VerifierKey::parse_vkey(vkey)?;
        let origin = key.name.clone();
        logs.push((
            CheckpointVerifier::new(&origin, vec![key], WitnessPolicy::none())?,
            EntryFormat::TlogTiles,
        ));
    }
    for entry in &serve.log_cts {
        let (origin, spki) = entry
            .split_once('=')
            .ok_or("--log-ct takes ORIGIN=BASE64")?;
        let key = VerifierKey::rfc6962(origin, &BASE64.decode(spki)?)?;
        logs.push((
            CheckpointVerifier::new(origin, vec![key], WitnessPolicy::none())?,
            EntryFormat::StaticCt,
        ));
    }
    Ok(logs)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum SignerKind {
    File,
    Pkcs11,
    GcpKms,
}

/// The witness's keys from wherever --signer says they live. HSM and KMS signers are
/// wrapped in `Checked`: each signature is verified before the witness uses it.
fn witness_keys(serve: &Serve) -> Result<WitnessKeys, Box<dyn std::error::Error>> {
    use arbor_witness::Checked;
    let (cosigner, attestor): (
        Box<dyn arbor_witness::Ed25519Signer>,
        Box<dyn arbor_witness::Ed25519Signer>,
    ) = match serve.signer {
        SignerKind::File => {
            let path = serve.key.as_deref().ok_or("--signer file needs --key")?;
            return load_keys(path, &serve.name, serve.mldsa);
        }
        SignerKind::Pkcs11 => {
            let pin = std::fs::read_to_string(
                serve.pkcs11_pin_file.as_ref().ok_or("--pkcs11-pin-file")?,
            )?;
            let token = arbor_witness::pkcs11::Token::open(
                serve.pkcs11_module.as_ref().ok_or("--pkcs11-module")?,
                serve.pkcs11_token.as_deref().ok_or("--pkcs11-token")?,
                pin.trim(),
            )?;
            (
                Box::new(Checked::new(token.signer(&serve.pkcs11_cosign_label)?)?),
                Box::new(Checked::new(token.signer(&serve.pkcs11_attest_label)?)?),
            )
        }
        SignerKind::GcpKms => {
            use arbor_witness::gcp_kms::{Endpoints, GcpKmsSigner};
            let open = |name: &Option<String>| -> Result<_, Box<dyn std::error::Error>> {
                let name = name
                    .as_deref()
                    .ok_or("--gcp-kms-cosign-key and --gcp-kms-attest-key")?;
                Ok(Checked::new(GcpKmsSigner::open(
                    name,
                    Endpoints::default(),
                )?)?)
            };
            (
                Box::new(open(&serve.gcp_kms_cosign_key)?),
                Box::new(open(&serve.gcp_kms_attest_key)?),
            )
        }
    };
    if serve.mldsa {
        info!("ML-DSA-44 cosigning is off: its key is not held by the HSM or KMS");
    }
    Ok(WitnessKeys::from_signers(
        &serve.name,
        cosigner,
        attestor,
        None,
    )?)
}

type AppWitness = Arc<Witness<DirectoryStore>>;

async fn run(serve: Serve) -> Result<(), Box<dyn std::error::Error>> {
    arbor_witness::metrics::init();
    let keys = witness_keys(&serve)?;
    for key in keys.verifier_keys() {
        info!(
            vkey = key.to_vkey().expect("cosigner keys encode"),
            "witness key"
        );
    }
    let logs = log_verifiers(&serve)?;
    let mut followed = Vec::with_capacity(serve.follows.len());
    if serve.follows.len() > FOLLOWED_LOGS_MAX {
        return Err(format!("more than {FOLLOWED_LOGS_MAX} --follow logs").into());
    }
    for entry in &serve.follows {
        let (origin, url) = entry.split_once('=').ok_or("--follow takes ORIGIN=URL")?;
        let (verifier, format) = logs
            .iter()
            .find(|(v, _)| v.origin() == origin)
            .ok_or_else(|| format!("--follow {origin}: no --log-vkey or --log-ct for it"))?;
        followed.push(TileLog::new(
            HttpFetcher::new(url)?,
            verifier.clone(),
            *format,
        ));
    }
    let verifiers = logs.into_iter().map(|(v, _)| v).collect();
    let mut witness = Witness::new(keys, verifiers, DirectoryStore::open(&serve.store)?)?;
    if let Some(config) = attest_config(&serve)? {
        witness = witness.with_attestation(config)?;
        let key = witness.attestation_key().verifier_key();
        info!(
            vkey = key.to_vkey().expect("Ed25519 keys encode"),
            "attestation key"
        );
    } else if !serve.policies.is_empty() || !serve.require_proof.is_empty() {
        return Err("--policy and --require-proof need --verifier-key".into());
    }
    let witness: AppWitness = Arc::new(witness);

    for log in followed {
        let witness = witness.clone();
        let interval = Duration::from_secs(serve.follow_interval_s.max(1));
        tokio::spawn(async move {
            loop {
                match feed_once(&log, &witness, now_s()).await {
                    Ok(FeedOutcome::Cosigned { size_old, size_new }) => {
                        info!(
                            origin = log.verifier_origin(),
                            size_old, size_new, "cosigned"
                        )
                    }
                    Ok(outcome) => warn!(origin = log.verifier_origin(), ?outcome, "not cosigned"),
                    Err(error) => warn!(origin = log.verifier_origin(), %error, "follow failed"),
                }
                tokio::time::sleep(interval).await;
            }
        });
    }

    let app = Router::new()
        .route("/add-checkpoint", post(add_checkpoint))
        .route("/arbor/attest-checkpoint", post(attest_checkpoint))
        .route("/metrics", get(|| async { arbor_metrics::encode() }))
        .route("/:origin_hash/checkpoint", get(checkpoint))
        .route("/:origin_hash/attestation", get(attestation))
        .layer(DefaultBodyLimit::max(
            ATTEST_REQUEST_BYTES_MAX.max(ADD_CHECKPOINT_BYTES_MAX),
        ))
        .with_state(witness);
    let app = match &serve.auth_config {
        Some(path) => {
            let policy = arbor_auth::Policy::load(path)?;
            arbor_auth::tls::check_transport(
                &policy,
                serve.tls_cert.is_some(),
                serve.auth_allow_plaintext,
            )?;
            let auth = arbor_auth::http::HttpAuth::new(policy, witness_roles);
            app.layer(axum::middleware::from_fn_with_state(
                auth,
                arbor_auth::http::middleware,
            ))
        }
        None => app,
    };
    let addr: std::net::SocketAddr = serve.listen.parse()?;
    info!(
        listen = serve.listen,
        tls = serve.tls_cert.is_some(),
        auth = serve.auth_config.is_some(),
        "witness serving"
    );
    match (&serve.tls_cert, &serve.tls_key) {
        (Some(cert), Some(key)) => {
            let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await?;
            axum_server::bind_rustls(addr, tls)
                .serve(app.into_make_service())
                .await?;
        }
        _ => axum::serve(tokio::net::TcpListener::bind(addr).await?, app).await?,
    }
    Ok(())
}

fn attest_config(serve: &Serve) -> Result<Option<AttestConfig>, Box<dyn std::error::Error>> {
    let Some(path) = &serve.verifier_key else {
        return Ok(None);
    };
    let verifier = JoltVerifier::from_key_bytes(&std::fs::read(path)?)?;
    info!(
        key_id = arbor_witness::AppendVerifier::key_id(&verifier),
        "append proof verifier key"
    );
    let mut policies = Vec::with_capacity(serve.policies.len());
    for policy in &serve.policies {
        policies.push(arbor_proof_file::unhex_hash(policy).ok_or("--policy takes 64 hex digits")?);
    }
    Ok(Some(AttestConfig {
        verifier: Box::new(verifier),
        policies,
        require_proof: serve.require_proof.clone(),
    }))
}

/// Most proof files `attest` reads.
const ATTEST_FILES_MAX: usize = 4096;
/// Most bytes of a witness reply `attest` prints or parses.
const ATTEST_REPLY_BYTES_MAX: usize = 1 << 20;

async fn send_attestations(attest: Attest) -> Result<(), Box<dyn std::error::Error>> {
    let key = VerifierKey::parse_vkey(&attest.log_vkey)?;
    let origin = key.name.clone();
    let verifier = CheckpointVerifier::new(&origin, vec![key], WitnessPolicy::none())?;
    let log = TileLog::new(
        HttpFetcher::new(&attest.log_url)?,
        verifier,
        EntryFormat::TlogTiles,
    );
    log.set_now(now_s());
    let head = log.checkpoint().await?;
    let files = read_proof_files(&attest.proofs)?;
    let witness = attest.witness_url.trim_end_matches('/');
    let http = attest_client(&attest)?;
    let origin_hash: String = {
        use sha2::{Digest, Sha256};
        Sha256::digest(origin.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let stored = http
        .get(format!("{witness}/{origin_hash}/checkpoint"))
        .send()
        .await?;
    let mut size_old = if stored.status() == StatusCode::NOT_FOUND.as_u16() {
        0
    } else {
        let note = stored.error_for_status()?.bytes().await?;
        let note = arbor_tiles::Note::parse(&note)?;
        arbor_tiles::Checkpoint::parse_text(&note.text)?.size
    };
    let mut pending: Vec<arbor_proof_file::ProofFile> = Vec::new();
    for file in files {
        if file.statement.tree_size_new <= size_old {
            continue;
        }
        let size_new = file.statement.tree_size_new;
        let anchor_note = match &file.anchor {
            Some(arbor_proof_file::Anchor::Checkpoint { note, .. }) => note.clone(),
            _ => return Err(format!("proof ending at {size_new} has no checkpoint anchor").into()),
        };
        pending.push(file);
        let parsed = arbor_tiles::Note::parse(anchor_note.as_bytes())?;
        if arbor_tiles::Checkpoint::parse_text(&parsed.text)?.size != size_new {
            continue; // Attest at a later proof whose anchor is exactly its end.
        }
        assert!(size_new <= head.size());
        let proof = arbor_log::LogBackend::consistency_proof(&log, size_old, size_new).await?;
        let request = arbor_witness::AddRequest {
            size_old,
            proof: proof.hashes,
            checkpoint: anchor_note.into_bytes(),
        };
        let body = arbor_witness::attest_request_body(&request, &pending);
        let reply = http
            .post(format!("{witness}/arbor/attest-checkpoint"))
            .body(body)
            .send()
            .await?;
        let status = reply.status();
        let text = reply.text().await?;
        let text = &text[..text.len().min(ATTEST_REPLY_BYTES_MAX)];
        if !status.is_success() {
            return Err(format!("attest {size_old} -> {size_new}: HTTP {status}: {text}").into());
        }
        println!(
            "attested {size_old} -> {size_new} with {} proofs",
            pending.len()
        );
        size_old = size_new;
        pending.clear();
    }
    if !pending.is_empty() {
        println!(
            "{} proofs left: no checkpoint anchor ends where they do",
            pending.len()
        );
    }
    Ok(())
}

fn read_proof_files(
    dir: &Path,
) -> Result<Vec<arbor_proof_file::ProofFile>, Box<dyn std::error::Error>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let is_proof = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".arbor-proof.json"));
        if !is_proof {
            continue;
        }
        if files.len() == ATTEST_FILES_MAX {
            return Err(format!("more than {ATTEST_FILES_MAX} proof files").into());
        }
        let bytes = std::fs::read(&path)?;
        files.push(
            arbor_proof_file::ProofFile::from_json(&bytes)
                .map_err(|e| format!("{}: {e}", path.display()))?,
        );
    }
    files.sort_by_key(|f| f.statement.tree_size_old);
    Ok(files)
}

fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs()
}

async fn add_checkpoint(State(witness): State<AppWitness>, body: Bytes) -> Response {
    // Signing and the store's fsync block; keep them off the async workers.
    let result = tokio::task::spawn_blocking(move || witness.add_checkpoint(&body, now_s())).await;
    respond(result, "text/plain; charset=utf-8")
}

async fn attest_checkpoint(State(witness): State<AppWitness>, body: Bytes) -> Response {
    // Proof verification takes seconds of CPU.
    let result =
        tokio::task::spawn_blocking(move || witness.attest_checkpoint(&body, now_s())).await;
    respond(result, "application/json")
}

fn respond(
    result: Result<Result<Vec<u8>, AddError>, tokio::task::JoinError>,
    content_type: &'static str,
) -> Response {
    match result {
        Ok(Ok(body)) => {
            (StatusCode::OK, [(header::CONTENT_TYPE, content_type)], body).into_response()
        }
        Ok(Err(AddError::Conflict { size_stored })) => (
            StatusCode::CONFLICT,
            [(header::CONTENT_TYPE, "text/x.tlog.size")],
            format!("{size_stored}\n"),
        )
            .into_response(),
        Ok(Err(error)) => {
            let status = StatusCode::from_u16(error.http_status()).expect("valid status");
            (status, format!("{error}\n")).into_response()
        }
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{error}\n")).into_response(),
    }
}

async fn checkpoint(
    State(witness): State<AppWitness>,
    UrlPath(origin_hash): UrlPath<String>,
) -> Response {
    serve_note(witness.monitored_checkpoint(&origin_hash))
}

async fn attestation(
    State(witness): State<AppWitness>,
    UrlPath(origin_hash): UrlPath<String>,
) -> Response {
    serve_note(witness.monitored_attestation(&origin_hash))
}

fn serve_note(note: Result<Option<Vec<u8>>, arbor_witness::StoreError>) -> Response {
    match note {
        Ok(Some(note)) => {
            ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], note).into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{error}\n")).into_response(),
    }
}

/// The HTTP client `attest` uses: the witness's private CA, and its bearer token.
fn attest_client(attest: &Attest) -> Result<reqwest::Client, Box<dyn std::error::Error>> {
    let mut builder = reqwest::Client::builder();
    if let Some(ca) = &attest.witness_ca {
        let pem = arbor_auth::tls::read_pem(ca)?;
        builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
    }
    if let Some(path) = &attest.witness_token_file {
        let token = String::from_utf8(arbor_auth::tls::read_pem(path)?)?;
        let mut value =
            reqwest::header::HeaderValue::from_str(&format!("Bearer {}", token.trim()))?;
        value.set_sensitive(true);
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(reqwest::header::AUTHORIZATION, value);
        builder = builder.default_headers(headers);
    }
    Ok(builder.build()?)
}
