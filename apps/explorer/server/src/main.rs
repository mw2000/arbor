//! Arbor Explorer: a web UI for one transparency log Arbor proves.
//!
//! This server is a relay, not an authority. It fetches the log's checkpoint,
//! the witnesses' cosigned checkpoints and attestations, proof files, and the
//! Arbor service's job and proof state, and hands the bytes to the page. The
//! page checks every signature, cosignature, attestation, Merkle proof,
//! receipt, and Jolt zero-knowledge proof itself in WebAssembly
//! (`apps/explorer/wasm` and `apps/explorer/zk`), against keys the reader
//! pins. A lying server can hide data but not make a check pass.
//!
//! ```sh
//! arbor-explorer --log-url http://localhost:2025/ --log-vkey "$LOG_VKEY" \
//!   --witness w1=http://localhost:7380/ --witness-vkey "$WITNESS_VKEY" --witness-quorum 1 \
//!   --service-grpc http://localhost:50052 --service-http http://localhost:9092 \
//!   --proofs-dir proofs --verifier-key arbor-verifier.key --web-dir apps/explorer/web
//! ```
//!
//! This binary is the only part of the explorer that reads the clock.

mod api;
mod history;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arbor_tiles::{
    CheckpointVerifier, EntryFormat, HttpFetcher, TileLog, VerifierKey, WitnessPolicy,
};
use axum::extract::{Path as UrlPath, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use clap::Parser;
use tracing::info;

/// Most witnesses one explorer follows.
const WITNESSES_MAX: usize = 16;
/// An unreachable service (a dropped SYN) fails the request instead of hanging the page.
const SERVICE_CONNECT_TIMEOUT_MS: u64 = 5_000;
/// Longest one service call may take; GetStoredProof returns at most a few MB.
const SERVICE_REQUEST_TIMEOUT_MS: u64 = 30_000;
/// Files the page is made of. Nothing else under `--web-dir` is served.
const WEB_FILES: [(&str, &str); 6] = [
    ("index.html", "text/html; charset=utf-8"),
    ("app.js", "text/javascript; charset=utf-8"),
    ("zk-worker.js", "text/javascript; charset=utf-8"),
    ("style.css", "text/css; charset=utf-8"),
    ("explorer.wasm", "application/wasm"),
    ("zk.wasm", "application/wasm"),
];

#[derive(Parser, Debug, Clone)]
#[command(name = "arbor-explorer", about = "Arbor Explorer web UI")]
pub struct Args {
    #[arg(long, default_value = "[::]:8080")]
    listen: String,
    /// The log's tlog-tiles monitoring URL.
    #[arg(long)]
    log_url: String,
    /// The log's Ed25519 note vkey (the page's default trust anchor).
    #[arg(long)]
    log_vkey: String,
    /// A witness to poll: NAME=URL. Repeatable.
    #[arg(long = "witness")]
    witnesses: Vec<String>,
    /// A witness cosigner vkey the page trusts by default. Repeatable.
    #[arg(long = "witness-vkey")]
    witness_vkeys: Vec<String>,
    /// Distinct trusted witnesses a checkpoint needs. Default: 1 if any vkey is given.
    #[arg(long)]
    witness_quorum: Option<usize>,
    /// An attesting witness's attestation vkey. Repeatable.
    #[arg(long = "attestation-vkey")]
    attestation_vkeys: Vec<String>,
    /// The Arbor service's gRPC endpoint, for jobs, stored proofs, and receipts.
    #[arg(long)]
    service_grpc: Option<String>,
    /// CA (PEM) for an https:// --service-grpc.
    #[arg(long)]
    service_ca: Option<PathBuf>,
    /// Bearer token file for the service (a principal with `read`, plus `audit` and
    /// `disclose` over the jobs whose receipts this explorer may relay).
    #[arg(long)]
    service_token_file: Option<PathBuf>,
    /// The Arbor service's HTTP endpoint, for /metrics and /healthz.
    #[arg(long)]
    service_http: Option<String>,
    /// A directory of `arbor-proof` files (what `arbor prove --out-dir` writes).
    #[arg(long)]
    proofs_dir: Option<PathBuf>,
    /// The verifier key (`arbor setup --verifier-key-out`), for ZK checks in the browser.
    #[arg(long)]
    verifier_key: Option<PathBuf>,
    /// Demo only: a directory of `arbor-receipt` files the receipt page can load.
    #[arg(long)]
    sample_receipts_dir: Option<PathBuf>,
    /// Relay the service's GetReceipt. A receipt carries the entry's nonce, so
    /// anyone with a job ID can then confirm guesses of that job's entries.
    #[arg(long, default_value_t = false)]
    allow_receipt_lookup: bool,
    /// Directory holding the page files (index.html, app.js, the .wasm files).
    #[arg(long, default_value = "apps/explorer/web")]
    web_dir: PathBuf,
    #[arg(long, default_value_t = 5)]
    poll_interval_s: u64,
    /// Save checkpoint and attestation history here (JSON), and load it at
    /// startup. Default: in memory only.
    #[arg(long)]
    history_path: Option<PathBuf>,
}

pub struct Witness {
    pub name: String,
    pub fetcher: HttpFetcher,
}

pub struct App {
    pub args: Args,
    pub origin: String,
    pub log: HttpFetcher,
    /// Builds consistency proofs from tiles; its verifier only bounds which
    /// tiles may be fetched. The page verifies everything again.
    pub tiles: TileLog<HttpFetcher>,
    pub witnesses: Vec<Witness>,
    pub history: history::History,
    pub service: Option<(tonic::transport::Channel, arbor_auth::client::Bearer)>,
    pub service_http: Option<HttpFetcher>,
    /// SHA-256 of the verifier key file: the page's default pin.
    pub verifier_key_id: Option<String>,
}

pub type AppState = Arc<App>;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    arbor_auth::tls::install_crypto_provider();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();
    let app = Arc::new(build(args).await?);
    tokio::spawn(history::poll_forever(
        Arc::clone(&app),
        Duration::from_secs(app.args.poll_interval_s.max(1)),
    ));

    let router = Router::new()
        .route(
            "/",
            get(|state| web_file(state, UrlPath("index.html".to_string()))),
        )
        .route("/:file", get(web_file))
        .nest("/api", api::router())
        .with_state(Arc::clone(&app));
    let listener = tokio::net::TcpListener::bind(&app.args.listen).await?;
    info!(
        listen = app.args.listen,
        origin = app.origin,
        "explorer serving"
    );
    axum::serve(listener, router).await?;
    Ok(())
}

async fn build(args: Args) -> Result<App, Box<dyn std::error::Error>> {
    let log_key =
        VerifierKey::parse_vkey(&args.log_vkey).map_err(|e| format!("--log-vkey: {e}"))?;
    let origin = log_key.name.clone();
    let verifier = CheckpointVerifier::new(&origin, vec![log_key], WitnessPolicy::none())?;
    if args.witnesses.len() > WITNESSES_MAX {
        return Err(format!("more than {WITNESSES_MAX} --witness").into());
    }
    let mut witnesses = Vec::with_capacity(args.witnesses.len());
    for entry in &args.witnesses {
        let (name, url) = entry.split_once('=').ok_or("--witness takes NAME=URL")?;
        witnesses.push(Witness {
            name: name.to_string(),
            fetcher: HttpFetcher::new(url)?,
        });
    }
    let service = match &args.service_grpc {
        Some(url) => Some((
            arbor_auth::client::endpoint(url, args.service_ca.as_deref(), None)?
                .connect_timeout(Duration::from_millis(SERVICE_CONNECT_TIMEOUT_MS))
                .timeout(Duration::from_millis(SERVICE_REQUEST_TIMEOUT_MS))
                .connect_lazy(),
            arbor_auth::client::Bearer::from_file(args.service_token_file.as_deref())?,
        )),
        None => None,
    };
    let service_http = args
        .service_http
        .as_deref()
        .map(HttpFetcher::new)
        .transpose()?;
    let verifier_key_id = match &args.verifier_key {
        Some(path) => {
            use sha2::{Digest, Sha256};
            Some(arbor_proof_file::hex(&Sha256::digest(std::fs::read(path)?)))
        }
        None => None,
    };
    Ok(App {
        verifier_key_id,
        origin,
        log: HttpFetcher::new(&args.log_url)?,
        tiles: TileLog::new(
            HttpFetcher::new(&args.log_url)?,
            verifier,
            EntryFormat::TlogTiles,
        ),
        witnesses,
        history: history::History::open(args.history_path.clone())?,
        service,
        service_http,
        args,
    })
}

async fn web_file(State(app): State<AppState>, UrlPath(file): UrlPath<String>) -> Response {
    let Some((name, content_type)) = WEB_FILES.iter().find(|(name, _)| *name == file) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match tokio::fs::read(app.args.web_dir.join(name)).await {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, *content_type),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            bytes,
        )
            .into_response(),
        Err(error) => (StatusCode::NOT_FOUND, format!("{name}: {error}\n")).into_response(),
    }
}

pub fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs()
}
