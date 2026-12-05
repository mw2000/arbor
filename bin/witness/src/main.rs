//! Arbor tlog-witness server (<https://c2sp.org/tlog-witness>).
//!
//! Push mode: logs POST checkpoints with consistency proofs to `/add-checkpoint`.
//! Pull mode: `--follow ORIGIN=URL` fetches a tile log's checkpoint, builds the
//! consistency proof from tiles, and cosigns it, so logs that do not call this
//! witness (public CT, Rekor v2) can be witnessed too. Monitors read cosigned
//! checkpoints at `GET /<sha256(origin) hex>/checkpoint`.
//!
//! ```sh
//! arbor-witness keygen /var/lib/arbor-witness/key        # once
//! arbor-witness serve --name witness.example/w1 --key /var/lib/arbor-witness/key \
//!   --store /var/lib/arbor-witness/state \
//!   --log-vkey 'example.com/log/testdata+33d7b496+AeHTu4Q3hEIMHNqc6fASMsq3rKNx280NI+oO5xCFkkSx'
//! ```
//!
//! This binary is the only place the witness reads the wall clock.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arbor_tiles::{
    CheckpointVerifier, EntryFormat, HttpFetcher, TileLog, VerifierKey, WitnessPolicy,
};
use arbor_witness::feed::{feed_once, FeedOutcome};
use arbor_witness::{DirectoryStore, Witness, WitnessKeys, ADD_CHECKPOINT_BYTES_MAX};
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
    /// Serve the witness.
    Serve(Serve),
}

#[derive(Parser)]
struct Serve {
    #[arg(long, default_value = "[::]:7380")]
    listen: String,
    /// Witness name, such as witness.example.com/w1.
    #[arg(long)]
    name: String,
    /// Key file from `keygen`.
    #[arg(long)]
    key: PathBuf,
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
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    match Args::parse().command {
        Command::Keygen { path, name } => keygen(&path, name.as_deref()),
        Command::Serve(serve) => run(serve).await,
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
    for key in keys.verifier_keys() {
        println!("{}", key.to_vkey().expect("cosigner keys encode"));
    }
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

type AppWitness = Arc<Witness<DirectoryStore>>;

async fn run(serve: Serve) -> Result<(), Box<dyn std::error::Error>> {
    let keys = load_keys(&serve.key, &serve.name, serve.mldsa)?;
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
    let witness: AppWitness = Arc::new(Witness::new(
        keys,
        verifiers,
        DirectoryStore::open(&serve.store)?,
    )?);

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
        .route("/:origin_hash/checkpoint", get(checkpoint))
        .layer(DefaultBodyLimit::max(ADD_CHECKPOINT_BYTES_MAX))
        .with_state(witness);
    let listener = tokio::net::TcpListener::bind(&serve.listen).await?;
    info!(listen = serve.listen, "witness serving");
    axum::serve(listener, app).await?;
    Ok(())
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
    match result {
        Ok(Ok(lines)) => (StatusCode::OK, lines).into_response(),
        Ok(Err(arbor_witness::AddError::Conflict { size_stored })) => (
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
    match witness.monitored_checkpoint(&origin_hash) {
        Ok(Some(note)) => {
            ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], note).into_response()
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{error}\n")).into_response(),
    }
}
