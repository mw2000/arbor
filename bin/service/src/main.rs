//! Arbor service binary: the engine worker, the gRPC API, and an HTTP endpoint for health and
//! Prometheus metrics.
//!
//! # Usage
//!
//! ```sh
//! # Connect to an existing Trillian log tree:
//! arbor-service-bin --trillian-endpoint http://localhost:8090 --log-id 123456
//!
//! # Create a new Trillian log tree on startup:
//! arbor-service-bin --trillian-endpoint http://localhost:8090 --create-tree
//! ```
//!
//! `GET /healthz` on `--http-listen` returns 200 when the last sync succeeded recently and the
//! log never contradicted verified history, else 503. `GET /metrics` serves Prometheus text.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arbor_server::node::Node;
use arbor_server::proto::arbor_server::ArborServer;
use arbor_server::{metrics, now_ms, run_worker, ArborService, Health, JoltProver};
use arbor_store::SqliteStore;
use arbor_trillian::TrillianBackend;
use arbor_verify::Verifier;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use clap::Parser;
use tonic::transport::Server;
use tracing::info;

#[derive(Parser, Debug)]
#[command(
    name = "arbor-service-bin",
    about = "Arbor transparency log gRPC server"
)]
struct Args {
    /// gRPC listen address.
    #[arg(long, default_value = "[::1]:50051")]
    listen: String,

    /// HTTP listen address for /healthz and /metrics.
    #[arg(long, default_value = "[::1]:9090")]
    http_listen: String,

    /// Trillian log server gRPC endpoint.
    #[arg(long, default_value = "http://localhost:8090")]
    trillian_endpoint: String,

    /// Trillian log tree ID. Required unless --create-tree is set.
    #[arg(long)]
    log_id: Option<i64>,

    /// Create a new Trillian log tree on startup instead of using --log-id.
    #[arg(long, default_value_t = false)]
    create_tree: bool,

    /// Directory for caching the compiled Jolt guest binary.
    /// Used when --precompiled-elf is not set (local development).
    #[arg(long, default_value = "/tmp/arbor-guest-targets")]
    guest_target_dir: String,

    /// Path to a directory containing pre-compiled guest ELF files.
    ///
    /// When set, the server loads the guest program from pre-built ELF files
    /// instead of invoking the `jolt` CLI at startup. This is the recommended
    /// mode for Docker / production deployments.
    ///
    /// Expected files inside the directory:
    ///   - `guest.elf`          – the main guest ELF
    ///   - `guest-advice.elf`   – the compute-advice variant (optional)
    #[arg(long)]
    precompiled_elf: Option<PathBuf>,

    /// Path to the SQLite database holding the checkpoint, jobs, and proofs.
    #[arg(long, default_value = "arbor.db")]
    store_path: String,

    /// Milliseconds between engine worker ticks.
    #[arg(long, default_value_t = 250)]
    worker_poll_ms: u64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    metrics::init();

    let args = Args::parse();
    let backend = match (args.create_tree, args.log_id) {
        (true, _) => TrillianBackend::create_tree(&args.trillian_endpoint).await?,
        (false, Some(log_id)) => TrillianBackend::connect(&args.trillian_endpoint, log_id).await?,
        (false, None) => return Err("either --log-id or --create-tree must be specified".into()),
    };
    info!(
        log_id = backend.log_id(),
        endpoint = args.trillian_endpoint,
        "connected to Trillian"
    );

    // Jolt prover and verifier (expensive one-time preprocessing).
    let (jolt_prover, verifier) = match &args.precompiled_elf {
        Some(elf_dir) => {
            info!(?elf_dir, "loading pre-compiled guest ELF...");
            build_from_precompiled_elf(elf_dir)?
        }
        None => {
            info!(
                target_dir = args.guest_target_dir,
                "compiling guest via jolt CLI..."
            );
            build_from_jolt_compile(&args.guest_target_dir)?
        }
    };
    info!("Jolt prover and verifier ready");

    let store = SqliteStore::open(&args.store_path)
        .map_err(|e| format!("failed to open store {}: {e}", args.store_path))?;
    info!(path = args.store_path, "store ready");

    let node = Arc::new(Node::new(
        backend.clone(),
        backend,
        store,
        JoltProver::new(jolt_prover),
    ));
    let health = Arc::new(Health::default());
    tokio::spawn(run_worker(
        Arc::clone(&node),
        Arc::clone(&health),
        Duration::from_millis(args.worker_poll_ms),
    ));

    let http_addr: std::net::SocketAddr = args.http_listen.parse()?;
    let router = axum::Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(|| async { metrics_text() }))
        .with_state(health);
    let http_listener = tokio::net::TcpListener::bind(http_addr).await?;
    info!(%http_addr, "serving /healthz and /metrics");
    tokio::spawn(async move { axum::serve(http_listener, router).await });

    let addr = args.listen.parse()?;
    info!(%addr, "starting Arbor gRPC server");
    Server::builder()
        .add_service(ArborServer::new(ArborService::new(node, verifier)))
        .serve(addr)
        .await?;
    Ok(())
}

async fn healthz(State(health): State<Arc<Health>>) -> (StatusCode, String) {
    match health.check(now_ms()) {
        Ok(()) => (StatusCode::OK, "ok\n".into()),
        Err(reason) => (StatusCode::SERVICE_UNAVAILABLE, format!("{reason}\n")),
    }
}

fn metrics_text() -> String {
    arbor_metrics::encode()
}

// ---------------------------------------------------------------------------
// Jolt guest program loading
// ---------------------------------------------------------------------------

/// Type alias for the boxed Jolt prover closure.
type BoxedProverFn = Box<arbor_server::ProverFn>;

/// A guest program loaded from pre-built ELF files.
struct PrecompiledGuest {
    elf: Vec<u8>,
    elf_compute_advice: Option<Vec<u8>>,
}

impl jolt_sdk::host::JoltProgramSource for PrecompiledGuest {
    fn get_elf_contents(&self) -> Option<Vec<u8>> {
        Some(self.elf.clone())
    }

    fn get_elf_compute_advice_contents(&self) -> Option<Vec<u8>> {
        self.elf_compute_advice.clone()
    }
}

/// Load pre-compiled guest ELF files from `elf_dir` and build the prover +
/// verifier without needing the `jolt` CLI at runtime.
///
/// Expected files:
///   - `<elf_dir>/guest.elf`          – main guest binary
///   - `<elf_dir>/guest-advice.elf`   – compute-advice variant (optional)
fn build_from_precompiled_elf(
    elf_dir: &std::path::Path,
) -> Result<(BoxedProverFn, Verifier), Box<dyn std::error::Error>> {
    let elf_path = elf_dir.join("guest.elf");
    let advice_path = elf_dir.join("guest-advice.elf");

    let elf = std::fs::read(&elf_path)
        .map_err(|e| format!("failed to read {}: {e}", elf_path.display()))?;
    info!(path = %elf_path.display(), bytes = elf.len(), "loaded guest ELF");

    let elf_compute_advice = if advice_path.exists() {
        let bytes = std::fs::read(&advice_path)
            .map_err(|e| format!("failed to read {}: {e}", advice_path.display()))?;
        info!(path = %advice_path.display(), bytes = bytes.len(), "loaded compute-advice ELF");
        Some(bytes)
    } else {
        info!("no compute-advice ELF found, proceeding without it");
        None
    };

    build_prover_and_verifier(PrecompiledGuest {
        elf,
        elf_compute_advice,
    })
}

/// Compile the guest program via the `jolt` CLI and build the prover + verifier.
/// This is the original flow used for local development.
fn build_from_jolt_compile(
    target_dir: &str,
) -> Result<(BoxedProverFn, Verifier), Box<dyn std::error::Error>> {
    build_prover_and_verifier(guest::compile_prove_append(target_dir))
}

fn build_prover_and_verifier<S>(
    mut program: S,
) -> Result<(BoxedProverFn, Verifier), Box<dyn std::error::Error>>
where
    S: jolt_sdk::host::JoltProgramSource + Send + Sync + 'static,
{
    let shared = guest::preprocess_shared_prove_append(&mut program)
        .map_err(|e| format!("shared preprocessing failed: {e}"))?;
    let prover_pp = guest::preprocess_prover_prove_append(shared);
    let verifier = Verifier::from_preprocessing(
        guest::verifier_preprocessing_from_prover_prove_append(&prover_pp),
    );
    info!(key_id = %verifier.key_id()?, "append proof verifier key");

    let jolt_prover: BoxedProverFn = Box::new(guest::build_prover_prove_append(program, prover_pp));
    Ok((jolt_prover, verifier))
}
