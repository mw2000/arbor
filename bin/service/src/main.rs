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
//!
//! # Follow a C2SP tile log (Tessera, Sunlight, Rekor v2) and write to it with Tessera's /add:
//! arbor-service-bin --tiles-url http://localhost:2025/ --tiles-add-url http://localhost:2025/ \
//!   --tiles-vkey 'example.com/log/testdata+33d7b496+AeHTu4Q3hEIMHNqc6fASMsq3rKNx280NI+oO5xCFkkSx'
//! ```
//!
//! With `--tiles-url`, every checkpoint must carry the log's signature and, with
//! `--witness-vkey`, cosignatures from `--witness-quorum` of the listed witnesses.
//!
//! `GET /healthz` on `--http-listen` returns 200 when the last sync succeeded recently and the
//! log never contradicted verified history, else 503. `GET /metrics` serves Prometheus text.

mod backend;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arbor_server::node::{self, Node, NodeConfig};
use arbor_server::proto::arbor_server::ArborServer;
use arbor_server::{metrics, now_ms, run_worker, ArborService, Health, JoltProver};
use arbor_store::SqliteStore;
use arbor_tiles::{
    CheckpointVerifier, EntryFormat, ExactWriter, HttpFetcher, SystemClock, TesseraWriter, TileLog,
    VerifierKey, WitnessPolicy,
};
use arbor_trillian::TrillianBackend;
use arbor_verify::Verifier;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use backend::{Backend, Writer};
use clap::Parser;
use tonic::transport::Server;
use tracing::info;

// The engine's default witness budget must fit the guest's private-input region.
const _: () = assert!(node::PROOF_JOB_WITNESS_BYTES_DEFAULT < guest::WITNESS_BYTES_MAX);

#[derive(Parser, Debug)]
#[command(
    name = "arbor-service-bin",
    about = "Arbor transparency log gRPC server"
)]
struct Args {
    /// gRPC listen address.
    #[arg(long, default_value = "[::1]:50051")]
    listen: String,

    /// TLS certificate chain (PEM) for the gRPC listener. Without it, gRPC is plaintext.
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// TLS private key (PEM) for --tls-cert.
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// CA (PEM) for mTLS client certificates; callers may still use tokens instead.
    #[arg(long)]
    tls_client_ca: Option<PathBuf>,
    /// Who may call which RPCs (crates/auth). Without it, every caller may call everything.
    #[arg(long)]
    auth_config: Option<PathBuf>,
    /// Allow bearer tokens over plaintext gRPC, for a TLS-terminating proxy or mesh.
    #[arg(long, default_value_t = false)]
    auth_allow_plaintext: bool,

    /// HTTP listen address for /healthz and /metrics.
    #[arg(long, default_value = "[::1]:9090")]
    http_listen: String,

    /// Trillian log server gRPC endpoint.
    #[arg(long, default_value = "http://localhost:8090")]
    trillian_endpoint: String,

    /// Trillian log tree ID. Required unless --create-tree is set.
    #[arg(long)]
    log_id: Option<i64>,

    /// Create a new Trillian log tree on first start instead of using --log-id. Idempotent: a
    /// store already bound to a tree reuses it, so restarts keep the same log.
    #[arg(long, default_value_t = false)]
    create_tree: bool,

    /// Follow a C2SP tlog-tiles log at this monitoring URL prefix instead of Trillian.
    #[arg(long, requires = "tiles_vkey", conflicts_with_all = ["log_id", "create_tree"])]
    tiles_url: Option<String>,

    /// The tile log's Ed25519 note verifier key. Its key name is the log's origin.
    #[arg(long)]
    tiles_vkey: Option<String>,

    /// Submit leaves with Tessera's `POST <url>/add`. Without it the tile log is read-only.
    #[arg(long, requires = "tiles_url")]
    tiles_add_url: Option<String>,

    /// After an /add whose outcome is unknown (a timeout), wait this long for the write to
    /// land before proving it absent and resending. Must exceed the log's worst-case
    /// sequencing delay; Tessera POSIX batches every second.
    #[arg(long, default_value_t = arbor_tiles::exact::AMBIGUITY_WINDOW_MS_DEFAULT, requires = "tiles_add_url")]
    tiles_add_ambiguity_ms: u64,

    /// A witness cosigner vkey (Ed25519 or ML-DSA-44) whose cosignatures count toward
    /// --witness-quorum. Repeatable.
    #[arg(long = "witness-vkey", requires = "tiles_url")]
    witness_vkeys: Vec<String>,

    /// How many of the --witness-vkey witnesses must cosign each checkpoint. Default: all.
    #[arg(long, requires = "tiles_url")]
    witness_quorum: Option<usize>,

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

    /// Most leaves one proof job covers; larger batches become chained proofs. Default: 256,
    /// or 35 with --policy (35 P-256-signed entries fit a 2^24-cycle proof; 36 need 2^25).
    #[arg(long)]
    proof_job_leaves_max: Option<u64>,

    /// Policy file (from `arbor policy create`). Every entry this service submits is checked
    /// against it, and each proof of our entries proves it, chaining the private state.
    #[arg(long)]
    policy: Option<PathBuf>,

    /// Earliest entry timestamp the policy accepts (public in every statement).
    #[arg(long, default_value_t = 0, requires = "policy")]
    policy_not_before: u64,

    /// Latest entry timestamp the policy accepts (public in every statement).
    #[arg(long, default_value_t = u64::MAX, requires = "policy")]
    policy_not_after: u64,

    /// Most witness bytes one proof job holds (the guest's private input is 1 MiB).
    #[arg(long, default_value_t = node::PROOF_JOB_WITNESS_BYTES_DEFAULT)]
    proof_job_witness_bytes_max: u64,

    /// Report /healthz degraded when a signed manifest stays open longer than this: its signer
    /// likely died mid-batch, and the head will never be fully signed. Off by default.
    #[arg(long, requires = "policy", value_parser = clap::value_parser!(u64).range(1..))]
    manifest_open_max_seconds: Option<u64>,

    /// Milliseconds between engine worker ticks.
    #[arg(long, default_value_t = 250)]
    worker_poll_ms: u64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    arbor_auth::tls::install_crypto_provider();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    metrics::init();

    let args = Args::parse();
    let store = SqliteStore::open(&args.store_path)
        .map_err(|e| format!("failed to open store {}: {e}", args.store_path))?;
    let bound_log = store.bound_log()?;

    // /healthz answers from here on: 503 ("no successful sync yet") while the log is still
    // unreachable or Jolt preprocessing runs, so a supervisor sees the service as not ready
    // instead of a closed port or a crash loop.
    let health = Arc::new(Health::new(
        args.manifest_open_max_seconds.map(|seconds| seconds * 1000),
    ));
    let http_addr: std::net::SocketAddr = args.http_listen.parse()?;
    let router = axum::Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(|| async { metrics_text() }))
        .with_state(Arc::clone(&health));
    let http_listener = tokio::net::TcpListener::bind(http_addr).await?;
    info!(%http_addr, "serving /healthz and /metrics");
    tokio::spawn(async move { axum::serve(http_listener, router).await });

    let (backend, writer, log_identity) = match &args.tiles_url {
        Some(url) => connect_tiles(&args, url).await?,
        None => connect_trillian(&args, bound_log.as_deref()).await?,
    };
    store
        .bind_log(&log_identity)
        .map_err(|e| format!("refusing to start: {e}"))?;
    info!(path = args.store_path, log = log_identity, "store ready");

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

    let policy = match &args.policy {
        Some(path) => Some(load_policy(
            path,
            args.policy_not_before,
            args.policy_not_after,
        )?),
        None => None,
    };
    let proof_job_leaves_max = args.proof_job_leaves_max.unwrap_or(match policy {
        Some(_) => node::POLICY_PROOF_JOB_LEAVES_DEFAULT,
        None => node::PROOF_JOB_LEAVES_DEFAULT,
    });
    if proof_job_leaves_max == 0 || proof_job_leaves_max > node::PROOF_JOB_LEAVES_MAX {
        return Err(format!(
            "--proof-job-leaves-max must be 1..={}",
            node::PROOF_JOB_LEAVES_MAX
        )
        .into());
    }
    if args.proof_job_witness_bytes_max > node::PROOF_JOB_WITNESS_BYTES_DEFAULT
        || args.proof_job_witness_bytes_max < node::PROOF_JOB_WITNESS_BYTES_MIN
    {
        return Err(format!(
            "--proof-job-witness-bytes-max must be {}..={}",
            node::PROOF_JOB_WITNESS_BYTES_MIN,
            node::PROOF_JOB_WITNESS_BYTES_DEFAULT
        )
        .into());
    }
    let config = NodeConfig {
        proof_job_leaves_max,
        proof_job_witness_bytes_max: args.proof_job_witness_bytes_max,
        policy,
        proof_lease_ms: node::PROOF_LEASE_MS_DEFAULT,
    };
    info!(?config, "engine limits");

    let node = Arc::new(Node::new(
        backend,
        writer,
        store,
        JoltProver::new(jolt_prover),
        config,
    ));
    tokio::spawn(run_worker(
        Arc::clone(&node),
        Arc::clone(&health),
        Duration::from_millis(args.worker_poll_ms),
        1,
    ));

    let addr = args.listen.parse()?;
    let tls = arbor_auth::tls::server_tls(
        args.tls_cert.as_deref(),
        args.tls_key.as_deref(),
        args.tls_client_ca.as_deref(),
    )?;
    let policy = match &args.auth_config {
        Some(path) => {
            let policy = arbor_auth::Policy::load(path)?;
            arbor_auth::tls::check_transport(&policy, tls.is_some(), args.auth_allow_plaintext)?;
            Some(policy)
        }
        None => None,
    };
    info!(%addr, tls = tls.is_some(), auth = policy.is_some(), "starting Arbor gRPC server");
    let mut server = Server::builder();
    if let Some(tls) = tls {
        server = server.tls_config(tls)?;
    }
    // No --auth-config: an identity layer, so every caller may call everything (as before).
    let auth = tower::util::option_layer(policy.map(arbor_auth::grpc::AuthLayer::new));
    server
        .layer(auth)
        .add_service(ArborServer::new(ArborService::new(node, verifier)))
        .serve(addr)
        .await?;
    Ok(())
}

/// A backend, its writer, and the log identity the store is bound to.
type Connected = (Backend, Writer, String);

/// `bound_log` is the log the store already belongs to. With --create-tree, a store bound to a
/// Trillian tree reuses that tree (checking it still serves a signed root), so restarting with
/// the same flags is idempotent; only a fresh store gets a new tree.
async fn connect_trillian(
    args: &Args,
    bound_log: Option<&str>,
) -> Result<Connected, Box<dyn std::error::Error>> {
    let bound_tree = bound_log
        .and_then(|identity| identity.strip_prefix("trillian:"))
        .map(|id| id.parse::<i64>())
        .transpose()
        .map_err(|e| format!("store's bound Trillian tree ID: {e}"))?;
    let endpoint = args.trillian_endpoint.as_str();
    let backend = match (args.create_tree, args.log_id) {
        (true, _) => match bound_tree {
            Some(log_id) => {
                let backend = retry_log_connect("Trillian tree", || async {
                    let backend = TrillianBackend::connect(endpoint, log_id).await?;
                    arbor_log::LogBackend::latest_root(&backend).await?;
                    Ok::<_, arbor_log::LogError>(backend)
                })
                .await
                .map_err(|e| {
                    format!(
                        "refusing to start: the store belongs to Trillian tree {log_id}, which \
                         this Trillian no longer serves ({e}); use a new --store-path for a new tree"
                    )
                })?;
                info!(log_id, "--create-tree: reusing the store's tree");
                backend
            }
            // A create whose reply was lost and is retried leaves an empty, unused tree; the
            // store binds only the tree this call returns.
            None => {
                retry_log_connect("Trillian tree creation", || {
                    TrillianBackend::create_tree(endpoint)
                })
                .await?
            }
        },
        (false, Some(log_id)) => {
            retry_log_connect("Trillian", || TrillianBackend::connect(endpoint, log_id)).await?
        }
        (false, None) => {
            return Err("one of --log-id, --create-tree, or --tiles-url must be specified".into())
        }
    };
    info!(
        log_id = backend.log_id(),
        endpoint = args.trillian_endpoint,
        "connected to Trillian"
    );
    let identity = format!("trillian:{}", backend.log_id());
    Ok((
        Backend::Trillian(backend.clone()),
        Writer::Trillian(backend),
        identity,
    ))
}

async fn connect_tiles(args: &Args, url: &str) -> Result<Connected, Box<dyn std::error::Error>> {
    let vkey = args
        .tiles_vkey
        .as_deref()
        .expect("clap requires --tiles-vkey");
    let log_key = VerifierKey::parse_vkey(vkey).map_err(|e| format!("--tiles-vkey: {e}"))?;
    if log_key.is_cosigner() {
        return Err("--tiles-vkey is a witness cosigner key, not a log key".into());
    }
    let mut witnesses = Vec::with_capacity(args.witness_vkeys.len());
    for vkey in &args.witness_vkeys {
        witnesses.push(VerifierKey::parse_vkey(vkey).map_err(|e| format!("--witness-vkey: {e}"))?);
    }
    let quorum = args.witness_quorum.unwrap_or(witnesses.len());
    if quorum == 0 && !witnesses.is_empty() {
        return Err("--witness-quorum 0 would ignore every --witness-vkey".into());
    }
    let policy =
        WitnessPolicy::new(witnesses, quorum).map_err(|e| format!("witness policy: {e}"))?;
    let origin = log_key.name.clone();
    let verifier = CheckpointVerifier::new(&origin, vec![log_key], policy)
        .map_err(|e| format!("checkpoint verifier: {e}"))?;
    let log = Arc::new(TileLog::new(
        HttpFetcher::new(url)?,
        verifier,
        EntryFormat::TlogTiles,
    ));
    // Started before the node syncs: its baseline checkpoint bounds where a write left in
    // flight by a previous process can land (see arbor_tiles::exact).
    let writer = match &args.tiles_add_url {
        Some(add_url) => {
            let adder = TesseraWriter::new(add_url)?;
            Writer::Tessera(
                retry_log_connect("tile log checkpoint", || {
                    ExactWriter::start(
                        adder.clone(),
                        Arc::clone(&log),
                        SystemClock,
                        args.tiles_add_ambiguity_ms,
                    )
                })
                .await?,
            )
        }
        None => Writer::ReadOnly,
    };
    info!(
        origin,
        url,
        add_url = args.tiles_add_url.as_deref().unwrap_or("(read-only)"),
        witnesses = args.witness_vkeys.len(),
        quorum,
        "following tile log"
    );
    Ok((Backend::Tiles(log), writer, format!("tlog-tiles:{vkey}")))
}

/// Attempts to reach the log at startup before giving up: about 8 minutes with the backoff
/// below, long enough for a log started alongside the service, short enough that a wrong
/// endpoint or a deleted tree still ends in an error.
const LOG_CONNECT_ATTEMPTS_MAX: u32 = 20;
const LOG_CONNECT_DELAY_MS_MIN: u64 = 1_000;
const LOG_CONNECT_DELAY_MS_MAX: u64 = 30_000;

/// Runs `attempt` until it succeeds, waiting 1 s, 2 s, 4 s, ... (at most 30 s) between
/// failures, and returns the last error after `LOG_CONNECT_ATTEMPTS_MAX` attempts.
async fn retry_log_connect<T, E, F, Fut>(what: &str, mut attempt: F) -> Result<T, E>
where
    E: std::fmt::Display,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, E>>,
{
    let mut delay_ms = LOG_CONNECT_DELAY_MS_MIN;
    for number in 1..=LOG_CONNECT_ATTEMPTS_MAX {
        match attempt().await {
            Ok(value) => return Ok(value),
            Err(error) if number == LOG_CONNECT_ATTEMPTS_MAX => return Err(error),
            Err(error) => {
                tracing::warn!(
                    what,
                    attempt = number,
                    retry_in_ms = delay_ms,
                    %error,
                    "log unreachable at startup; /healthz reports not ready"
                );
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                delay_ms = (delay_ms * 2).min(LOG_CONNECT_DELAY_MS_MAX);
            }
        }
    }
    unreachable!("the last attempt returns");
}

/// Largest policy file the service reads.
const POLICY_FILE_BYTES_MAX: u64 = 64 * 1024;

fn load_policy(
    path: &std::path::Path,
    not_before: u64,
    not_after: u64,
) -> Result<node::PolicyConfig, Box<dyn std::error::Error>> {
    let length = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if length > POLICY_FILE_BYTES_MAX {
        return Err(format!("{} is too large for a policy", path.display()).into());
    }
    let policy_bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let policy = arbor_policy::Policy::decode(&policy_bytes)
        .map_err(|e| format!("{}: not a canonical policy: {e:?}", path.display()))?;
    if not_before > not_after {
        return Err("--policy-not-before is after --policy-not-after".into());
    }
    info!(policy_id = %hex(&policy.id().0), not_before, not_after, "policy loaded");
    Ok(node::PolicyConfig {
        policy_bytes,
        window: arbor_policy::Window {
            not_before,
            not_after,
        },
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

async fn healthz(State(health): State<Arc<Health>>) -> (StatusCode, String) {
    match health.check(now_ms()) {
        Ok(()) => (StatusCode::OK, format!("ok\n{}", health.details())),
        Err(reason) => (
            StatusCode::SERVICE_UNAVAILABLE,
            format!("{reason}\n{}", health.details()),
        ),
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
    // Deterministic, public Dory setup; never a random per-machine one.
    arbor_verify::dory_setup::install_pinned()?;
    let shared = guest::preprocess_shared_prove_append(&mut program)
        .map_err(|e| format!("shared preprocessing failed: {e}"))?;
    let prover_pp = guest::preprocess_prover_prove_append(shared);
    let verifier = Verifier::from_preprocessing(
        guest::verifier_preprocessing_from_prover_prove_append(&prover_pp),
    );
    info!(key_id = %verifier.key_id()?, "append proof verifier key");
    // A key other than the pinned one means another guest build or Dory setup: its proofs
    // would not verify for auditors, so refuse to start rather than feed the chain.
    verifier.check_pinned().map_err(|error| {
        format!(
            "refusing to start: {error}. This binary's guest ELF or Dory setup differs from \
             the pinned build; rebuild from this source tree with the pinned toolchain"
        )
    })?;

    let jolt_prover: BoxedProverFn = Box::new(guest::build_prover_prove_append(program, prover_pp));
    Ok((jolt_prover, verifier))
}
