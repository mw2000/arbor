//! `arbor-prover`: a stateless worker that proves append witnesses for a `RemoteProver`.
//!
//! ```sh
//! arbor-prover --listen 0.0.0.0:7400 --precompiled-elf /opt/arbor/guest \\
//!   --tls-cert worker.pem --tls-key worker.key --tls-client-ca ca.pem --tls-client-name arbor-service
//! ```
//!
//! A witness holds entries and their nonces, so the worker serves mTLS: only a client whose
//! certificate chains to `--tls-client-ca` (and names one `--tls-client-name`, if any are
//! given) can send one. Plaintext needs `--allow-plaintext`.
//!
//! `--http-listen` serves `/healthz`, `/readyz`, and `/metrics` in plaintext (no witness data),
//! from before the minutes of key loading: `/readyz` answers 503 until the key is loaded and
//! checked and the prove port is listening, so Kubernetes can probe without a client
//! certificate.
//!
//! It holds no state between requests. Run as many as you have machines; the node's
//! `--prover-worker` list names them.

// Registers the SHA-256 inlines the guest emits (P-256 and secp256k1 come with arbor-guest).
extern crate jolt_inlines_sha2;

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use arbor_prover::{metrics, worker};
use arbor_server::node::Prover;
use arbor_server::JoltProver;
use clap::Parser;
use tracing::info;

#[derive(Parser)]
struct Args {
    /// Address to serve `POST /prove` and `GET /health` on.
    #[arg(long, default_value = "0.0.0.0:7400")]
    listen: String,
    /// Address to serve `/healthz`, `/readyz`, and `/metrics` on, in plaintext.
    #[arg(long, default_value = "0.0.0.0:9090")]
    http_listen: String,
    /// Directory with `guest.elf` (and optionally `guest-advice.elf`). Without it the guest is
    /// compiled with the `jolt` CLI into `--guest-target-dir`.
    #[arg(long)]
    precompiled_elf: Option<PathBuf>,
    #[arg(long, default_value = "/tmp/arbor-guest-targets")]
    guest_target_dir: String,
    /// The worker's certificate (PEM), checked by clients against its address's host name.
    #[arg(long, requires_all = ["tls_key", "tls_client_ca"])]
    tls_cert: Option<PathBuf>,
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// The CA (PEM) that signs the service's client certificate. Clients without one fail
    /// the handshake.
    #[arg(long, requires = "tls_cert")]
    tls_client_ca: Option<PathBuf>,
    /// A DNS name the client certificate must carry (repeatable). Without any, every
    /// certificate --tls-client-ca signed is accepted.
    #[arg(long = "tls-client-name", requires = "tls_cert")]
    tls_client_names: Vec<String>,
    /// Serve witnesses without TLS. They hold entries and nonces: only on a private,
    /// trusted network, such as a local test.
    #[arg(long, default_value_t = false, conflicts_with = "tls_cert")]
    allow_plaintext: bool,
}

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

fn build<S>(mut program: S) -> Result<JoltProver, Box<dyn std::error::Error>>
where
    S: jolt_sdk::host::JoltProgramSource + Send + Sync + 'static,
{
    // Deterministic, public Dory setup; never a random per-machine one.
    arbor_verify::dory_setup::install_pinned()?;
    let shared = guest::preprocess_shared_prove_append(&mut program)
        .map_err(|e| format!("shared preprocessing failed: {e}"))?;
    let prover_pp = guest::preprocess_prover_prove_append(shared);
    let verifier = arbor_verify::Verifier::from_preprocessing(
        guest::verifier_preprocessing_from_prover_prove_append(&prover_pp),
    );
    // Nodes compare this with their own key; a mismatch means a different guest build.
    info!(key_id = %verifier.key_id()?, "append proof verifier key");
    // A key other than the pinned one means another guest build or Dory setup: its proofs
    // would not verify for auditors, so refuse to start rather than feed the chain.
    verifier.check_pinned().map_err(|error| {
        format!(
            "refusing to start: {error}. This binary's guest ELF or Dory setup differs from \
             the pinned build; rebuild from this source tree with the pinned toolchain"
        )
    })?;
    Ok(JoltProver::new(Box::new(guest::build_prover_prove_append(
        program, prover_pp,
    ))))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();
    if args.tls_client_names.len() > arbor_auth::tls::CLIENT_NAMES_MAX {
        return Err(format!(
            "more than {} --tls-client-name",
            arbor_auth::tls::CLIENT_NAMES_MAX
        )
        .into());
    }
    // Before the minutes of preprocessing, so a missing or bad certificate fails at once.
    let tls = match (&args.tls_cert, &args.tls_key, &args.tls_client_ca) {
        (Some(cert), Some(key), Some(ca)) => Some(Arc::new(worker::WorkerTls {
            config: arbor_auth::tls::prover_server_config(cert, key, ca)?,
            client_names: args.tls_client_names.clone(),
        })),
        _ if args.allow_plaintext => None,
        _ => {
            return Err(
                "witnesses hold entries and nonces: give --tls-cert, --tls-key, and \
                        --tls-client-ca, or --allow-plaintext on a private test network"
                    .into(),
            )
        }
    };
    metrics::init_worker();
    let ready = Arc::new(AtomicBool::new(false));
    let monitoring = TcpListener::bind(&args.http_listen)?;
    let monitoring_ready = Arc::clone(&ready);
    std::thread::spawn(move || worker::serve_monitoring(monitoring, monitoring_ready));
    let prover = match &args.precompiled_elf {
        Some(dir) => {
            let advice = dir.join("guest-advice.elf");
            build(PrecompiledGuest {
                elf: std::fs::read(dir.join("guest.elf"))?,
                elf_compute_advice: advice
                    .exists()
                    .then(|| std::fs::read(&advice))
                    .transpose()?,
            })?
        }
        None => build(guest::compile_prove_append(&args.guest_target_dir))?,
    };
    let listener = TcpListener::bind(&args.listen)?;
    ready.store(true, Ordering::Release);
    metrics::WORKER_READY.set(1);
    info!(tls = tls.is_some(), "serving");
    worker::serve(
        listener,
        Arc::new(move |witness| prover.prove(witness)),
        tls,
    );
    Ok(())
}
