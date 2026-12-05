//! `arbor-prover`: a stateless worker that proves append witnesses for a `RemoteProver`.
//!
//! ```sh
//! arbor-prover --listen 0.0.0.0:7400 --precompiled-elf /opt/arbor/guest
//! ```
//!
//! It holds no state between requests. Run as many as you have machines; the node's
//! `--prover-worker` list names them.

// Registers the SHA-256 inlines the guest emits (P-256 and secp256k1 come with arbor-guest).
extern crate jolt_inlines_sha2;

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;

use arbor_prover::worker;
use arbor_server::node::Prover;
use arbor_server::JoltProver;
use clap::Parser;
use tracing::info;

#[derive(Parser)]
struct Args {
    /// Address to serve `POST /prove` and `GET /health` on.
    #[arg(long, default_value = "0.0.0.0:7400")]
    listen: String,
    /// Directory with `guest.elf` (and optionally `guest-advice.elf`). Without it the guest is
    /// compiled with the `jolt` CLI into `--guest-target-dir`.
    #[arg(long)]
    precompiled_elf: Option<PathBuf>,
    #[arg(long, default_value = "/tmp/arbor-guest-targets")]
    guest_target_dir: String,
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
    worker::serve(listener, Arc::new(move |witness| prover.prove(witness)));
    Ok(())
}
