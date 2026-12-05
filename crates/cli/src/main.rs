//! `arbor`: run a private, provable audit log without writing Rust.
//!
//! ```text
//! arbor keys generate --scheme p256 --out signer.key
//! arbor policy create --signer signer.pub --time strict --out ledger.policy
//! arbor sign --key signer.key --field 1=hello --entries batch.entries
//! arbor prove --log http://localhost:2025/ --log-key VKEY --policy ledger.policy \
//!     --entries batch.entries --state operator.json --out-dir proofs
//! arbor setup --verifier-key-out arbor-verifier.key
//! arbor audit proofs --verifier-key arbor-verifier.key --genesis --log-key VKEY
//! ```
//!
//! Exit codes: 0 verified, 1 verification failed, 2 usage or I/O error.
//! Formats: `docs/proof-format.md`. Guide: `docs/cli.md`.

// Registers the SHA-256 inline the guest uses, for proving and verifying.
extern crate jolt_inlines_sha2;

mod audit;
mod check;
mod evidence;
mod keys;
mod log;
mod policy;
mod prove;
mod server;
mod witness;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use arbor_policy::Window;
use arbor_proof_file::{hex, unhex, unhex_hash, ProofFile, ReceiptFile};
use clap::{Parser, Subcommand};

use crate::audit::{AuditConfig, AuditReport};
use crate::check::{CheckError, Expect, JoltCheck, ProofCheck, TreeHead, TrustedStart};
use crate::keys::{format_public_key, EntrySigner, Scheme};
use crate::log::LogArgs;

#[derive(Parser)]
#[command(name = "arbor", version, about = "Private, provable audit logs")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate and inspect entry signing keys.
    Keys {
        #[command(subcommand)]
        command: KeysCommand,
    },
    /// Create or inspect a policy and print its policy_id.
    Policy {
        #[command(subcommand)]
        command: policy::PolicyCommand,
    },
    /// Sign an entry into the policy envelope and append it to a batch file.
    Sign(SignArgs),
    /// Compile the guest and write the verifier key auditors need.
    Setup(SetupArgs),
    /// Append a batch to a log, prove it, and write a proof file.
    Prove(ProveArgs),
    /// Check one proof file from its statement alone.
    Verify(VerifyArgs),
    /// Verify a whole chain of proof files and anchor its head to the log.
    Audit(AuditArgs),
    /// Check an entry owner's receipt for their own entry.
    Receipt(ReceiptArgs),
    /// Send signed entries to an Arbor service, which commits, appends, and proves them.
    Submit {
        /// The service's gRPC endpoint, such as http://localhost:50051.
        #[arg(long)]
        server: String,
        /// Batch file from `arbor sign`.
        #[arg(long)]
        entries: PathBuf,
    },
    /// Log helpers.
    Log {
        #[command(subcommand)]
        command: LogCommand,
    },
}

#[derive(Subcommand)]
enum KeysCommand {
    /// Generate a signing key. Writes the secret key file and prints the public key.
    Generate {
        #[arg(long, value_enum)]
        scheme: Scheme,
        /// Secret key file to write (mode 0600). The public key goes to <out>.pub.
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the public key of a key file, in the form policies take.
    Public { key: PathBuf },
}

#[derive(Subcommand)]
enum LogCommand {
    /// Create a Trillian log tree and print its trillian:// locator.
    CreateTrillianTree {
        #[arg(long, default_value = "localhost:8090")]
        endpoint: String,
    },
    /// Print a C2SP tlog-witness add-checkpoint request body: `old N`, the
    /// consistency proof from size N to the log's latest checkpoint, and the
    /// signed checkpoint. N is the size the witness last cosigned.
    WitnessRequest {
        #[command(flatten)]
        log: LogArgs,
        #[arg(long)]
        old: u64,
    },
}

#[derive(clap::Args)]
struct SignArgs {
    /// Signing key file from `arbor keys generate`.
    #[arg(long)]
    key: PathBuf,
    /// Batch file to append the signed entry to (one hex entry per line).
    #[arg(long)]
    entries: PathBuf,
    /// Entry timestamp in Unix seconds. Default: now.
    #[arg(long)]
    timestamp: Option<u64>,
    /// A text field, TAG=TEXT (repeatable).
    #[arg(long = "field", value_name = "TAG=TEXT")]
    fields: Vec<String>,
    /// A binary field, TAG=HEX (repeatable).
    #[arg(long = "field-hex", value_name = "TAG=HEX")]
    fields_hex: Vec<String>,
    /// Field that holds the ledger postings (with --posting).
    #[arg(long)]
    postings_tag: Option<u16>,
    /// A ledger posting, ACCOUNT:debit|credit:AMOUNT (repeatable).
    #[arg(long = "posting", value_name = "ACCOUNT:SIDE:AMOUNT")]
    postings: Vec<String>,
}

#[derive(clap::Args)]
struct SetupArgs {
    /// Where to write the verifier key.
    #[arg(long, default_value = "arbor-verifier.key")]
    verifier_key_out: PathBuf,
    /// Directory with a pre-compiled guest.elf (skips the jolt CLI).
    #[arg(long)]
    guest_elf: Option<PathBuf>,
    /// Also write the guest ELFs here, for `--guest-elf` on machines without the source.
    #[arg(long)]
    guest_elf_out: Option<PathBuf>,
}

#[derive(clap::Args)]
struct ProveArgs {
    #[command(flatten)]
    log: LogArgs,
    /// Policy file from `arbor policy create`.
    #[arg(long)]
    policy: PathBuf,
    /// Batch file from `arbor sign`.
    #[arg(long)]
    entries: PathBuf,
    /// Public timestamp window START:END (Unix seconds). Default: the UTC days the entries fall in.
    #[arg(long, value_name = "START:END")]
    window: Option<String>,
    /// The operator's private state (frontier, balances, salt). Created on first use.
    #[arg(long, default_value = "arbor-operator-state.json")]
    state: PathBuf,
    /// Where to write the proof file.
    #[arg(long, default_value = "proofs")]
    out_dir: PathBuf,
    /// Where to write one receipt per entry (entry, nonce, inclusion path), for the
    /// entry owners. Private: this is also the operator's record of the nonces.
    #[arg(long, default_value = "receipts")]
    receipts: PathBuf,
    /// Directory with a pre-compiled guest.elf (skips the jolt CLI).
    #[arg(long)]
    guest_elf: Option<PathBuf>,
    /// The entries are already in the log at the state's tree size; do not submit them.
    #[arg(long)]
    no_submit: bool,
    /// Write the entries themselves to the log, not commitments. Only for logs whose
    /// entries are meant to be public.
    #[arg(long)]
    plain_leaves: bool,
}

/// Where verification starts. Exactly one is required: a proof that starts
/// from an untrusted root proves nothing about the real log.
#[derive(clap::Args)]
#[group(required = true, multiple = false)]
struct Trust {
    /// Start from the empty log and the genesis policy state.
    #[arg(long)]
    genesis: bool,
    /// Start from a tree head you trust, SIZE:ROOT_HEX.
    #[arg(long, value_name = "SIZE:ROOT")]
    trusted_root: Option<String>,
    /// Start where a proof file you already verified ended (its root_new and state_after).
    #[arg(long, value_name = "PROOF_FILE")]
    after: Option<PathBuf>,
    /// Start from a signed checkpoint note, verified with --log-key and the witness policy.
    #[arg(long, value_name = "NOTE_FILE")]
    checkpoint: Option<PathBuf>,
}

#[derive(clap::Args)]
struct Accept {
    /// Policy state commitment the first batch must start from (with --trusted-root or --checkpoint).
    #[arg(long, value_name = "HEX")]
    trusted_state: Option<String>,
    /// The policy every batch must be proven under. Default: the first batch's, then the same.
    #[arg(long, value_name = "HEX")]
    policy_id: Option<String>,
    /// Accept batches proven without a policy.
    #[arg(long)]
    allow_no_policy: bool,
    /// Accept batches whose log leaves are the entries themselves (a public log).
    #[arg(long)]
    allow_plain_leaves: bool,
    /// Inclusive bounds every batch window must fall in, MIN:MAX (Unix seconds).
    #[arg(long, value_name = "MIN:MAX")]
    window_bounds: Option<String>,
}

#[derive(clap::Args)]
struct VerifyArgs {
    proof: PathBuf,
    /// The published verifier key (`arbor setup`).
    #[arg(long)]
    verifier_key: PathBuf,
    #[command(flatten)]
    trust: Trust,
    #[command(flatten)]
    accept: Accept,
    #[command(flatten)]
    log: LogArgs,
    /// Print the JSON report instead of the text one.
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args)]
struct AuditArgs {
    /// Proof files, or directories of *.arbor-proof.json files, in any order.
    #[arg(required = true)]
    proofs: Vec<PathBuf>,
    #[arg(long)]
    verifier_key: PathBuf,
    #[command(flatten)]
    trust: Trust,
    #[command(flatten)]
    accept: Accept,
    #[command(flatten)]
    log: LogArgs,
    /// Pass even when nothing ties the head to the log (no signed anchor, no --log).
    #[arg(long)]
    allow_unanchored: bool,
    /// Also write the JSON report to this file.
    #[arg(long)]
    report: Option<PathBuf>,
    /// Print the JSON report instead of the text one.
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args)]
struct ReceiptArgs {
    /// The receipt file (from `arbor prove --receipts`). Omit with --server.
    receipt: Option<PathBuf>,
    /// The proof file of the batch that appended the entry. Omit with --server.
    #[arg(long)]
    proof: Option<PathBuf>,
    /// Fetch the receipt and the batch's proof from an Arbor service instead
    /// (gRPC, such as http://localhost:50051), with --job, --index, and --entry.
    #[arg(long, value_name = "URL")]
    server: Option<String>,
    /// The job ID SubmitAppend returned for your entries.
    #[arg(long)]
    job: Option<String>,
    /// Your entry's position in that job's request, from 0.
    #[arg(long)]
    index: Option<u32>,
    /// Your entry: hex, or the batch file from `arbor sign` (its entry at --index).
    /// The service never sends entries.
    #[arg(long)]
    entry: Option<String>,
    /// With --server, also save the fetched receipt here.
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    verifier_key: PathBuf,
    #[command(flatten)]
    log: LogArgs,
    /// Pass even when the batch's root is not tied to the log.
    #[arg(long)]
    allow_unanchored: bool,
    #[arg(long)]
    json: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();
    match run(Args::parse()).await {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}

/// `Ok(false)` means a verification ran and failed.
async fn run(args: Args) -> Result<bool, String> {
    match args.command {
        Command::Keys { command } => keys_command(command).map(|()| true),
        Command::Policy { command } => policy::run(command).map(|()| true),
        Command::Sign(args) => sign(&args).map(|()| true),
        Command::Setup(args) => setup(&args).map(|()| true),
        Command::Prove(args) => prove_command(&args).await.map(|()| true),
        Command::Verify(args) => verify(&args).await,
        Command::Audit(args) => audit_command(&args).await,
        Command::Receipt(args) => receipt(&args).await,
        Command::Submit { server, entries } => {
            let entries = prove::read_entries(&entries)?;
            let job = server::submit(&server, entries)
                .await
                .map_err(|e| e.to_string())?;
            println!("{job}");
            Ok(true)
        }
        Command::Log { command } => log_command(command).await.map(|()| true),
    }
}

fn keys_command(command: KeysCommand) -> Result<(), String> {
    match command {
        KeysCommand::Generate { scheme, out } => {
            if out.exists() {
                return Err(format!("{} exists; not overwriting a key", out.display()));
            }
            let signer = EntrySigner::generate(scheme)?;
            prove::write_private(&out, signer.to_file_json().as_bytes())?;
            let public = format_public_key(&signer.public_key());
            let public_path = PathBuf::from(format!("{}.pub", out.display()));
            std::fs::write(&public_path, format!("{public}\n")).map_err(|e| e.to_string())?;
            println!("{public}");
            eprintln!(
                "Wrote {} (secret, keep it safe) and {}.",
                out.display(),
                public_path.display()
            );
            Ok(())
        }
        KeysCommand::Public { key } => {
            let text =
                std::fs::read_to_string(&key).map_err(|e| format!("{}: {e}", key.display()))?;
            println!("{}", format_public_key(&keys::parse_public_key(&text)?));
            Ok(())
        }
    }
}

fn split_tag(text: &str) -> Result<(u16, &str), String> {
    let (tag, value) = text
        .split_once('=')
        .ok_or(format!("{text:?}: expected TAG=VALUE"))?;
    let tag = tag
        .parse()
        .map_err(|_| format!("{tag:?} is not a field tag (0 to 65535)"))?;
    Ok((tag, value))
}

fn sign(args: &SignArgs) -> Result<(), String> {
    let key_text =
        std::fs::read_to_string(&args.key).map_err(|e| format!("{}: {e}", args.key.display()))?;
    let signer = EntrySigner::from_file_json(&key_text)?;
    let timestamp = args.timestamp.unwrap_or_else(log::now_s);
    let mut entry = arbor_policy::EntryBuilder::new(timestamp);
    for field in &args.fields {
        let (tag, value) = split_tag(field)?;
        entry = entry.field(tag, value.as_bytes().to_vec());
    }
    for field in &args.fields_hex {
        let (tag, value) = split_tag(field)?;
        entry = entry.field(tag, unhex(value).ok_or(format!("{value:?} is not hex"))?);
    }
    if !args.postings.is_empty() {
        let tag = args.postings_tag.ok_or("--posting needs --postings-tag")?;
        entry = entry.field(tag, policy::encode_postings(&args.postings)?);
    }
    let leaf = signer.sign(&entry);
    if leaf.len() > arbor_policy::ENTRY_BYTES_MAX as usize {
        return Err("entry is over the 16 KiB envelope limit".into());
    }
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&args.entries)
        .map_err(|e| format!("{}: {e}", args.entries.display()))?;
    writeln!(file, "{}", hex(&leaf)).map_err(|e| e.to_string())?;
    eprintln!(
        "Signed a {}-byte entry at {timestamp} with {} and appended it to {}.",
        leaf.len(),
        signer.scheme().name(),
        args.entries.display()
    );
    Ok(())
}

fn setup(args: &SetupArgs) -> Result<(), String> {
    eprintln!("Compiling the guest and preprocessing...");
    let guest = prove::load_guest(args.guest_elf.as_deref())?;
    if let Some(dir) = &args.guest_elf_out {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        std::fs::write(dir.join("guest.elf"), &guest.elf).map_err(|e| e.to_string())?;
        if let Some(advice) = &guest.elf_compute_advice {
            std::fs::write(dir.join("guest-advice.elf"), advice).map_err(|e| e.to_string())?;
        }
    }
    let (_, verifier) = prove::setup_prover(guest)?;
    let bytes = verifier.key_bytes().map_err(|e| e.to_string())?;
    std::fs::write(&args.verifier_key_out, bytes).map_err(|e| e.to_string())?;
    println!("{}", verifier.key_id().map_err(|e| e.to_string())?);
    eprintln!(
        "Wrote {}. Publish it and its key ID (above) to your auditors.",
        args.verifier_key_out.display()
    );
    Ok(())
}

fn parse_pair(text: &str, what: &str) -> Result<(u64, u64), String> {
    let (a, b) = text
        .split_once(':')
        .ok_or(format!("{what}: expected A:B"))?;
    let a = a
        .parse()
        .map_err(|_| format!("{what}: {a:?} is not a number"))?;
    let b = b
        .parse()
        .map_err(|_| format!("{what}: {b:?} is not a number"))?;
    if a > b {
        return Err(format!("{what}: {a} is after {b}"));
    }
    Ok((a, b))
}

async fn prove_command(args: &ProveArgs) -> Result<(), String> {
    let window = match &args.window {
        Some(text) => {
            let (not_before, not_after) = parse_pair(text, "--window")?;
            Some(Window {
                not_before,
                not_after,
            })
        }
        None => None,
    };
    let out = prove::prove(&prove::ProveOptions {
        log: args.log.clone(),
        policy: args.policy.clone(),
        entries: args.entries.clone(),
        window,
        state: args.state.clone(),
        out_dir: args.out_dir.clone(),
        receipts_dir: args.receipts.clone(),
        guest_elf: args.guest_elf.clone(),
        no_submit: args.no_submit,
        plain_leaves: args.plain_leaves,
    })
    .await?;
    println!("{}", out.display());
    Ok(())
}

fn load_checker(path: &Path) -> Result<JoltCheck, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    JoltCheck::from_key_bytes(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn trusted_start(trust: &Trust, accept: &Accept, log: &LogArgs) -> Result<TrustedStart, String> {
    let state = match &accept.trusted_state {
        Some(text) => Some(unhex_hash(text).ok_or("--trusted-state is not a hex hash")?),
        None => None,
    };
    if trust.genesis {
        if state.is_some() {
            return Err("--genesis starts at the genesis state; drop --trusted-state".into());
        }
        return Ok(TrustedStart::genesis());
    }
    if let Some(text) = &trust.trusted_root {
        let (size, root) = text
            .split_once(':')
            .ok_or("--trusted-root: expected SIZE:ROOT")?;
        let head = TreeHead {
            size: size.parse().map_err(|_| "--trusted-root: bad size")?,
            root: unhex_hash(root).ok_or("--trusted-root: root is not a hex hash")?,
        };
        return Ok(TrustedStart::at(head, state, "--trusted-root".into()));
    }
    if let Some(path) = &trust.after {
        let file = audit::read_proof_file(path).map_err(|e| e.to_string())?;
        let head = TreeHead {
            size: file.statement.tree_size_new,
            root: file.statement.root_new,
        };
        let state = state.or(file.statement.policy.map(|p| p.state_after));
        return Ok(TrustedStart::at(
            head,
            state,
            format!("--after {}", path.display()),
        ));
    }
    let path = trust
        .checkpoint
        .as_ref()
        .expect("clap requires one trust option");
    let verifier = log
        .checkpoint_verifier()?
        .ok_or("--checkpoint needs --log-key to verify the note")?;
    let note = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let verified = verifier
        .verify(&note, Some(log::now_s()))
        .map_err(|e| format!("--checkpoint {}: {e}", path.display()))?;
    let head = TreeHead {
        size: verified.size(),
        root: *verified.root_hash(),
    };
    Ok(TrustedStart::at(
        head,
        state,
        format!("signed checkpoint {}", path.display()),
    ))
}

fn expect(accept: &Accept) -> Result<Expect, String> {
    Ok(Expect {
        policy_id: match &accept.policy_id {
            Some(text) => Some(unhex_hash(text).ok_or("--policy-id is not a hex hash")?),
            None => None,
        },
        allow_no_policy: accept.allow_no_policy,
        allow_plain_leaves: accept.allow_plain_leaves,
        window_bounds: match &accept.window_bounds {
            Some(text) => Some(parse_pair(text, "--window-bounds")?),
            None => None,
        },
    })
}

fn print_report(report: &AuditReport, json: bool) {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(report).expect("serializable")
        );
    } else {
        print!("{}", audit::render(report));
    }
}

async fn verify(args: &VerifyArgs) -> Result<bool, String> {
    let checker = load_checker(&args.verifier_key)?;
    let config = AuditConfig {
        start: trusted_start(&args.trust, &args.accept, &args.log)?,
        expect: expect(&args.accept)?,
        checkpoint: args.log.checkpoint_verifier()?,
        quorum: args.log.quorum,
    };
    let mut report = audit::audit_chain(std::slice::from_ref(&args.proof), &checker, &config);
    let evidence = evidence::gather(&args.log, &report, checker.key_id()).await;
    // One proof checks the statement; anchoring is reported, not required.
    let policy = audit::HeadPolicy {
        quorum: config.quorum,
        allow_unanchored: true,
    };
    audit::finish(&mut report, evidence, policy);
    print_report(&report, args.json);
    Ok(report.verdict == "pass")
}

async fn audit_command(args: &AuditArgs) -> Result<bool, String> {
    let checker = load_checker(&args.verifier_key)?;
    let config = AuditConfig {
        start: trusted_start(&args.trust, &args.accept, &args.log)?,
        expect: expect(&args.accept)?,
        checkpoint: args.log.checkpoint_verifier()?,
        quorum: args.log.quorum,
    };
    let mut report = audit::audit_chain(&args.proofs, &checker, &config);
    let evidence = evidence::gather(&args.log, &report, checker.key_id()).await;
    let policy = audit::HeadPolicy {
        quorum: config.quorum,
        allow_unanchored: args.allow_unanchored,
    };
    audit::finish(&mut report, evidence, policy);
    if let Some(path) = &args.report {
        let json = serde_json::to_string_pretty(&report).expect("serializable") + "\n";
        std::fs::write(path, json).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    print_report(&report, args.json);
    Ok(report.verdict == "pass")
}

async fn receipt(args: &ReceiptArgs) -> Result<bool, String> {
    let checker = load_checker(&args.verifier_key)?;
    let checkpoint = args.log.checkpoint_verifier()?;
    let result = match load_receipt(args, &checker).await {
        Ok((receipt, proof)) => {
            receipt_checks(args, &checker, checkpoint.as_ref(), receipt, proof).await
        }
        Err(error) => Err(error),
    };
    let (passed, text, json) = match result {
        Ok(summary) => (true, summary.text, summary.json),
        Err(error) => (
            false,
            format!("FAIL: {error} [{}]\n", error.code()),
            serde_json::json!({ "verdict": "fail", "check": error.code(), "reason": error.to_string() }),
        ),
    };
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json).expect("serializable")
        );
    } else {
        print!("{text}");
    }
    Ok(passed)
}

struct ReceiptSummary {
    text: String,
    json: serde_json::Value,
}

/// The receipt and the batch's proof: from files, or from an Arbor service.
async fn load_receipt(
    args: &ReceiptArgs,
    checker: &dyn ProofCheck,
) -> Result<(ReceiptFile, ProofFile), CheckError> {
    let Some(server) = &args.server else {
        let (Some(receipt), Some(proof)) = (&args.receipt, &args.proof) else {
            return Err(CheckError::Read(
                "give a receipt file and --proof, or --server with --job, --index, and --entry"
                    .into(),
            ));
        };
        let receipt = ReceiptFile::from_json(&audit::read_bounded(receipt)?)?;
        return Ok((receipt, audit::read_proof_file(proof)?));
    };
    let (Some(job), Some(index), Some(entry)) = (&args.job, args.index, &args.entry) else {
        return Err(CheckError::Read(
            "--server needs --job, --index, and --entry".into(),
        ));
    };
    let entry = match unhex(entry) {
        Some(bytes) if !Path::new(entry).is_file() => bytes,
        _ => {
            let batch = prove::read_entries(Path::new(entry)).map_err(CheckError::Read)?;
            let position = usize::try_from(index).expect("u32 fits usize");
            batch
                .into_iter()
                .nth(position)
                .ok_or_else(|| CheckError::Read(format!("{entry} has no entry at index {index}")))?
        }
    };
    let (receipt, proof) =
        server::fetch_receipt(server, job, index, entry, checker.key_id()).await?;
    if let Some(out) = &args.out {
        std::fs::write(out, receipt.to_json())
            .map_err(|e| CheckError::Read(format!("{}: {e}", out.display())))?;
    }
    Ok((receipt, proof))
}

async fn receipt_checks(
    args: &ReceiptArgs,
    checker: &dyn ProofCheck,
    checkpoint: Option<&arbor_tiles::CheckpointVerifier>,
    receipt: ReceiptFile,
    proof: ProofFile,
) -> Result<ReceiptSummary, CheckError> {
    // The owner checks their own entry; the batch's policy is the auditor's concern.
    check::check_statement_shape(&proof.statement)?;
    check::check_key(&proof, checker)?;
    check::check_receipt(&receipt, &proof.statement)?;
    let anchor = match &proof.anchor {
        Some(anchor) => Some(check::check_anchor(&proof.statement, anchor, checkpoint)?),
        None => None,
    };
    check::check_zk(&proof, checker)?;
    let head = TreeHead {
        size: proof.statement.tree_size_new,
        root: proof.statement.root_new,
    };
    let live = match &args.log.log {
        Some(_) => {
            let log = log::open(&args.log)
                .await
                .map_err(CheckError::LogUnavailable)?;
            Some(evidence::live(&log, &head).await?)
        }
        None => None,
    };
    let signed = anchor.as_ref().is_some_and(|a| a.signature_verified);
    if !signed && live.is_none() && !args.allow_unanchored {
        return Err(CheckError::HeadUnanchored);
    }
    let mut text = format!(
        "PASS: entry {} is in the log at size {} (root {}), in a batch whose proof verifies.\n",
        receipt.leaf_index,
        head.size,
        hex(&head.root)
    );
    if let Ok(entry) = arbor_policy::Entry::parse(&receipt.entry) {
        text.push_str(&format!(
            "  entry: timestamp {}, signer {}, {} fields\n",
            entry.timestamp,
            hex(&entry.signer),
            entry.fields().len()
        ));
    }
    if let Some(anchor) = &anchor {
        text.push_str(&format!(
            "  anchored to a {} at size {} (signature {}), witnesses: {}\n",
            anchor.kind,
            anchor.size,
            if anchor.signature_verified {
                "verified"
            } else {
                "unchecked"
            },
            anchor.cosigners.len()
        ));
    }
    if let Some(live) = &live {
        text.push_str(&format!(
            "  the live log at size {} is consistent with it\n",
            live.size
        ));
    }
    let json = serde_json::json!({
        "verdict": "pass",
        "leaf_index": receipt.leaf_index,
        "tree_size": head.size,
        "root": hex(&head.root),
        "anchor": anchor,
        "live_log": live.map(|l| serde_json::json!({"log": l.log, "size": l.size, "root": l.root})),
    });
    Ok(ReceiptSummary { text, json })
}

async fn log_command(command: LogCommand) -> Result<(), String> {
    match command {
        LogCommand::CreateTrillianTree { endpoint } => {
            let host = endpoint
                .trim_start_matches("http://")
                .trim_end_matches('/')
                .to_string();
            let backend = arbor_trillian::TrillianBackend::create_tree(&format!("http://{host}"))
                .await
                .map_err(|e| e.to_string())?;
            println!("trillian://{host}/{}", backend.log_id());
            Ok(())
        }
        LogCommand::WitnessRequest { log, old } => {
            use base64::Engine as _;
            let log = log::open(&log).await?;
            let latest = log.latest().await?;
            if old > latest.tree_size {
                return Err(format!(
                    "--old {old} is past the log's size {}",
                    latest.tree_size
                ));
            }
            let proof = log.consistency(old, latest.tree_size).await?;
            let mut body = format!("old {old}\n");
            for hash in &proof {
                body.push_str(&base64::engine::general_purpose::STANDARD.encode(hash));
                body.push('\n');
            }
            body.push('\n');
            let note =
                String::from_utf8(latest.signed_bytes).map_err(|_| "checkpoint is not UTF-8")?;
            print!("{body}{note}");
            Ok(())
        }
    }
}
