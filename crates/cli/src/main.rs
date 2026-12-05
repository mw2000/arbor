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
mod disclose;
mod evidence;
mod keys;
mod log;
mod manifest;
mod policy;
mod prove;
mod query_policy;
mod seq;
mod server;
mod transition;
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
    /// Prove one fact about the private log (a balance, or totals over a range).
    Disclose {
        #[command(subcommand)]
        command: DiscloseCommand,
    },
    /// Create or inspect a disclosure query policy and print its query_policy_id.
    QueryPolicy {
        #[command(subcommand)]
        command: query_policy::QueryPolicyCommand,
    },
    /// Audit a chain, then verify a disclosure and link it to that chain.
    VerifyDisclosure(VerifyDisclosureArgs),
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
    /// Add the entry unsigned, for a later --manifest by this key to vouch for.
    #[arg(long, conflicts_with = "manifest")]
    pending: bool,
    /// Sign one manifest over this key's pending entries at the end of the
    /// batch file, instead of adding an entry. --timestamp is the manifest's time.
    #[arg(long, conflicts_with_all = ["fields", "fields_hex", "postings"])]
    manifest: bool,
    /// The policy file: its log origin, which every signed message names,
    /// and with --manifest its ID and manifest rule.
    #[arg(long)]
    policy: PathBuf,
    /// The operator state file (`arbor prove --state`): the signer's last
    /// sequence number in the proven log. Missing: this signer has signed
    /// nothing in a proven batch yet. The key's own counter (`<key>.seq`)
    /// covers what it signed since, so it may sign ahead of the prover.
    #[arg(long, default_value = "arbor-operator-state.json")]
    state: PathBuf,
}

#[derive(Subcommand)]
enum DiscloseCommand {
    /// "Account A's balance is exactly B" or "at least B", after the latest batch.
    Balance {
        /// The operator state file (`arbor prove --state`): its balances are disclosed.
        #[arg(long, default_value = "arbor-operator-state.json")]
        state: PathBuf,
        /// The proof file of the operator's latest batch, which left that state.
        #[arg(long)]
        proof: PathBuf,
        #[arg(long)]
        account: u64,
        /// Prove the balance is exactly this (reveals it).
        #[arg(long, group = "bound", allow_hyphen_values = true)]
        exact: Option<i64>,
        /// Prove the balance is at least this (reveals only the threshold).
        #[arg(long, group = "bound", allow_hyphen_values = true)]
        at_least: Option<i64>,
        #[command(flatten)]
        common: DiscloseCommon,
    },
    /// Count and total the entries a filter matches, over every leaf of consecutive batches.
    Range {
        /// Proof files of consecutive batches, in order; the range is all their leaves.
        #[arg(long = "proof", required = true)]
        proofs: Vec<PathBuf>,
        /// The batch file each proof appended, in the same order (with its .nonces file).
        #[arg(long = "batch", required = true)]
        batches: Vec<PathBuf>,
        #[command(flatten)]
        log: LogArgs,
        /// Only entries with timestamps at or after this (Unix seconds).
        #[arg(long, default_value_t = 0)]
        since: u64,
        /// Only entries with timestamps at or before this (Unix seconds).
        #[arg(long, default_value_t = u64::MAX)]
        until: u64,
        /// Only entries signed by this key (public key or key file).
        #[arg(long)]
        signer: Option<String>,
        /// Only entries whose field TAG is exactly VALUE (ASCII).
        #[arg(long, value_name = "TAG=VALUE")]
        field: Option<String>,
        /// Total ledger postings read from this field tag.
        #[arg(long)]
        ledger_tag: Option<u16>,
        /// With --ledger-tag: only transactions touching this account, and only its postings.
        #[arg(long, requires = "ledger_tag")]
        account: Option<u64>,
        #[command(flatten)]
        common: DiscloseCommon,
    },
}

#[derive(clap::Args)]
struct DiscloseCommon {
    /// Where to write the disclosure file.
    #[arg(long)]
    out: PathBuf,
    /// Directory with a pre-compiled disclosure.elf (skips the jolt CLI).
    #[arg(long)]
    guest_elf: Option<PathBuf>,
    /// The query policy to answer under (`arbor query-policy create`). The guest
    /// refuses claims it forbids, including ranges off epoch checkpoints or time
    /// buckets. Requires --query-log, which carries the budgets across runs.
    /// Default: the unrestricted policy.
    #[arg(long, requires = "query_log")]
    query_policy: Option<PathBuf>,
    /// Who is asking; the query budgets count per requester.
    #[arg(long, default_value = "anonymous")]
    requester: String,
    /// Append every decision, allowed or refused, to this JSON-lines file.
    /// Earlier decisions in it count against the budgets: keep one log per
    /// query policy, and keep it.
    #[arg(long)]
    query_log: Option<PathBuf>,
}

#[derive(clap::Args)]
struct VerifyDisclosureArgs {
    /// The disclosure file (`arbor disclose`).
    disclosure: PathBuf,
    /// The chain the claim is about: proof files or directories, in any order.
    #[arg(required = true)]
    proofs: Vec<PathBuf>,
    /// The published disclosure verifier key (`arbor setup --disclosure-key-out`).
    #[arg(long)]
    disclosure_key: PathBuf,
    /// Require the claim to have passed this query policy (`QueryPolicy::id`, hex),
    /// the one the operator published.
    #[arg(long, value_name = "HEX")]
    query_policy_id: Option<String>,
    /// Require the operator's published query policy file (its ID), and print
    /// its proven alignment rules.
    #[arg(long, conflicts_with = "query_policy_id")]
    query_policy: Option<PathBuf>,
    /// The published append verifier key the chain is audited with.
    #[arg(long)]
    verifier_key: PathBuf,
    #[command(flatten)]
    trust: Trust,
    #[command(flatten)]
    accept: Accept,
    #[command(flatten)]
    log: LogArgs,
    /// Pass even when nothing ties the chain's head to the log.
    #[arg(long)]
    allow_unanchored: bool,
    /// Also write the JSON report to this file.
    #[arg(long)]
    report: Option<PathBuf>,
    #[arg(long)]
    json: bool,
    /// Accept a verifier key other than the one pinned in this release (a
    /// development build of a changed guest). Never for a real audit.
    #[arg(long)]
    allow_unpinned_key: bool,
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
    /// Also write the disclosure verifier key here (`arbor disclose`, `verify-disclosure`).
    #[arg(long)]
    disclosure_key_out: Option<PathBuf>,
    /// Directory with a pre-compiled disclosure.elf. Default: compile it.
    #[arg(long, requires = "disclosure_key_out")]
    disclosure_elf: Option<PathBuf>,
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
    /// Accept a verifier key other than the one pinned in this release (a
    /// development build of a changed guest). Never for a real audit.
    #[arg(long)]
    allow_unpinned_key: bool,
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
    /// Accept a verifier key other than the one pinned in this release (a
    /// development build of a changed guest). Never for a real audit.
    #[arg(long)]
    allow_unpinned_key: bool,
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
    /// Accept a verifier key other than the one pinned in this release (a
    /// development build of a changed guest). Never for a real audit.
    #[arg(long)]
    allow_unpinned_key: bool,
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
        Command::Disclose { command } => disclose_command(command).await.map(|()| true),
        Command::VerifyDisclosure(args) => verify_disclosure(&args).await,
        Command::QueryPolicy { command } => query_policy::run(command).map(|()| true),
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
    if args.manifest {
        let signed = manifest::sign(
            &signer,
            &args.key,
            &args.entries,
            &args.policy,
            Some(&args.state),
            timestamp,
        )?;
        eprintln!(
            "Signed manifest #{} at {} over {} pending entries with {}, inserted at line {} of {}.",
            signed.seq,
            signed.time,
            signed.count,
            signer.scheme().name(),
            signed.index + 1,
            args.entries.display()
        );
        return Ok(());
    }
    let policy_bytes =
        std::fs::read(&args.policy).map_err(|e| format!("{}: {e}", args.policy.display()))?;
    let policy =
        arbor_policy::Policy::decode(&policy_bytes).map_err(|e| format!("policy: {e:?}"))?;
    // A pending entry's manifest carries the number; a signed one carries its own.
    let seq = if args.pending {
        0
    } else {
        let earlier = if args.entries.exists() {
            prove::read_entries(&args.entries).unwrap_or_default()
        } else {
            Vec::new()
        };
        let proven = manifest::last_seq(&earlier, &signer.public_key().id(), Some(&args.state))?;
        // The key's own counter covers batches signed but not yet proven.
        seq::reserve(&args.key, proven)?
    };
    let mut entry = arbor_policy::EntryBuilder::new(policy.origin_id(), seq, timestamp);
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
    let leaf = if args.pending {
        signer.pending(&entry)
    } else {
        signer.sign(&entry)
    };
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
    // Once a manifest drew nonces for this batch, every leaf needs one.
    if prove::nonces_path(&args.entries).exists() {
        let count = prove::read_entries(&args.entries)?.len();
        prove::extend_nonces(&args.entries, count)?;
    }
    eprintln!(
        "{} a {}-byte entry at {timestamp} with {} and appended it to {}.",
        if args.pending {
            "Added (pending a manifest)"
        } else {
            "Signed"
        },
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
    check_elf(&guest.elf, arbor_verify::APPEND_GUEST_ELF_SHA256, "guest")?;
    let (_, verifier) = prove::setup_prover(guest)?;
    // The key must be the one anyone regenerates from this source and the
    // public Dory seed; never ship a key that only this machine produces.
    verifier.check_pinned().map_err(|e| e.to_string())?;
    let bytes = verifier.key_bytes().map_err(|e| e.to_string())?;
    std::fs::write(&args.verifier_key_out, bytes).map_err(|e| e.to_string())?;
    println!("{}", verifier.key_id().map_err(|e| e.to_string())?);
    eprintln!(
        "Wrote {}. Publish it and its key ID (above) to your auditors.",
        args.verifier_key_out.display()
    );
    if let Some(out) = &args.disclosure_key_out {
        let program = disclose::load_program(args.disclosure_elf.as_deref())?;
        if let Some(dir) = &args.guest_elf_out {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            std::fs::write(dir.join("disclosure.elf"), &program.elf).map_err(|e| e.to_string())?;
            if let Some(advice) = &program.elf_compute_advice {
                std::fs::write(dir.join("disclosure-advice.elf"), advice)
                    .map_err(|e| e.to_string())?;
            }
        }
        check_elf(
            &program.elf,
            arbor_verify::DISCLOSURE_GUEST_ELF_SHA256,
            "disclosure",
        )?;
        let (_, verifier) = disclose::setup_prover(program)?;
        verifier.check_pinned().map_err(|e| e.to_string())?;
        std::fs::write(out, verifier.key_bytes().map_err(|e| e.to_string())?)
            .map_err(|e| format!("{}: {e}", out.display()))?;
        println!("{}", verifier.key_id().map_err(|e| e.to_string())?);
        eprintln!(
            "Wrote {} (the disclosure verifier key; key ID above).",
            out.display()
        );
    }
    Ok(())
}

/// The guest program must be the one this release pins, byte for byte.
fn check_elf(elf: &[u8], pinned: &str, what: &str) -> Result<(), String> {
    let elf_sha256 = arbor_verify::dory_setup::hex(&<sha2::Sha256 as sha2::Digest>::digest(elf));
    if elf_sha256 != pinned {
        return Err(format!(
            "{what} ELF {elf_sha256} is not the pinned {pinned}; build it from this release \
             with the pinned toolchain and jolt CLI"
        ));
    }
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

fn load_checker(path: &Path, allow_unpinned: bool) -> Result<JoltCheck, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let checker =
        JoltCheck::from_key_bytes(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    let key_id = hex(&checker.key_id());
    require_pinned(
        &key_id,
        arbor_verify::APPEND_VERIFIER_KEY_ID,
        path,
        allow_unpinned,
    )?;
    Ok(checker)
}

/// A verifier key is trusted because anyone can rebuild it from this source
/// and the public Dory seed, and gets the pinned ID. A key that does not
/// match came from other code or another setup, so it is refused unless the
/// auditor opts out (a development build of a changed guest).
fn require_pinned(
    key_id: &str,
    pinned: &str,
    path: &Path,
    allow_unpinned: bool,
) -> Result<(), String> {
    assert_eq!(pinned.len(), 64);
    if key_id == pinned {
        return Ok(());
    }
    if allow_unpinned {
        eprintln!(
            "warning: {} is key {key_id}, not the pinned {pinned}; accepted because of \
             --allow-unpinned-key",
            path.display()
        );
        return Ok(());
    }
    Err(format!(
        "{} is verifier key {key_id}, not the pinned {pinned} that this release rebuilds \
         from source. Rebuild it with `arbor setup`, or pass --allow-unpinned-key to \
         check proofs from a different guest build.",
        path.display()
    ))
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
    let checker = load_checker(&args.verifier_key, args.allow_unpinned_key)?;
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

/// The whole audit: the chain, then the evidence about its head.
async fn run_audit(
    proofs: &[PathBuf],
    verifier_key: &Path,
    allow_unpinned: bool,
    trust: &Trust,
    accept: &Accept,
    log: &LogArgs,
    allow_unanchored: bool,
) -> Result<AuditReport, String> {
    let checker = load_checker(verifier_key, allow_unpinned)?;
    let config = AuditConfig {
        start: trusted_start(trust, accept, log)?,
        expect: expect(accept)?,
        checkpoint: log.checkpoint_verifier()?,
        quorum: log.quorum,
    };
    let mut report = audit::audit_chain(proofs, &checker, &config);
    let evidence = evidence::gather(log, &report, checker.key_id()).await;
    let policy = audit::HeadPolicy {
        quorum: config.quorum,
        allow_unanchored,
    };
    audit::finish(&mut report, evidence, policy);
    Ok(report)
}

fn write_json(path: &Path, value: &impl serde::Serialize) -> Result<(), String> {
    let json = serde_json::to_string_pretty(value).expect("serializable") + "\n";
    std::fs::write(path, json).map_err(|e| format!("{}: {e}", path.display()))
}

async fn audit_command(args: &AuditArgs) -> Result<bool, String> {
    let report = run_audit(
        &args.proofs,
        &args.verifier_key,
        args.allow_unpinned_key,
        &args.trust,
        &args.accept,
        &args.log,
        args.allow_unanchored,
    )
    .await?;
    if let Some(path) = &args.report {
        write_json(path, &report)?;
    }
    print_report(&report, args.json);
    Ok(report.verdict == "pass")
}

async fn verify_disclosure(args: &VerifyDisclosureArgs) -> Result<bool, String> {
    let bytes = std::fs::read(&args.disclosure_key)
        .map_err(|e| format!("{}: {e}", args.disclosure_key.display()))?;
    let checker = disclose::JoltDisclosureCheck::from_key_bytes(&bytes)
        .map_err(|e| format!("{}: {e}", args.disclosure_key.display()))?;
    require_pinned(
        &hex(&disclose::DisclosureCheck::key_id(&checker)),
        arbor_verify::DISCLOSURE_VERIFIER_KEY_ID,
        &args.disclosure_key,
        args.allow_unpinned_key,
    )?;
    let chain = run_audit(
        &args.proofs,
        &args.verifier_key,
        args.allow_unpinned_key,
        &args.trust,
        &args.accept,
        &args.log,
        args.allow_unanchored,
    )
    .await?;
    let query_policy = match &args.query_policy {
        Some(path) => Some(query_policy::load(path)?),
        None => None,
    };
    let expected_id = match (&query_policy, &args.query_policy_id) {
        (Some(policy), _) => Some(policy.id()),
        (None, Some(text)) => Some(unhex_hash(text).ok_or("--query-policy-id is not a hex hash")?),
        (None, None) => None,
    };
    let report = disclose::report(
        &args.disclosure,
        &checker,
        expected_id.as_ref(),
        query_policy.as_ref(),
        chain,
    );
    if let Some(path) = &args.report {
        write_json(path, &report)?;
    }
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serializable")
        );
    } else {
        print!("{}", disclose::render(&report));
    }
    Ok(report.verdict == "pass")
}

async fn disclose_command(command: DiscloseCommand) -> Result<(), String> {
    let (witness, files, common) = match command {
        DiscloseCommand::Balance {
            state,
            proof,
            account,
            exact,
            at_least,
            common,
        } => {
            let bound = match (exact, at_least) {
                (Some(value), None) => arbor_disclosure::BalanceBound::Exact(value),
                (None, Some(value)) => arbor_disclosure::BalanceBound::AtLeast(value),
                _ => return Err("give exactly one of --exact and --at-least".into()),
            };
            let options = disclose::BalanceOptions {
                state,
                proof,
                account,
                bound,
            };
            let (witness, file) = disclose::balance_witness(&options)?;
            (witness, vec![file], common)
        }
        DiscloseCommand::Range {
            proofs,
            batches,
            log,
            since,
            until,
            signer,
            field,
            ledger_tag,
            account,
            common,
        } => {
            let filter = range_filter(since, until, signer, field, ledger_tag, account)?;
            let options = disclose::RangeOptions {
                proofs,
                batches,
                log,
                filter,
            };
            let (witness, files) = disclose::range_witness(&options).await?;
            (witness, files, common)
        }
    };
    let statements: Vec<_> = files.iter().map(|f| f.statement).collect();
    let append_key_id = files[0].verifier_key_id;
    if files.iter().any(|f| f.verifier_key_id != append_key_id) {
        return Err("the proof files were made under different verifier keys".into());
    }
    let policy = match &common.query_policy {
        Some(path) => query_policy::load(path)?,
        None => arbor_disclosure::QueryPolicy::UNRESTRICTED,
    };
    let (input, expected) = disclose::admit(
        witness,
        policy,
        &common.requester,
        common.query_log.clone(),
        &statements,
    )?;
    eprintln!(
        "The query policy allows the claim, and it holds and links to the proof files. Proving..."
    );
    let file = disclose::prove_file(input, &expected, append_key_id, common.guest_elf.as_deref())?;
    std::fs::write(&common.out, file.to_json())
        .map_err(|e| format!("{}: {e}", common.out.display()))?;
    println!("{}", common.out.display());
    Ok(())
}

fn range_filter(
    since: u64,
    until: u64,
    signer: Option<String>,
    field: Option<String>,
    ledger_tag: Option<u16>,
    account: Option<u64>,
) -> Result<arbor_disclosure::Filter, String> {
    if since > until {
        return Err(format!("--since {since} is after --until {until}"));
    }
    let signer = match signer {
        Some(text) => Some(keys::parse_public_key(&log::text_or_file(&text)?)?.id()),
        None => None,
    };
    let field = match field {
        Some(text) => {
            let (tag, value) = split_tag(&text)?;
            if value.len() > arbor_disclosure::FILTER_VALUE_BYTES_MAX {
                return Err(format!(
                    "--field value is over {} bytes",
                    arbor_disclosure::FILTER_VALUE_BYTES_MAX
                ));
            }
            Some(arbor_disclosure::FieldMatch {
                tag,
                value: value.as_bytes().to_vec(),
            })
        }
        None => None,
    };
    let filter = arbor_disclosure::Filter {
        time_not_before: since,
        time_not_after: until,
        signer,
        field,
        ledger: ledger_tag.map(|postings_tag| arbor_disclosure::LedgerMatch {
            postings_tag,
            account,
        }),
    };
    assert!(filter.is_valid());
    Ok(filter)
}

async fn receipt(args: &ReceiptArgs) -> Result<bool, String> {
    let checker = load_checker(&args.verifier_key, args.allow_unpinned_key)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_pinned_verifier_key_is_accepted_without_the_override() {
        let pinned = arbor_verify::APPEND_VERIFIER_KEY_ID;
        let path = Path::new("arbor-verifier.key");
        assert!(require_pinned(pinned, pinned, path, false).is_ok());
        let other = "0".repeat(64);
        let refused = require_pinned(&other, pinned, path, false).unwrap_err();
        assert!(refused.contains("--allow-unpinned-key"), "{refused}");
        assert!(refused.contains(pinned), "{refused}");
        assert!(require_pinned(&other, pinned, path, true).is_ok());
    }

    /// A signer signs batch B before batch A is proven, as an HSM or a
    /// teller does. Proving A and then B, in order, must accept both.
    #[test]
    fn a_signer_may_sign_ahead_of_the_prover() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name).display().to_string();
        let key = keys::EntrySigner::generate(keys::Scheme::Ed25519).unwrap();
        std::fs::write(at("hsm.key"), key.to_file_json()).unwrap();
        let mut policy = arbor_policy::Policy::new("example.com/log/test");
        policy.signer = Some(arbor_policy::SignerRule::new(vec![key.public_key()]));
        policy.time = Some(arbor_policy::TimeRule { strict: true });
        std::fs::write(at("p.policy"), policy.encode()).unwrap();
        let sign_into = |batch: &str, timestamp: u64| {
            let argv = [
                "arbor",
                "sign",
                "--key",
                &at("hsm.key"),
                "--policy",
                &at("p.policy"),
                "--state",
                &at("state.json"),
                "--entries",
                &at(batch),
                "--timestamp",
                &timestamp.to_string(),
                "--field",
                "1=x",
            ];
            let Command::Sign(args) = Args::try_parse_from(argv).unwrap().command else {
                unreachable!("parsed a sign command")
            };
            sign(&args).unwrap();
        };
        // Nothing is proven yet, so the state file never exists.
        sign_into("a.entries", 10);
        sign_into("a.entries", 11);
        sign_into("b.entries", 12);

        let check = |batch: &str, state: arbor_policy::State| {
            let leaves = prove::read_entries(Path::new(&at(batch))).unwrap();
            let window = arbor_policy::Window {
                not_before: 0,
                not_after: u64::MAX,
            };
            arbor_policy::check_batch(&policy.encode(), state, &[0; 32], &[1; 32], window, &leaves)
        };
        let (_, after_a) = check("a.entries", arbor_policy::State::default()).unwrap();
        // Before the key's own counter, b's entry reused number 1: EntrySequence.
        let proven_b = check("b.entries", after_a);
        assert!(proven_b.is_ok(), "{proven_b:?}");
        assert_eq!(proven_b.unwrap().1.seq(&key.public_key().id()), 3);
    }
}
