//! `arbor setup` and `arbor prove`: compile the guest, append a signed batch
//! to a log, prove it, and write the proof file, receipts, and the
//! operator's private state.
//!
//! The operator state file holds what the next batch needs and nobody else
//! may see: the frontier, the policy state (balances, last timestamp), and
//! the salt hiding it. It changes only after the proof file is written.

use std::path::{Path, PathBuf};
use std::time::Instant;

use arbor_core::{
    AppendStatement, AppendWitness, BatchTree, CommittedEntry, CompactRange, EntriesNew, Hash,
    Nonce, PolicyWitness,
};
use arbor_policy::transition::Transition;
use arbor_policy::{check_batch, Entry, Manifest, Policy, PolicyId, State, Window};
use arbor_proof_file::{hex, unhex, unhex_hash, ProofFile, ReceiptFile};
use arbor_verify::Verifier;
use jolt_sdk::PrivateInput;
use serde::{Deserialize, Serialize};

use crate::check::{check_consistent, TreeHead};
use crate::log::{self, LogArgs};

/// Where the guest is compiled when no --guest-elf is given.
pub const GUEST_TARGET_DIR_DEFAULT: &str = "/tmp/arbor-guest-targets";
/// Most entries in one batch file. The guest's trace length is the real
/// bound (about 35 P-256-signed entries); the policy engine caps at 4096.
pub const BATCH_ENTRIES_MAX: usize = arbor_policy::BATCH_ENTRIES_MAX as usize;
const STATE_FORMAT: &str = "arbor-operator-state";
const STATE_VERSION: u32 = 1;
const SECONDS_PER_DAY: u64 = 86_400;

type ProveFn = Box<
    dyn Fn(
        PrivateInput<AppendWitness>,
    ) -> (
        AppendStatement,
        jolt_sdk::RV64IMACProof,
        jolt_sdk::JoltDevice,
    ),
>;

/// The guest program as ELF bytes: compiled here, or pre-built (the Docker
/// image ships `/opt/arbor/guest-elf/guest.elf`).
#[derive(Clone)]
pub struct GuestElf {
    pub elf: Vec<u8>,
    pub elf_compute_advice: Option<Vec<u8>>,
}

impl jolt_sdk::host::JoltProgramSource for GuestElf {
    fn get_elf_contents(&self) -> Option<Vec<u8>> {
        Some(self.elf.clone())
    }
    fn get_elf_compute_advice_contents(&self) -> Option<Vec<u8>> {
        self.elf_compute_advice.clone()
    }
}

/// The Arbor workspace this binary was built from; `jolt build` must run there.
fn source_workspace() -> Option<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    root.join("crates/guest/Cargo.toml")
        .is_file()
        .then_some(root)
}

/// Load `guest.elf` (and `guest-advice.elf`, if present) from `dir`, or
/// compile the guest with the jolt CLI from the source workspace.
pub fn load_guest(dir: Option<&Path>) -> Result<GuestElf, String> {
    load_program(dir, "guest", guest::compile_prove_append)
}

/// Load `<stem>.elf` (and `<stem>-advice.elf`) from `dir`, or compile the
/// program with `compile` from the source workspace.
pub fn load_program(
    dir: Option<&Path>,
    stem: &str,
    compile: fn(&str) -> jolt_sdk::host::Program,
) -> Result<GuestElf, String> {
    if let Some(dir) = dir {
        let read = |name: String| std::fs::read(dir.join(name));
        let elf = read(format!("{stem}.elf"))
            .map_err(|e| format!("{}/{stem}.elf: {e}", dir.display()))?;
        return Ok(GuestElf {
            elf,
            elf_compute_advice: read(format!("{stem}-advice.elf")).ok(),
        });
    }
    let workspace = source_workspace().ok_or(
        "this arbor binary was not built from a source checkout; pass --guest-elf <dir> \
         (written by `arbor setup --guest-elf-out`, or /opt/arbor/guest-elf in the Docker image)",
    )?;
    let previous = std::env::current_dir().map_err(|e| e.to_string())?;
    std::env::set_current_dir(&workspace).map_err(|e| format!("{}: {e}", workspace.display()))?;
    let compiled = std::panic::catch_unwind(|| compile(GUEST_TARGET_DIR_DEFAULT));
    std::env::set_current_dir(&previous).map_err(|e| e.to_string())?;
    let program = compiled
        .map_err(|_| format!("compiling the {stem} program failed; is the jolt CLI installed?"))?;
    Ok(GuestElf {
        elf: program
            .get_elf_contents()
            .ok_or(format!("the {stem} build produced no ELF"))?,
        elf_compute_advice: program.get_elf_compute_advice_contents(),
    })
}

/// Preprocess the guest into a prover and its verifier. Slow: tens of seconds.
pub fn setup_prover(guest: GuestElf) -> Result<(ProveFn, Verifier), String> {
    let started = Instant::now();
    let result = build_prover(guest);
    tracing::info!(seconds = started.elapsed().as_secs_f64(), "prover ready");
    result
}

fn build_prover<S>(mut program: S) -> Result<(ProveFn, Verifier), String>
where
    S: jolt_sdk::host::JoltProgramSource + Send + Sync + 'static,
{
    // Deterministic, public Dory setup; never a random per-machine one.
    arbor_verify::dory_setup::install_pinned().map_err(|e| e.to_string())?;
    let shared = guest::preprocess_shared_prove_append(&mut program)
        .map_err(|e| format!("guest preprocessing failed: {e}"))?;
    let prover = guest::preprocess_prover_prove_append(shared);
    let verifier = Verifier::from_preprocessing(
        guest::verifier_preprocessing_from_prover_prove_append(&prover),
    );
    let prove = guest::build_prover_prove_append(program, prover);
    Ok((Box::new(prove), verifier))
}

/// The operator's private state between batches. Never share this file.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateFile {
    format: String,
    version: u32,
    log: String,
    policy_id: String,
    tree_size: u64,
    frontier: Vec<String>,
    policy_state: String,
    salt: String,
}

struct OperatorState {
    tree: CompactRange,
    policy_state: State,
    salt: Hash,
}

fn read_state_file(path: &Path) -> Result<StateFile, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let file: StateFile = serde_json::from_str(&text)
        .map_err(|e| format!("{}: not an operator state file: {e}", path.display()))?;
    if file.format != STATE_FORMAT || file.version != STATE_VERSION {
        return Err(format!("{}: unsupported state file", path.display()));
    }
    Ok(file)
}

/// The policy state's canonical encoding and the salt it is committed
/// under, as of the operator's last proven batch. Private.
pub fn read_policy_state(path: &Path) -> Result<(Vec<u8>, Hash), String> {
    let file = read_state_file(path)?;
    let state = unhex(&file.policy_state).ok_or("state is not hex")?;
    State::decode(&state).map_err(|e| format!("policy state: {e:?}"))?;
    let salt = unhex_hash(&file.salt).ok_or("salt is not a hex hash")?;
    Ok((state, salt))
}

fn load_state(path: &Path, log: &str, policy_id: &Hash) -> Result<Option<OperatorState>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let file = read_state_file(path)?;
    if file.log != log {
        return Err(format!(
            "{} belongs to log {}, not {log}",
            path.display(),
            file.log
        ));
    }
    if file.policy_id != hex(policy_id) {
        return Err(format!(
            "{} is at policy {}: pass that policy file (a signed transition switches it; \
             a new policy without one needs a new state file)",
            path.display(),
            file.policy_id
        ));
    }
    let mut frontier = Vec::with_capacity(file.frontier.len());
    for text in &file.frontier {
        frontier.push(unhex_hash(text).ok_or("state frontier is not hex hashes")?);
    }
    if frontier.len() != file.tree_size.count_ones() as usize {
        return Err("state frontier does not match its tree size".into());
    }
    let state_bytes = unhex(&file.policy_state).ok_or("state is not hex")?;
    Ok(Some(OperatorState {
        tree: CompactRange::from_parts(frontier, file.tree_size),
        policy_state: State::decode(&state_bytes).map_err(|e| format!("policy state: {e:?}"))?,
        salt: unhex_hash(&file.salt).ok_or("salt is not a hex hash")?,
    }))
}

fn save_state(
    path: &Path,
    log: &str,
    policy_id: &Hash,
    state: &OperatorState,
) -> Result<(), String> {
    let file = StateFile {
        format: STATE_FORMAT.into(),
        version: STATE_VERSION,
        log: log.into(),
        policy_id: hex(policy_id),
        tree_size: state.tree.size(),
        frontier: state.tree.frontier().iter().map(|h| hex(h)).collect(),
        policy_state: hex(&state.policy_state.encode()),
        salt: hex(&state.salt),
    };
    let json = serde_json::to_string_pretty(&file).expect("serializable") + "\n";
    write_private(path, json.as_bytes())
}

/// Write atomically (temp file and rename), readable only by the owner.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let temporary = path.with_extension("tmp");
    std::fs::write(&temporary, bytes).map_err(|e| format!("{}: {e}", temporary.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("{}: {e}", temporary.display()))?;
    }
    std::fs::rename(&temporary, path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Read a batch file: one hex-encoded entry per line.
pub fn read_entries(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut entries = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if entries.len() == BATCH_ENTRIES_MAX {
            return Err(format!("more than {BATCH_ENTRIES_MAX} entries"));
        }
        entries.push(unhex(line).ok_or(format!("line {}: not hex", number + 1))?);
    }
    if entries.is_empty() {
        return Err(format!("{} has no entries", path.display()));
    }
    Ok(entries)
}

/// The UTC days covering every entry's timestamp: public, and coarse on purpose.
pub fn default_window(entries: &[Vec<u8>]) -> Result<Window, String> {
    let mut first = u64::MAX;
    let mut last = 0;
    for (index, bytes) in entries.iter().enumerate() {
        let timestamp = if Transition::is_transition(bytes) {
            Transition::parse(bytes)
                .map_err(|e| format!("leaf {index}: transition {e:?}"))?
                .time
        } else if Manifest::is_manifest(bytes) {
            Manifest::parse(bytes)
                .map_err(|e| format!("leaf {index}: manifest {e:?}"))?
                .time
        } else {
            Entry::parse(bytes)
                .map_err(|e| format!("entry {index}: {e:?}"))?
                .timestamp
        };
        first = first.min(timestamp);
        last = last.max(timestamp);
    }
    assert!(first <= last);
    Ok(Window {
        not_before: first / SECONDS_PER_DAY * SECONDS_PER_DAY,
        not_after: (last / SECONDS_PER_DAY * SECONDS_PER_DAY).saturating_add(SECONDS_PER_DAY - 1),
    })
}

pub fn fresh_salt() -> Result<Hash, String> {
    let mut salt = [0u8; 32];
    getrandom::getrandom(&mut salt).map_err(|e| format!("OS randomness: {e}"))?;
    Ok(salt)
}

pub struct ProveOptions {
    pub log: LogArgs,
    pub policy: PathBuf,
    pub entries: PathBuf,
    pub window: Option<Window>,
    pub state: PathBuf,
    pub out_dir: PathBuf,
    pub receipts_dir: PathBuf,
    pub guest_elf: Option<PathBuf>,
    pub no_submit: bool,
    /// Write the entries themselves to the log instead of commitments. Only
    /// for public logs whose entries are meant to be read.
    pub plain_leaves: bool,
}

/// The nonces that hide this batch's entries in the log, one per entry.
///
/// Written (0600) before anything is submitted, so a crash between submitting
/// and proving leaves commitments the operator can still open: rerun with
/// `--no-submit` and the same nonces are used.
fn batch_nonces(entries_path: &Path, count: usize) -> Result<Vec<Nonce>, String> {
    if let Some(nonces) = read_nonces(entries_path, count)? {
        return Ok(nonces);
    }
    let mut nonces = Vec::with_capacity(count);
    for _ in 0..count {
        nonces.push(fresh_salt()?);
    }
    write_nonces(entries_path, &nonces)?;
    Ok(nonces)
}

/// Extend a batch's nonces file to `count` nonces, drawing fresh ones for
/// the new leaves and creating the file if needed. Existing nonces are kept:
/// a manifest may already commit to the leaves they hide.
pub fn extend_nonces(entries_path: &Path, count: usize) -> Result<Vec<Nonce>, String> {
    assert!(count <= BATCH_ENTRIES_MAX + 1);
    let path = nonces_path(entries_path);
    let mut nonces = Vec::with_capacity(count);
    if path.exists() {
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            if nonces.len() == count {
                return Err(format!(
                    "{} has more nonces than its batch has leaves",
                    path.display()
                ));
            }
            nonces.push(
                unhex_hash(line.trim()).ok_or(format!("{}: not hex nonces", path.display()))?,
            );
        }
    }
    while nonces.len() < count {
        nonces.push(fresh_salt()?);
    }
    write_nonces(entries_path, &nonces)?;
    assert_eq!(nonces.len(), count);
    Ok(nonces)
}

/// Replace a batch's nonces file (0600).
pub fn write_nonces(entries_path: &Path, nonces: &[Nonce]) -> Result<(), String> {
    let mut text = String::with_capacity(nonces.len() * 65);
    for nonce in nonces {
        text.push_str(&hex(nonce));
        text.push('\n');
    }
    write_private(&nonces_path(entries_path), text.as_bytes())
}

pub fn nonces_path(entries_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.nonces", entries_path.display()))
}

/// The nonces `arbor prove` drew for a batch file, or `None` if it has none.
pub fn read_nonces(entries_path: &Path, count: usize) -> Result<Option<Vec<Nonce>>, String> {
    let path = nonces_path(entries_path);
    if !path.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut nonces = Vec::with_capacity(count);
    for line in text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .take(count + 1)
    {
        nonces.push(unhex_hash(line.trim()).ok_or(format!("{}: not hex nonces", path.display()))?);
    }
    if nonces.len() != count {
        return Err(format!(
            "{} has {} nonces for {count} entries",
            path.display(),
            nonces.len()
        ));
    }
    Ok(Some(nonces))
}

pub async fn prove(options: &ProveOptions) -> Result<PathBuf, String> {
    let policy_bytes =
        std::fs::read(&options.policy).map_err(|e| format!("{}: {e}", options.policy.display()))?;
    let policy = Policy::decode(&policy_bytes).map_err(|e| format!("policy: {e:?}"))?;
    let policy_id = PolicyId::of_bytes(&policy_bytes).0;
    let entries = read_entries(&options.entries)?;
    let window = match options.window {
        Some(window) => window,
        None => default_window(&entries)?,
    };
    let log = log::open(&options.log).await?;
    let locator = log.locator().to_string();
    // Auditors refuse proofs whose policy governs another log.
    if policy.origin != log.origin() {
        return Err(format!(
            "{} governs log {:?}, not {:?}; create a policy with --origin {}",
            options.policy.display(),
            policy.origin,
            log.origin(),
            log.origin()
        ));
    }

    let mut operator = match load_state(&options.state, &locator, &policy_id)? {
        Some(state) => state,
        None => {
            let size = log.latest().await?.tree_size;
            eprintln!("No state file: starting a new policy chain at log size {size}.");
            OperatorState {
                tree: log.frontier_at(size).await?,
                policy_state: State::default(),
                salt: [0; 32],
            }
        }
    };
    let size_old = operator.tree.size();
    let size_new = size_old + entries.len() as u64;

    let entries_new = if options.plain_leaves {
        EntriesNew::Plain(entries.clone())
    } else {
        let nonces = batch_nonces(&options.entries, entries.len())?;
        EntriesNew::Committed(
            nonces
                .into_iter()
                .zip(&entries)
                .map(|(nonce, entry)| CommittedEntry {
                    nonce,
                    entry: entry.clone(),
                })
                .collect(),
        )
    };
    // Native check first: a bad batch fails fast, with the reason. It sees
    // the leaf commitments, which signed manifests chain over.
    let salt_after = fresh_salt()?;
    let checked = match &entries_new {
        EntriesNew::Committed(leaves) => check_batch(
            &policy_bytes,
            operator.policy_state.clone(),
            &operator.salt,
            &salt_after,
            window,
            leaves,
        ),
        EntriesNew::Plain(leaves) => check_batch(
            &policy_bytes,
            operator.policy_state.clone(),
            &operator.salt,
            &salt_after,
            window,
            leaves,
        ),
    };
    let (_, policy_state_after) =
        checked.map_err(|rejection| format!("the batch breaks the policy: {rejection:?}"))?;
    // What the log stores: commitments, unless --plain-leaves.
    let log_leaves = entries_new.log_leaves();

    if !options.no_submit {
        let latest = log.latest().await?;
        if latest.tree_size != size_old {
            return Err(format!(
                "the log has {} leaves but the state file expects {size_old}: \
                 another writer appended, or a previous run submitted without proving \
                 (rerun with --no-submit)",
                latest.tree_size
            ));
        }
        eprintln!("Submitting {} entries to {locator}...", entries.len());
        for (offset, leaf) in log_leaves.iter().enumerate() {
            log.submit(leaf, size_old + offset as u64).await?;
        }
    }
    let head = log.wait_for_size(size_new).await?;
    // Prove exactly the log's leaves, never our own copy.
    let leaves = log.read_range(size_old, size_new).await?;
    if leaves != log_leaves {
        return Err(format!(
            "the log's leaves {size_old}..{size_new} are not this batch's {}",
            if options.plain_leaves {
                "entries"
            } else {
                "commitments"
            }
        ));
    }

    let state_before =
        guest::open_policy_state(&policy_bytes, &operator.policy_state, window, &entries_new)
            .map_err(|e| format!("policy check: {e:?}"))?;
    let witness = AppendWitness {
        frontier_old: operator.tree.frontier().to_vec(),
        tree_size_old: size_old,
        entries_new,
        policy: Some(PolicyWitness {
            policy_bytes: policy_bytes.clone(),
            state_before,
            salt_before: operator.salt,
            salt_after,
            window_not_before: window.not_before,
            window_not_after: window.not_after,
        }),
    };
    let statement = guest::append_checked(&witness).map_err(|e| format!("guest check: {e:?}"))?;
    let anchor = log.anchor(&head, size_new).await?;
    let anchor_head = TreeHead {
        size: head.tree_size,
        root: head.root_hash,
    };
    // The frontier in the state file must reproduce the log's own root.
    check_consistent(&statement, &anchor_head, anchor.consistency())
        .map_err(|e| format!("the local tree disagrees with the log: {e}"))?;

    eprintln!("Proving {} entries (this takes a while)...", entries.len());
    let (prove_fn, verifier) = setup_prover(load_guest(options.guest_elf.as_deref())?)?;
    let started = Instant::now();
    let (proven, proof, device) = prove_fn(PrivateInput::new(witness.clone()));
    if device.panic || proven != statement {
        return Err("the guest rejected a batch the native check accepted".into());
    }
    let proof_bytes = jolt_sdk::serialize_verifier_object(&proof).map_err(|e| e.to_string())?;
    let key_id = verifier.key_id().map_err(|e| e.to_string())?;
    eprintln!(
        "Proved in {:.1} s ({} KiB).",
        started.elapsed().as_secs_f64(),
        proof_bytes.len() / 1024
    );

    let file = ProofFile {
        statement,
        verifier_key_id: unhex_hash(&key_id).expect("SHA-256 hex"),
        proof_bytes,
        policy_bytes: Some(policy_bytes),
        anchor: Some(anchor),
    };
    std::fs::create_dir_all(&options.out_dir).map_err(|e| e.to_string())?;
    let out = options
        .out_dir
        .join(format!("{size_old:012}-{size_new:012}.arbor-proof.json"));
    std::fs::write(&out, file.to_json()).map_err(|e| format!("{}: {e}", out.display()))?;
    write_receipts(&options.receipts_dir, &witness, &statement)?;

    for leaf in &leaves {
        operator.tree.append(leaf);
    }
    assert_eq!(operator.tree.root(), statement.root_new);
    operator.policy_state = policy_state_after;
    operator.salt = salt_after;
    // A proven transition switched the policy: the next batch runs under
    // the new one, so the state file names it.
    let checked = statement.policy.expect("proven under a policy");
    if checked.policy_id_after != policy_id {
        eprintln!(
            "This batch switched the policy to {}: prove the next batch with that policy file.",
            hex(&checked.policy_id_after)
        );
    }
    save_state(
        &options.state,
        &locator,
        &checked.policy_id_after,
        &operator,
    )?;
    Ok(out)
}

fn write_receipts(
    dir: &Path,
    witness: &AppendWitness,
    statement: &AppendStatement,
) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let tree = BatchTree::new(witness);
    let entries: Vec<&[u8]> = match &witness.entries_new {
        EntriesNew::Committed(entries) => entries.iter().map(|e| e.entry.as_slice()).collect(),
        EntriesNew::Plain(leaves) => leaves.iter().map(Vec::as_slice).collect(),
    };
    for (offset, entry) in entries.into_iter().enumerate() {
        let leaf_index = statement.tree_size_old + offset as u64;
        let opened = tree.receipt(statement, leaf_index).expect("index in batch");
        let receipt = ReceiptFile {
            statement: *statement,
            leaf_index,
            inclusion: opened.inclusion.hashes,
            entry: entry.to_vec(),
            nonce: opened.nonce,
        };
        let path = dir.join(format!("{leaf_index:012}.arbor-receipt.json"));
        write_private(&path, receipt.to_json().as_bytes())?;
    }
    Ok(())
}
