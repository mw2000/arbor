//! `arbor disclose` and `arbor verify-disclosure`: prove one fact about the
//! private log (a balance, or totals over a range of entries), and check that
//! fact against an audited chain.
//!
//! A disclosure proof alone says "this holds for the state or range named in
//! the claim". It says something about *this* log only once the claim's
//! state commitment or roots are ones a verified append proof published,
//! which `arbor_verify::link_balance` and `link_range` check. So the verifier
//! audits the chain first, then verifies and links the disclosure.

use std::path::{Path, PathBuf};
use std::time::Instant;

use arbor_core::{AppendStatement, AppendWitness, CommittedEntry, EntriesNew, Hash, LeafMode};
use arbor_disclosure::{
    BalanceBound, BalanceClaim, BalanceWitness, Claim, DisclosureInput, DisclosureProof,
    DisclosureStatement, DisclosureWitness, Filter, QueryGuard, QueryLog, QueryPolicy, QueryRecord,
    QueryRefusal, RangeClaim, RangeWitness, DISCLOSURE_STATEMENT_VERSION,
};
use arbor_policy::State;
use arbor_proof_file::{hex, unhex_hash, DisclosureFile, ProofFile};
use arbor_verify::{link_balance, link_range, DisclosureVerifier};
use jolt_sdk::PrivateInput;
use serde::Serialize;

use crate::audit::{self, AuditReport};
use crate::check::CheckError;
use crate::log::{self, LogArgs};
use crate::prove::{self, GuestElf};

pub const REPORT_FORMAT: &str = "arbor-disclosure-report";
pub const REPORT_VERSION: u32 = 1;
/// Most proof files one range disclosure spans; the disclosure guest's trace
/// holds about 750 ledger entries, far fewer batches.
pub const RANGE_BATCHES_MAX: usize = 1024;

type ProveFn = Box<
    dyn Fn(
        PrivateInput<arbor_disclosure::DisclosureInput>,
    ) -> (
        DisclosureStatement,
        jolt_sdk::RV64IMACProof,
        jolt_sdk::JoltDevice,
    ),
>;

/// Load the disclosure program (`disclosure.elf` in `dir`, or compiled).
pub fn load_program(dir: Option<&Path>) -> Result<GuestElf, String> {
    prove::load_program(
        dir,
        "disclosure",
        arbor_disclosure::compile_prove_disclosure,
    )
}

/// Preprocess the disclosure program into a prover and its verifier.
pub fn setup_prover(mut program: GuestElf) -> Result<(ProveFn, DisclosureVerifier), String> {
    let started = Instant::now();
    arbor_verify::dory_setup::install_pinned().map_err(|e| e.to_string())?;
    let shared = arbor_disclosure::preprocess_shared_prove_disclosure(&mut program)
        .map_err(|e| format!("disclosure preprocessing failed: {e}"))?;
    let prover = arbor_disclosure::preprocess_prover_prove_disclosure(shared);
    let verifier = DisclosureVerifier::from_preprocessing(
        arbor_disclosure::verifier_preprocessing_from_prover_prove_disclosure(&prover),
    );
    let prove = arbor_disclosure::build_prover_prove_disclosure(program, prover);
    tracing::info!(
        seconds = started.elapsed().as_secs_f64(),
        "disclosure prover ready"
    );
    Ok((Box::new(prove), verifier))
}

// ---------------------------------------------------------------------------
// Operator: arbor disclose
// ---------------------------------------------------------------------------

pub struct BalanceOptions {
    /// The operator state file; its policy state is the one disclosed.
    pub state: PathBuf,
    /// The proof file of the batch that left that state.
    pub proof: PathBuf,
    pub account: u64,
    pub bound: BalanceBound,
}

pub struct RangeOptions {
    /// Proof files of consecutive batches; the range is all of their leaves.
    pub proofs: Vec<PathBuf>,
    /// The batch files those proofs appended, in the same order, with the
    /// `.nonces` files `arbor prove` wrote next to them.
    pub batches: Vec<PathBuf>,
    /// The log, to read the frontier when the range does not start at 0.
    pub log: LogArgs,
    pub filter: Filter,
}

/// The witness for a balance disclosure, checked natively against the proof
/// file it must link to.
pub fn balance_witness(options: &BalanceOptions) -> Result<(DisclosureWitness, ProofFile), String> {
    let (state, salt) = prove::read_policy_state(&options.state)?;
    let file = audit::read_proof_file(&options.proof).map_err(|e| e.to_string())?;
    let policy = file
        .statement
        .policy
        .ok_or("the proof file checked no policy, so it commits to no balances")?;
    let decoded = State::decode(&state).map_err(|e| format!("policy state: {e:?}"))?;
    if decoded.commit(&salt).0 != policy.state_after {
        return Err(format!(
            "{} holds the state after a different batch than {}; disclose against the \
             operator's latest proof file",
            options.state.display(),
            options.proof.display()
        ));
    }
    let witness = DisclosureWitness::Balance(BalanceWitness {
        state,
        salt,
        account: options.account,
        bound: options.bound,
    });
    Ok((witness, file))
}

/// The witness for a range disclosure over every leaf the proof files
/// appended, rebuilt from the batch files and their nonces.
pub async fn range_witness(
    options: &RangeOptions,
) -> Result<(DisclosureWitness, Vec<ProofFile>), String> {
    if options.proofs.is_empty() || options.proofs.len() > RANGE_BATCHES_MAX {
        return Err(format!("give 1 to {RANGE_BATCHES_MAX} proof files"));
    }
    if options.proofs.len() != options.batches.len() {
        return Err("give one --batch file per proof file, in the same order".into());
    }
    let mut files = Vec::with_capacity(options.proofs.len());
    for path in &options.proofs {
        files.push(audit::read_proof_file(path).map_err(|e| e.to_string())?);
    }
    let mut entries = Vec::new();
    for (index, (file, batch)) in files.iter().zip(&options.batches).enumerate() {
        let statement = &file.statement;
        if index > 0 && files[index - 1].statement.root_new != statement.root_old {
            return Err(format!(
                "{} does not continue the proof before it",
                options.proofs[index].display()
            ));
        }
        if statement.leaf_mode != LeafMode::Committed {
            return Err("range disclosures read committed logs only".into());
        }
        let batch_entries = prove::read_entries(batch)?;
        if batch_entries.len() as u64 != statement.leaves_appended_count() {
            return Err(format!(
                "{} has {} entries, but its proof appended {}",
                batch.display(),
                batch_entries.len(),
                statement.leaves_appended_count()
            ));
        }
        let nonces = prove::read_nonces(batch, batch_entries.len())?.ok_or(format!(
            "{} has no .nonces file; was it proven with arbor prove?",
            batch.display()
        ))?;
        for (nonce, entry) in nonces.into_iter().zip(batch_entries) {
            entries.push(CommittedEntry { nonce, entry });
        }
    }
    let first = files[0].statement;
    let frontier_old = if first.tree_size_old == 0 {
        Vec::new()
    } else {
        let log = log::open(&options.log).await?;
        let range = log.frontier_at(first.tree_size_old).await?;
        if range.root() != first.root_old {
            return Err(
                "the log's tree at the range start is not the first proof's root_old".into(),
            );
        }
        range.frontier().to_vec()
    };
    let witness = DisclosureWitness::Range(RangeWitness {
        range: AppendWitness {
            frontier_old,
            tree_size_old: first.tree_size_old,
            entries_new: EntriesNew::Committed(entries),
            policy: None,
        },
        filter: options.filter.clone(),
    });
    Ok((witness, files))
}

/// Largest query log `admit` replays, in bytes. A log past it must be
/// rotated: start a new one once a whole `requester_window_ms` has passed
/// since its last line, so no budget window spans the two.
pub const QUERY_LOG_BYTES_MAX: u64 = 64 << 20;

/// A JSON-lines file of every query decision the guard makes: the evidence
/// that the declared budgets were respected. Holds only public data. Every
/// line names its query policy, and one file holds one policy's decisions.
pub struct FileQueryLog {
    path: PathBuf,
    query_policy_id: Hash,
    /// Set while `replay` feeds old decisions back through the guard, so
    /// they are not written twice.
    replaying: std::cell::Cell<bool>,
    error: Option<String>,
}

impl FileQueryLog {
    pub fn new(path: PathBuf, query_policy_id: Hash) -> FileQueryLog {
        FileQueryLog {
            path,
            query_policy_id,
            replaying: std::cell::Cell::new(false),
            error: None,
        }
    }
}

impl QueryLog for FileQueryLog {
    fn record(&mut self, record: &QueryRecord) {
        use std::io::Write as _;
        if self.replaying.get() {
            return;
        }
        let line = serde_json::json!({
            "query_policy_id": hex(&self.query_policy_id),
            "time_ms": record.time_ms,
            "requester": record.requester,
            "account": record.account,
            "statement": record.statement,
            "refusal": record.refusal.map(|r| format!("{r:?}")),
        });
        let written = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .and_then(|mut file| writeln!(file, "{line}").and_then(|()| file.sync_all()));
        if let Err(e) = written {
            self.error = Some(format!("{}: {e}", self.path.display()));
        }
    }
}

/// The fields of a logged decision that budgets depend on.
#[derive(serde::Deserialize)]
struct LoggedQuery {
    query_policy_id: Option<String>,
    time_ms: u64,
    requester: String,
    account: Option<u64>,
    refusal: Option<String>,
}

/// Feed every decision in the guard's log back through the guard, so budgets
/// count queries from earlier runs, refusals included. `QueryGuard` counts an
/// attempt before it reads the witness, so a stand-in witness that names the
/// same account rebuilds the same counts. Each replayed decision must count
/// exactly as the logged one did, or the log was edited or written under
/// another policy. Returns the number of lines replayed.
fn replay(guard: &mut QueryGuard<FileQueryLog>) -> Result<u64, String> {
    let path = guard.log().path.clone();
    let policy_id = hex(&guard.policy().id());
    let size_bytes = match std::fs::metadata(&path) {
        Ok(metadata) => metadata.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    if size_bytes > QUERY_LOG_BYTES_MAX {
        return Err(format!(
            "{} is {size_bytes} bytes, over {QUERY_LOG_BYTES_MAX}; start a new log once a whole \
             budget window has passed since its last line",
            path.display()
        ));
    }
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    guard.log().replaying.set(true);
    let mut replayed = 0u64;
    for (index, line) in text.lines().enumerate() {
        let at = format!("{} line {}", path.display(), index + 1);
        let logged: LoggedQuery = serde_json::from_str(line).map_err(|e| format!("{at}: {e}"))?;
        if logged.query_policy_id.as_deref() != Some(policy_id.as_str()) {
            return Err(format!(
                "{at} was not logged under query policy {policy_id}; use one log per query policy"
            ));
        }
        let counted_logged = logged
            .refusal
            .as_deref()
            .is_none_or(|r| r.starts_with("Claim(") || r.starts_with("Witness("));
        let result = guard.check(&logged.requester, stand_in(logged.account), logged.time_ms);
        let counted_replayed = matches!(
            result,
            Ok(_) | Err(QueryRefusal::Claim(_)) | Err(QueryRefusal::Witness(_))
        );
        if counted_logged != counted_replayed {
            return Err(format!(
                "{at} does not replay: logged {:?}, replays as {:?}; the log was edited",
                logged.refusal,
                result.err()
            ));
        }
        replayed += 1;
    }
    guard.log().replaying.set(false);
    assert_eq!(replayed, text.lines().count() as u64);
    Ok(replayed)
}

/// A witness that names `account` the way a real query did and fails right
/// after the guard counts it: a balance witness with no state, or a range
/// witness whose time window is empty.
fn stand_in(account: Option<u64>) -> DisclosureWitness {
    match account {
        Some(account) => DisclosureWitness::Balance(BalanceWitness {
            state: Vec::new(),
            salt: [0; 32],
            account,
            bound: BalanceBound::AtLeast(0),
        }),
        None => DisclosureWitness::Range(RangeWitness {
            range: AppendWitness {
                frontier_old: Vec::new(),
                tree_size_old: 0,
                entries_new: EntriesNew::Plain(Vec::new()),
                policy: None,
            },
            filter: Filter {
                time_not_before: 1,
                time_not_after: 0,
                ..Filter::ANY
            },
        }),
    }
}

/// Run the query through the operator's guard under `policy`, log the
/// decision, and check that the claim links to `statements`, so a
/// disclosure that would not verify fails before proving. Returns the guest
/// input and the statement it must prove.
///
/// With `log`, the guard first replays every decision in it, so budgets span
/// runs; without it they count only this query.
pub fn admit(
    witness: DisclosureWitness,
    policy: QueryPolicy,
    requester: &str,
    log: Option<PathBuf>,
    statements: &[AppendStatement],
) -> Result<(DisclosureInput, DisclosureStatement), String> {
    assert!(!statements.is_empty());
    assert!(policy.is_valid());
    let time_ms = log::now_s().saturating_mul(1000);
    let input = match log {
        Some(path) => {
            let mut guard = QueryGuard::new(policy, FileQueryLog::new(path, policy.id()));
            replay(&mut guard)?;
            assert!(!guard.log().replaying.get());
            let result = guard.check(requester, witness, time_ms);
            if let Some(error) = &guard.log().error {
                return Err(format!("could not log the query decision: {error}"));
            }
            result
        }
        None => QueryGuard::new(policy, Vec::new()).check(requester, witness, time_ms),
    };
    let input = input.map_err(refusal_message)?;
    let statement = arbor_disclosure::disclose(&input).map_err(|e| format!("{e:?}"))?;
    assert_eq!(statement.query_policy_id, policy.id());
    match &statement.claim {
        Claim::Balance(claim) => {
            link_balance(claim, statements.last().expect("non-empty")).map_err(|e| e.to_string())?
        }
        Claim::Range(claim) => link_range(claim, &statements[0], statements.last().unwrap())
            .map_err(|e| e.to_string())?,
    }
    Ok((input, statement))
}

fn refusal_message(refusal: QueryRefusal) -> String {
    match refusal {
        QueryRefusal::Witness(arbor_disclosure::DisclosureError::BoundNotMet) => {
            "the balance does not meet that bound, so there is nothing true to prove".to_string()
        }
        QueryRefusal::Claim(claim) => format!("the query policy refuses this claim: {claim:?}"),
        QueryRefusal::Witness(other) => format!("the disclosure witness is invalid: {other:?}"),
        other => format!("the query guard refused the query: {other:?}"),
    }
}

/// Prove the disclosure and build its file.
pub fn prove_file(
    input: DisclosureInput,
    expected: &DisclosureStatement,
    append_key_id: Hash,
    guest_elf: Option<&Path>,
) -> Result<DisclosureFile, String> {
    let (prove_fn, verifier) = setup_prover(load_program(guest_elf)?)?;
    let started = Instant::now();
    let (statement, proof, device) = prove_fn(PrivateInput::new(input));
    if device.panic || statement != *expected {
        return Err("the disclosure guest rejected a witness the native check accepted".into());
    }
    let proof_bytes = jolt_sdk::serialize_verifier_object(&proof).map_err(|e| e.to_string())?;
    eprintln!(
        "Proved in {:.1} s ({} KiB).",
        started.elapsed().as_secs_f64(),
        proof_bytes.len() / 1024
    );
    let key_id = verifier.key_id().map_err(|e| e.to_string())?;
    Ok(DisclosureFile {
        statement,
        disclosure_key_id: unhex_hash(&key_id).expect("SHA-256 hex"),
        append_key_id,
        proof_bytes,
    })
}

// ---------------------------------------------------------------------------
// Verifier: arbor verify-disclosure
// ---------------------------------------------------------------------------

/// Checks the zero-knowledge proof of a disclosure statement.
pub trait DisclosureCheck {
    fn key_id(&self) -> Hash;
    /// `Ok(true)` verifies, `Ok(false)` does not, `Err` is malformed.
    fn verify(&self, proof: &DisclosureProof) -> Result<bool, String>;
}

pub struct JoltDisclosureCheck {
    verifier: DisclosureVerifier,
    key_id: Hash,
}

impl JoltDisclosureCheck {
    pub fn from_key_bytes(bytes: &[u8]) -> Result<JoltDisclosureCheck, String> {
        let verifier = DisclosureVerifier::from_key_bytes(bytes).map_err(|e| e.to_string())?;
        let key_id = verifier.key_id().map_err(|e| e.to_string())?;
        Ok(JoltDisclosureCheck {
            verifier,
            key_id: unhex_hash(&key_id).expect("SHA-256 hex"),
        })
    }
}

impl DisclosureCheck for JoltDisclosureCheck {
    fn key_id(&self) -> Hash {
        self.key_id
    }
    fn verify(&self, proof: &DisclosureProof) -> Result<bool, String> {
        self.verifier.verify(proof).map_err(|e| e.to_string())
    }
}

/// Verify `file` and link it to `batches`, the statements of an audited
/// chain in order. Returns the positions of the batches it links to.
/// The cheap checks (keys, version, links) run before the proof.
pub fn check_disclosure(
    file: &DisclosureFile,
    checker: &dyn DisclosureCheck,
    append_key_id: &Hash,
    query_policy_id: Option<&Hash>,
    batches: &[AppendStatement],
) -> Result<Vec<usize>, CheckError> {
    assert!(!batches.is_empty());
    if file.disclosure_key_id != checker.key_id() {
        return Err(CheckError::DisclosureKeyMismatch {
            file: hex(&file.disclosure_key_id),
            ours: hex(&checker.key_id()),
        });
    }
    if file.append_key_id != *append_key_id {
        return Err(CheckError::DisclosureChainKeyMismatch {
            file: hex(&file.append_key_id),
            ours: hex(append_key_id),
        });
    }
    if file.statement.version != DISCLOSURE_STATEMENT_VERSION {
        return Err(CheckError::DisclosureVersion {
            found: file.statement.version,
        });
    }
    if let Some(expected) = query_policy_id {
        if file.statement.query_policy_id != *expected {
            return Err(CheckError::DisclosureQueryPolicyMismatch {
                expected: hex(expected),
                found: hex(&file.statement.query_policy_id),
            });
        }
    }
    let linked = match &file.statement.claim {
        Claim::Balance(claim) => vec![link_balance_in(claim, batches)?],
        Claim::Range(claim) => link_range_in(claim, batches)?,
    };
    assert!(!linked.is_empty());
    let proof = DisclosureProof {
        statement: file.statement.clone(),
        proof_bytes: file.proof_bytes.clone(),
    };
    match checker.verify(&proof) {
        Ok(true) => Ok(linked),
        Ok(false) => Err(CheckError::DisclosureProofInvalid),
        Err(reason) => Err(CheckError::DisclosureProofMalformed(reason)),
    }
}

fn link_balance_in(claim: &BalanceClaim, batches: &[AppendStatement]) -> Result<usize, CheckError> {
    // The last match: one state commitment is one salt, so at most one batch
    // can leave it, barring a SHA-256 collision.
    batches
        .iter()
        .rposition(|batch| link_balance(claim, batch).is_ok())
        .ok_or_else(|| {
            CheckError::DisclosureNotLinked(format!(
                "no audited batch left policy state {}",
                hex(&claim.state)
            ))
        })
}

fn link_range_in(
    claim: &RangeClaim,
    batches: &[AppendStatement],
) -> Result<Vec<usize>, CheckError> {
    let not_linked = |what: String| CheckError::DisclosureNotLinked(what);
    let first = batches
        .iter()
        .position(|b| b.tree_size_old == claim.tree_size_old && b.root_old == claim.root_old)
        .ok_or_else(|| {
            not_linked(format!(
                "no audited batch starts at size {} with the claim's root_old",
                claim.tree_size_old
            ))
        })?;
    let last = batches
        .iter()
        .position(|b| b.tree_size_new == claim.tree_size_new && b.root_new == claim.root_new)
        .filter(|last| *last >= first)
        .ok_or_else(|| {
            not_linked(format!(
                "no audited batch ends at size {} with the claim's root_new",
                claim.tree_size_new
            ))
        })?;
    link_range(claim, &batches[first], &batches[last]).map_err(|e| not_linked(e.to_string()))?;
    Ok((first..=last).collect())
}

#[derive(Clone, Debug, Serialize)]
pub struct DisclosureReport {
    pub format: &'static str,
    pub version: u32,
    pub verdict: &'static str,
    pub file: String,
    pub disclosure_key_id: Option<String>,
    /// `QueryPolicy::id` of the guardrails the guest enforced.
    pub query_policy_id: Option<String>,
    /// Whether that is the unrestricted policy (any claim, no minimums).
    pub query_policy_unrestricted: Option<bool>,
    /// The proven range alignment, when the verifier gave the policy file.
    pub query_policy_alignment: Option<String>,
    /// The public statement exactly as the proof checked it.
    pub statement: Option<serde_json::Value>,
    /// The disclosed fact in words.
    pub answer: Option<String>,
    /// A range claim's filter in words.
    pub filter: Option<String>,
    /// Whether a count of zero proves absence (range claims only).
    pub complete: Option<bool>,
    /// Proof files of the audited batches the claim links to.
    pub linked_batches: Vec<String>,
    pub caveats: Vec<String>,
    pub chain: AuditReport,
    pub failure: Option<audit::FailureReport>,
}

/// Build the report: the audit, then the disclosure checked against it.
pub fn report(
    path: &Path,
    checker: &dyn DisclosureCheck,
    query_policy_id: Option<&Hash>,
    query_policy: Option<&QueryPolicy>,
    chain: AuditReport,
) -> DisclosureReport {
    assert!(
        query_policy.is_none() || query_policy.map(QueryPolicy::id).as_ref() == query_policy_id
    );
    let mut report = DisclosureReport {
        format: REPORT_FORMAT,
        version: REPORT_VERSION,
        verdict: "fail",
        file: path.display().to_string(),
        disclosure_key_id: Some(hex(&checker.key_id())),
        query_policy_id: None,
        query_policy_unrestricted: None,
        query_policy_alignment: None,
        statement: None,
        answer: None,
        filter: None,
        complete: None,
        linked_batches: Vec::new(),
        caveats: Vec::new(),
        chain,
        failure: None,
    };
    if report.chain.verdict != "pass" {
        return report;
    }
    let fail = |report: &mut DisclosureReport, error: CheckError| {
        report.failure = Some(audit::FailureReport {
            file: Some(path.display().to_string()),
            check: error.code(),
            reason: error.to_string(),
        });
    };
    let file = match audit::read_bounded(path)
        .and_then(|bytes| DisclosureFile::from_json(&bytes).map_err(CheckError::from))
    {
        Ok(file) => file,
        Err(error) => {
            fail(&mut report, error);
            return report;
        }
    };
    report.statement = serde_json::to_value(&file.statement).ok();
    let proven_policy_id = file.statement.query_policy_id;
    report.query_policy_id = Some(hex(&proven_policy_id));
    report.query_policy_unrestricted = Some(proven_policy_id == QueryPolicy::UNRESTRICTED.id());
    report.query_policy_alignment = query_policy.map(crate::query_policy::alignment);
    let append_key_id = unhex_hash(&report.chain.verifier_key_id).expect("SHA-256 hex");
    let statements: Vec<AppendStatement> =
        report.chain.batches.iter().map(|b| b.statement).collect();
    let linked =
        match check_disclosure(&file, checker, &append_key_id, query_policy_id, &statements) {
            Ok(linked) => linked,
            Err(error) => {
                fail(&mut report, error);
                return report;
            }
        };
    describe(&mut report, &file.statement.claim, &linked);
    report.verdict = "pass";
    report
}

fn describe(report: &mut DisclosureReport, claim: &Claim, linked: &[usize]) {
    let batches = &report.chain.batches;
    report.linked_batches = linked.iter().map(|i| batches[*i].file.clone()).collect();
    match claim {
        Claim::Balance(claim) => {
            let batch = &batches[linked[0]];
            let bound = match claim.bound {
                BalanceBound::Exact(value) => format!("exactly {value}"),
                BalanceBound::AtLeast(value) => format!("at least {value}"),
            };
            report.answer = Some(format!(
                "account {}'s balance was {bound} after the batch ending at log size {} \
                 (batch #{})",
                claim.account,
                batch.tree_size_new,
                linked[0] + 1
            ));
        }
        Claim::Range(claim) => {
            report.filter = Some(describe_filter(&claim.filter));
            let totals = claim.totals;
            report.answer = Some(format!(
                "of the {} entries in leaves [{}, {}), {} match the filter: debits {}, \
                 credits {}",
                claim.tree_size_new - claim.tree_size_old,
                claim.tree_size_old,
                claim.tree_size_new,
                totals.entries_matched,
                totals.debits,
                totals.credits
            ));
            if totals.leaves_manifest > 0 {
                report.caveats.push(format!(
                    "{} leaves are signed batch manifests, not entries; they are not counted",
                    totals.leaves_manifest
                ));
            }
            let complete = totals.entries_unreadable == 0;
            report.complete = Some(complete);
            if !complete {
                report.caveats.push(format!(
                    "{} entries could not be read by the filter, so a count of zero does not \
                     prove absence",
                    totals.entries_unreadable
                ));
            }
        }
    }
}

fn describe_filter(filter: &Filter) -> String {
    let mut parts = Vec::with_capacity(4);
    if filter.time_not_before > 0 || filter.time_not_after < u64::MAX {
        parts.push(format!(
            "timestamps in [{}, {}]",
            filter.time_not_before, filter.time_not_after
        ));
    }
    if let Some(signer) = &filter.signer {
        parts.push(format!("signer {}", hex(signer)));
    }
    if let Some(field) = &filter.field {
        parts.push(format!(
            "field {} = {:?}",
            field.tag,
            String::from_utf8_lossy(&field.value)
        ));
    }
    if let Some(ledger) = &filter.ledger {
        parts.push(match ledger.account {
            Some(account) => format!(
                "postings on account {account} (field {})",
                ledger.postings_tag
            ),
            None => format!("all postings (field {})", ledger.postings_tag),
        });
    }
    if parts.is_empty() {
        return "every entry".into();
    }
    parts.join(", ")
}

/// The human report.
pub fn render(report: &DisclosureReport) -> String {
    let mut out = String::new();
    let mut line = |text: String| {
        out.push_str(&text);
        out.push('\n');
    };
    line("Arbor disclosure report".into());
    line("=======================".into());
    let chain = &report.chain;
    let head = chain
        .head
        .as_ref()
        .map_or("(none)".to_string(), |h| format!("size {}", h.size));
    line(format!(
        "Audited chain  {} ({} batches, {} entries, head {head})",
        chain.verdict.to_uppercase(),
        chain.batches.len(),
        chain.entries_total
    ));
    if chain.verdict != "pass" {
        line(String::new());
        line(audit::render(chain));
        line("FAIL: the chain did not audit, so no disclosure about it can be trusted.".into());
        return out;
    }
    if let Some(key) = &report.disclosure_key_id {
        line(format!("Disclosure key {key}"));
    }
    if let (Some(id), Some(unrestricted)) =
        (&report.query_policy_id, report.query_policy_unrestricted)
    {
        let note = match (unrestricted, &report.query_policy_alignment) {
            (true, _) => "unrestricted: any claim, no minimum match count",
            (false, Some(_)) => "the published policy you gave",
            (false, None) => "compare with the query policy the operator published",
        };
        line(format!("Query policy   {id} ({note})"));
        if let Some(alignment) = &report.query_policy_alignment {
            line(format!("Alignment      {alignment}"));
        }
    }
    if let Some(filter) = &report.filter {
        line(format!("Filter         {filter}"));
    }
    for file in &report.linked_batches {
        line(format!("Linked to      {file}"));
    }
    if let Some(complete) = report.complete {
        line(format!(
            "Complete       {}",
            if complete {
                "yes: every entry in the range was read, so zero counts prove absence"
            } else {
                "no"
            }
        ));
    }
    for caveat in &report.caveats {
        line(format!("Caveat         {caveat}"));
    }
    line(String::new());
    match (&report.failure, &report.answer) {
        (Some(failure), _) => line(format!("FAIL: {} [{}]", failure.reason, failure.check)),
        (None, Some(answer)) => line(format!("PASS: {answer}.")),
        (None, None) => unreachable!("a passing report has an answer"),
    }
    out
}

#[cfg(test)]
mod tests;
