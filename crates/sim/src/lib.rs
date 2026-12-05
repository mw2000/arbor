//! Deterministic simulation testing (DST) for the Arbor engine.
//!
//! [`run`] drives the real [`arbor_server::node::Node`] for one seed: a seeded clock and PRNG,
//! a simulated log that delays, drops, reorders, lies about, and forks its history
//! ([`log::SimLog`]), a store that fails before or after writes ([`store::FaultyStore`]),
//! process crashes and restarts, and a stub prover that runs the guest's exact computation
//! natively. Invariants are checked after every step; a healing phase then turns faults off and
//! checks that everything settles. Every choice comes from the seed, so a failing seed replays
//! exactly: `cargo run -p arbor-sim -- --seed N`.

pub mod log;
pub mod prng;
pub mod store;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use arbor_chain::{check_links, ChainHead, ChainRules, PolicyRequirement};
use arbor_core::{commit_entry, AppendProof, AppendWitness, LeafMode, Nonce};
use arbor_log::LogError;
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::{
    build_manifest, EntryBuilder, LedgerRule, ManifestRule, Policy, SignerKey, SignerRule, State,
    TimeRule, Window,
};
use arbor_server::node::{
    Incident, Mismatch, Node, NodeConfig, NodeError, PolicyConfig, ProveOutcome, Prover,
    SyncOutcome, REQUEUE_INTERVAL_MS,
};
use arbor_store::{
    Checkpoint, ManifestOpen, MemoryStore, ProofJob, ProofJobState, Store, Submission,
    SubmissionState,
};
use ed25519_dalek::{Signer, SigningKey};

use crate::log::{LogFaults, SimLog, View};
use crate::prng::Prng;
use crate::store::{FaultState, FaultyStore};

/// Most leaves one write call carries: one submission.
pub const LEAVES_PER_CALL_MAX: usize = arbor_store::engine::SUBMISSION_LEAVES_MAX;
/// Bounds on chaos steps per seed.
pub const STEPS_MIN: u64 = 200;
pub const STEPS_MAX: u64 = 800;
/// Most entries one simulated submission holds.
/// The simulated policed log.
const ORIGIN: &str = "sim.arbor/ledger";
const SUBMISSION_ENTRIES_MAX: u64 = 4;
/// Most open submissions the workload keeps; it stops submitting above this.
const OPEN_SUBMISSIONS_MAX: usize = 64;
/// Healing rounds before a seed that has not settled fails.
const HEAL_ROUNDS_MAX: u64 = 64;
/// Most sync steps one healing round takes to catch up.
const HEAL_SYNCS_MAX: u64 = 4096;
/// Most simulated prove loops.
const PROVE_LOOPS_MAX: u64 = 4;
/// Largest clock advance per step.
const TICK_MS_MAX: u64 = 3000;

const TAG_POSTINGS: u16 = 1;
const ISSUER: u64 = 0;
const ACCOUNTS: u64 = 4;
const WINDOW: Window = Window {
    not_before: 0,
    not_after: 1 << 40,
};

type SimNode = Node<SimLog, SimLog, FaultyStore, StubProver>;

/// A policed-log incident the scenario provokes on purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provoke {
    /// Another writer appends to the policed log.
    ForeignLeaf,
    /// The log sequences one write call's leaves in reverse.
    Reorder,
}

/// Everything the seed decides up front.
#[derive(Clone, Debug)]
pub struct Scenario {
    pub policed: bool,
    pub steps: u64,
    pub proof_job_leaves_max: u64,
    pub log_faults: LogFaults,
    pub store_fault_per_mille: u32,
    pub crash_per_mille: u32,
    pub prover_fault_per_mille: u32,
    /// Chance per process start that the prover's Dory cache or guest build is not the pinned
    /// one, so its verifier key differs from the pin.
    pub misconfigured_per_mille: u32,
    /// Concurrent prove loops (remote provers), each leasing its own job.
    pub prove_loops: u64,
    pub proof_lease_ms: u64,
    /// Chance per prove action that a loop holding a job dies mid-proof.
    pub worker_crash_per_mille: u32,
    /// Unpoliced logs: chance per step that another writer appends.
    pub foreign_per_mille: u32,
    pub provoke: Option<Provoke>,
    /// Unpoliced logs: split the log's history once, and show syncs either side.
    pub fork: bool,
    /// Roll the log back once to a size below the verified checkpoint (sometimes to empty).
    pub rollback: bool,
}

impl Scenario {
    pub fn generate(prng: &mut Prng) -> Self {
        let policed = prng.chance(500);
        // A fifth of seeds run without faults, so the happy path is swept too.
        let calm = prng.chance(200);
        let rate = |prng: &mut Prng, max: u64| if calm { 0 } else { prng.below(max + 1) as u32 };
        let log_faults = LogFaults {
            error: rate(prng, 100),
            stale_root: rate(prng, 150),
            forged_root: rate(prng, 50),
            short_read: rate(prng, 200),
            corrupt_leaf: rate(prng, 50),
            corrupt_proof: rate(prng, 50),
            drop_write: rate(prng, 150),
            ack_lost: rate(prng, 150),
        };
        let provoke = match (policed && !calm, prng.below(10)) {
            (true, 0) => Some(Provoke::ForeignLeaf),
            (true, 1) => Some(Provoke::Reorder),
            _ => None,
        };
        Scenario {
            policed,
            steps: prng.range(STEPS_MIN, STEPS_MAX),
            proof_job_leaves_max: prng.range(1, 8),
            log_faults,
            store_fault_per_mille: rate(prng, 50),
            crash_per_mille: rate(prng, 30),
            // A failed proof is terminal, which a policed log treats as a gap; only unpoliced
            // seeds inject prover failures.
            prover_fault_per_mille: if policed { 0 } else { rate(prng, 100) },
            foreign_per_mille: if policed { 0 } else { rate(prng, 100) },
            misconfigured_per_mille: rate(prng, 300),
            // Drawn in `Sim::new` from their own stream, so other choices replay unchanged.
            prove_loops: 1,
            proof_lease_ms: arbor_server::node::PROOF_LEASE_MS_DEFAULT,
            worker_crash_per_mille: 0,
            provoke,
            fork: !policed && !calm && prng.chance(150),
            rollback: false,
        }
    }
}

/// Counts reported per seed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub seed: u64,
    pub policed: bool,
    pub steps: u64,
    pub submitted: u64,
    pub rejected: u64,
    pub crashes: u64,
    /// Process starts whose prover key was not the pin, so the prover refused to start.
    pub refused_starts: u64,
    pub store_faults: u64,
    pub log_faults: u64,
    pub mismatches: u64,
    pub incident: Option<&'static str>,
    pub tree_size: u64,
    pub proofs: u64,
    /// Prove loops that died mid-proof, results that arrived after their lease expired, and
    /// results dropped because another prover finished the job first.
    pub worker_crashes: u64,
    pub late_results: u64,
    pub superseded: u64,
    /// Checkpoints seen ending inside a signed manifest.
    pub manifests_open_seen: u64,
    /// The log rolled back below the checkpoint, and the node reported it.
    pub rollback_detected: bool,
    pub prove_loops: u64,
}

impl std::fmt::Display for Summary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "seed {} {}: {} steps, {} submitted, {} rejected, {} crashes ({} refused prover starts), {} store faults, \
             {} log faults, {} mismatches detected, incident {:?}, tree {}, {} proofs, \
             {} checks inside an open manifest, rollback detected {}, {} prove loops: \
             {} worker crashes, {} late results, {} superseded",
            self.seed,
            if self.policed { "policed" } else { "open" },
            self.steps,
            self.submitted,
            self.rejected,
            self.crashes,
            self.refused_starts,
            self.store_faults,
            self.log_faults,
            self.mismatches,
            self.incident,
            self.tree_size,
            self.proofs,
            self.manifests_open_seen,
            self.rollback_detected,
            self.prove_loops,
            self.worker_crashes,
            self.late_results,
            self.superseded,
        )
    }
}

/// Runs the guest's computation natively, failing on demand. Its "proof" is the verifier key
/// ID of the Dory setup and guest it was started with, so the store shows which key made it.
#[derive(Clone)]
pub struct StubProver {
    faults: Arc<Mutex<(Prng, u32)>>,
    key_id: Arc<Mutex<[u8; 32]>>,
}

/// The pinned append verifier key ID (`arbor_verify::APPEND_VERIFIER_KEY_ID`) as bytes.
fn pinned_key_id() -> [u8; 32] {
    let hex = arbor_verify::APPEND_VERIFIER_KEY_ID;
    assert_eq!(hex.len(), 64);
    let mut key = [0u8; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).expect("hex pin");
    }
    key
}

impl Prover for StubProver {
    fn prove(&self, witness: &AppendWitness) -> Result<AppendProof, String> {
        {
            let mut faults = self.faults.lock().expect("prover lock");
            let rate = faults.1;
            if faults.0.chance(rate) {
                return Err("injected prover failure".into());
            }
        }
        let statement = guest::append_checked(witness).map_err(|e| format!("{e:?}"))?;
        let key_id = *self.key_id.lock().expect("prover lock");
        Ok(AppendProof::new(statement, key_id.to_vec()))
    }
}

/// Poll a future that never waits: every simulated component answers immediately.
fn ready<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("a simulated call must not wait"),
    }
}

/// What the simulator knows the client was told about a submission.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Told {
    /// `submit` returned Ok: the submission must exist from now on.
    Accepted,
    /// `submit` failed in the store: it may or may not exist.
    Unknown,
}

/// Most entries one simulated manifest covers.
const MANIFEST_ENTRIES_MAX: u64 = 6;

fn postings(from: u64, to: u64, amount: u64) -> Vec<u8> {
    let posting = |account, side| Posting {
        account,
        side,
        amount,
    };
    encode_postings(&[posting(from, Side::Debit), posting(to, Side::Credit)])
}

/// The policed workload: signed ledger transfers and signed manifests.
struct Ledger {
    key: SigningKey,
    policy: Policy,
    timestamp: u64,
    /// Sequence number of the last admitted manifest.
    /// The signer's last admitted sequence number, shared by its manifests
    /// and its signed transfers. A rejected submission uses none, so the next
    /// one reuses its numbers.
    seq: u64,
    /// Covered entries of the admitted, open manifest not yet admitted, with their nonces.
    covered: Vec<(Vec<u8>, Nonce)>,
}

/// One policed submission, and what admitting it changes in the workload.
struct Batch {
    entries: Vec<Vec<u8>>,
    nonces: Vec<Nonce>,
    /// Admitting this opens a manifest whose covered entries this batch does not hold.
    covered_rest: Vec<(Vec<u8>, Nonce)>,
    /// Covered entries of the open manifest this batch admits.
    covered_taken: usize,
    opens_manifest: bool,
    /// Signed messages (a manifest, or transfers) whose sequence numbers
    /// admission uses up.
    signed: u64,
}

impl Ledger {
    fn new(prng: &mut Prng) -> Self {
        let key = SigningKey::from_bytes(&prng.bytes32());
        let policy = Policy {
            signer: Some(SignerRule::new(vec![SignerKey::Ed25519(
                key.verifying_key().to_bytes(),
            )])),
            schema: None,
            time: Some(TimeRule { strict: true }),
            ledger: Some(LedgerRule {
                postings_tag: TAG_POSTINGS,
                issuers: vec![ISSUER],
            }),
            manifest: Some(ManifestRule {
                entries_max: MANIFEST_ENTRIES_MAX as u16,
            }),
            ..Policy::new(ORIGIN)
        };
        Ledger {
            key,
            policy,
            timestamp: 1,
            seq: 0,
            covered: Vec::new(),
        }
    }

    /// The next policed submission. While a manifest is open, only its covered entries; else
    /// sometimes a new signed manifest (with its first covered entries), else transfers.
    fn batch(&mut self, prng: &mut Prng) -> Batch {
        if !self.covered.is_empty() {
            let take = prng.range(1, self.covered.len() as u64) as usize;
            return Batch {
                entries: self.covered[..take].iter().map(|c| c.0.clone()).collect(),
                nonces: self.covered[..take].iter().map(|c| c.1).collect(),
                covered_rest: Vec::new(),
                covered_taken: take,
                opens_manifest: false,
                signed: 0,
            };
        }
        if prng.chance(150) {
            // Issuer payouts never overdraw and have increasing timestamps: the policy admits
            // every covered entry, so a manifest never stays open for a policy reason.
            let count = prng.range(1, MANIFEST_ENTRIES_MAX);
            let signer = self.key.verifying_key().to_bytes();
            let covered: Vec<(Vec<u8>, Nonce)> = (0..count)
                .map(|_| {
                    self.timestamp += 1;
                    let to = prng.range(1, ACCOUNTS - 1);
                    let entry = EntryBuilder::new(self.policy.origin_id(), 0, self.timestamp)
                        .field(TAG_POSTINGS, postings(ISSUER, to, prng.range(1, 30)))
                        .build(&signer, |_| [0; 64]);
                    (entry, prng.bytes32())
                })
                .collect();
            let commitments: Vec<_> = covered.iter().map(|(e, n)| commit_entry(n, e)).collect();
            let manifest = build_manifest(
                &self.policy.origin_id(),
                &self.policy.id(),
                &signer,
                self.seq + 1,
                self.timestamp,
                &commitments,
                |message| self.key.sign(message).to_bytes(),
            );
            let take = prng.below(count + 1) as usize;
            let mut entries = vec![manifest];
            let mut nonces = vec![prng.bytes32()];
            entries.extend(covered[..take].iter().map(|c| c.0.clone()));
            nonces.extend(covered[..take].iter().map(|c| c.1));
            return Batch {
                entries,
                nonces,
                covered_rest: covered[take..].to_vec(),
                covered_taken: 0,
                opens_manifest: true,
                signed: 1,
            };
        }
        let count = prng.range(1, SUBMISSION_ENTRIES_MAX);
        let entries: Vec<Vec<u8>> = (0..count)
            .map(|i| self.transfer(prng, self.seq + 1 + i))
            .collect();
        let nonces = (0..count).map(|_| prng.bytes32()).collect();
        Batch {
            entries,
            nonces,
            covered_rest: Vec::new(),
            covered_taken: 0,
            opens_manifest: false,
            signed: count,
        }
    }

    fn admitted(&mut self, batch: Batch) {
        self.covered.drain(..batch.covered_taken);
        self.seq += batch.signed;
        if batch.opens_manifest {
            assert!(self.covered.is_empty());
            self.covered = batch.covered_rest;
        }
    }

    /// A transfer, the signer's `seq`th signed message, that may overdraw or
    /// reuse a timestamp, so admission rejects some.
    fn transfer(&mut self, prng: &mut Prng, seq: u64) -> Vec<u8> {
        let from = prng.below(ACCOUNTS);
        let to = (from + prng.range(1, ACCOUNTS - 1)) % ACCOUNTS;
        let amount = prng.range(1, 30);
        let timestamp = if prng.chance(50) {
            self.timestamp.saturating_sub(prng.below(3))
        } else {
            self.timestamp += 1;
            self.timestamp
        };
        EntryBuilder::new(self.policy.origin_id(), seq, timestamp)
            .field(TAG_POSTINGS, postings(from, to, amount))
            .build(&self.key.verifying_key().to_bytes(), |m| {
                self.key.sign(m).to_bytes()
            })
    }
}

struct Sim {
    seed: u64,
    scenario: Scenario,
    prng: Prng,
    clock_ms: u64,
    config: NodeConfig,
    log: SimLog,
    store: FaultyStore,
    prover: StubProver,
    /// Whether the prover passed the startup pin check. Like the service and `arbor-prover`, a
    /// prover whose verifier key is not the pin refuses to start, and proves nothing.
    prover_started: bool,
    /// The job each prove loop holds a lease on and is proving, by holder.
    in_flight: Vec<Option<ProofJob>>,
    /// Drives prove-loop choices, separate from the main stream.
    prove_prng: Prng,
    /// Completions the node reported, by job; each job completes exactly once.
    completions: BTreeMap<u64, u64>,
    node: SimNode,
    ledger: Option<Ledger>,
    // What the simulator observed, checked against the store every step.
    told: BTreeMap<String, Told>,
    first_leaves: BTreeMap<String, Vec<Vec<u8>>>,
    log_indexes: BTreeMap<(String, usize), u64>,
    terminal: BTreeMap<String, SubmissionState>,
    proofs: BTreeMap<u64, AppendProof>,
    checkpoint_size: u64,
    /// The history the node committed to past a fork, once it has.
    adopted: Option<View>,
    /// The incident the scenario provoked, with the first log index it applies to.
    provoked_at: Option<u64>,
    /// Whether the node reported a mismatch after the log rolled back.
    rollback_detected: bool,
    /// The open manifest at the last checked checkpoint.
    manifest_open: Option<ManifestOpen>,
    summary: Summary,
}

/// Run one seed. Panics, with the seed in the message, on any invariant violation.
pub fn run(seed: u64) -> Summary {
    let mut sim = Sim::new(seed);
    for _ in 0..sim.scenario.steps {
        sim.step();
        sim.check();
    }
    sim.heal();
    sim.summary.steps = sim.scenario.steps;
    sim.summary.tree_size = sim.checkpoint().tree_size;
    sim.summary.proofs = sim.proofs.len() as u64;
    sim.summary.log_faults = sim.log.state().stats.faults;
    sim.summary.rollback_detected = sim.rollback_detected;
    sim.summary.prove_loops = sim.scenario.prove_loops;
    sim.summary
}

impl Sim {
    fn new(seed: u64) -> Self {
        let mut prng = Prng::new(seed);
        let mut scenario = Scenario::generate(&mut prng);
        let calm = scenario.log_faults.error == 0 && scenario.store_fault_per_mille == 0;
        let mut lease_prng = Prng::new(seed ^ 0x6C65_6173_6573);
        scenario.prove_loops = lease_prng.range(1, PROVE_LOOPS_MAX);
        // Short leases (a few ticks) so expiry, re-leasing, and late results happen often.
        scenario.proof_lease_ms = lease_prng.range(TICK_MS_MAX, 8 * TICK_MS_MAX);
        scenario.worker_crash_per_mille = if calm {
            0
        } else {
            lease_prng.below(150) as u32
        };
        scenario.rollback = !calm
            && scenario.provoke.is_none()
            && !scenario.fork
            && Prng::new(seed ^ 0x726F_6C6C_6261_636B).chance(150);
        let ledger = scenario.policed.then(|| Ledger::new(&mut prng));
        let prove_loops = scenario.prove_loops as usize;
        let config = NodeConfig {
            proof_job_leaves_max: scenario.proof_job_leaves_max,
            proof_lease_ms: scenario.proof_lease_ms,
            policy: ledger.as_ref().map(|ledger| PolicyConfig {
                policy_bytes: ledger.policy.encode(),
                window: WINDOW,
            }),
            ..NodeConfig::default()
        };
        let log = SimLog::new(prng.fork(1));
        log.state().faults = scenario.log_faults;
        let store = FaultyStore {
            inner: Arc::new(MemoryStore::new()),
            faults: Arc::new(Mutex::new(FaultState {
                prng: prng.fork(2),
                rate_per_mille: scenario.store_fault_per_mille,
                fired: Vec::new(),
            })),
        };
        let prover = StubProver {
            faults: Arc::new(Mutex::new((prng.fork(3), scenario.prover_fault_per_mille))),
            key_id: Arc::new(Mutex::new(pinned_key_id())),
        };
        let node = Node::new(
            log.clone(),
            log.clone(),
            store.clone(),
            prover.clone(),
            config.clone(),
        );
        Sim {
            seed,
            summary: Summary {
                seed,
                policed: scenario.policed,
                ..Summary::default()
            },
            scenario,
            prng,
            clock_ms: 0,
            config,
            log,
            store,
            prover,
            prover_started: true,
            in_flight: vec![None; prove_loops],
            prove_prng: Prng::new(seed ^ 0x7072_6F76_6573),
            completions: BTreeMap::new(),
            node,
            ledger,
            told: BTreeMap::new(),
            first_leaves: BTreeMap::new(),
            log_indexes: BTreeMap::new(),
            terminal: BTreeMap::new(),
            proofs: BTreeMap::new(),
            checkpoint_size: 0,
            adopted: None,
            provoked_at: None,
            manifest_open: None,
            rollback_detected: false,
        }
    }

    fn fail(&self, message: impl std::fmt::Display) -> ! {
        panic!("seed {}: {message}", self.seed);
    }

    /// The durable checkpoint, read past the fault injector.
    fn checkpoint(&self) -> Checkpoint {
        use arbor_store::Store;
        self.store
            .inner
            .checkpoint()
            .expect("memory store reads")
            .unwrap_or_else(Checkpoint::empty)
    }

    fn restart(&mut self) {
        self.summary.crashes += 1;
        let key_id = if self.prng.chance(self.scenario.misconfigured_per_mille) {
            self.prng.bytes32()
        } else {
            pinned_key_id()
        };
        *self.prover.key_id.lock().expect("prover lock") = key_id;
        self.prover_started = key_id == pinned_key_id();
        self.summary.refused_starts += u64::from(!self.prover_started);
        // Prove loops run in the service process: their in-flight work dies with it, and their
        // leases stay until they expire or the same holder takes them back.
        self.in_flight.iter_mut().for_each(|slot| *slot = None);
        self.node = Node::new(
            self.log.clone(),
            self.log.clone(),
            self.store.clone(),
            self.prover.clone(),
            self.config.clone(),
        );
    }

    fn step(&mut self) {
        self.clock_ms += self.prng.below(TICK_MS_MAX + 1);
        match self.prng.below(100) {
            0..=17 => self.submit(),
            18..=42 => self.sync(),
            43..=57 => self.prove(),
            58..=64 => self.settle(),
            65..=79 => self.requeue(),
            80..=96 => {
                let reverse = self.scenario.provoke == Some(Provoke::Reorder)
                    && self.provoked_at.is_none()
                    && self.prng.chance(200);
                if let Some(first) = self.log.state().integrate_one(reverse) {
                    self.provoked_at = Some(first);
                }
            }
            _ => self.disturb(),
        }
        let fired: Vec<_> = std::mem::take(&mut self.store.faults.lock().expect("faults").fired);
        self.summary.store_faults += fired.len() as u64;
        // A storage fault is often a crash at that exact point.
        let crash_now = !fired.is_empty() && self.prng.chance(500);
        if crash_now || self.prng.chance(self.scenario.crash_per_mille) {
            self.restart();
        }
    }

    /// Foreign writers and forks.
    fn disturb(&mut self) {
        let leaf = self.prng.bytes32().to_vec();
        if self.scenario.provoke == Some(Provoke::ForeignLeaf) && self.provoked_at.is_none() {
            if self.prng.chance(100) {
                let mut log = self.log.state();
                self.provoked_at = Some(log.honest.size());
                log.append_foreign(leaf);
            }
            return;
        }
        if self.scenario.fork && self.log.state().fork.is_none() && self.prng.chance(100) {
            let count = self.prng.range(1, 6);
            let fork_leaves = (0..count).map(|i| {
                let mut leaf = leaf.clone();
                leaf[0] = leaf[0].wrapping_add(1 + i as u8);
                leaf
            });
            self.log.state().fork(fork_leaves.collect(), leaf);
            return;
        }
        if self.scenario.rollback
            && self.log.state().lost.is_none()
            && self.checkpoint_size > 0
            && self.prng.chance(100)
        {
            let size = if self.prng.chance(500) {
                0
            } else {
                self.prng.below(self.checkpoint_size)
            };
            self.log.state().rollback(size);
            return;
        }
        if self
            .prng
            .chance(self.scenario.foreign_per_mille.saturating_mul(10).min(1000))
        {
            self.log.state().append_foreign(leaf);
        }
    }

    fn submit(&mut self) {
        let open = self
            .told
            .keys()
            .filter(|id| !self.terminal.contains_key(*id))
            .count();
        if open >= OPEN_SUBMISSIONS_MAX {
            return;
        }
        // Sometimes reuse an accepted ID: the store must refuse it and keep the original.
        let accepted: Vec<String> = self
            .told
            .iter()
            .filter(|(_, told)| **told == Told::Accepted)
            .map(|(id, _)| id.clone())
            .collect();
        let duplicate = !accepted.is_empty() && self.prng.chance(30);
        let id = if duplicate {
            accepted[self.prng.below(accepted.len() as u64) as usize].clone()
        } else {
            format!("job-{}", self.told.len())
        };
        let mut batch = None;
        let (entries, nonces) = match &mut self.ledger {
            Some(ledger) if !duplicate => {
                let next = ledger.batch(&mut self.prng);
                let drawn = (next.entries.clone(), next.nonces.clone());
                batch = Some(next);
                drawn
            }
            _ => {
                let count = self.prng.range(1, SUBMISSION_ENTRIES_MAX);
                let mut entries = Vec::with_capacity(count as usize);
                let mut nonces = Vec::with_capacity(count as usize);
                for i in 0..count {
                    let entry = match &mut self.ledger {
                        // A duplicate ID is refused, so its numbers stay unused.
                        Some(ledger) => {
                            let seq = ledger.seq + 1 + i;
                            ledger.transfer(&mut self.prng, seq)
                        }
                        None => {
                            let len = self.prng.range(1, 48);
                            (0..len).map(|_| self.prng.below(256) as u8).collect()
                        }
                    };
                    entries.push(entry);
                    nonces.push(self.prng.bytes32());
                }
                (entries, nonces)
            }
        };
        {
            let mut log = self.log.state();
            for (entry, nonce) in entries.iter().zip(&nonces) {
                log.forbidden.insert(entry.clone());
                log.forbidden.insert(nonce.to_vec());
            }
        }
        let manifest_work = batch
            .as_ref()
            .is_some_and(|batch| batch.opens_manifest || batch.covered_taken > 0);
        let result = ready(self.node.submit(&id, entries, nonces, self.clock_ms));
        if let Some(batch) = batch {
            // A store fault leaves admission unknown to the client; the durable store decides.
            use arbor_store::Store;
            let stored = self
                .store
                .inner
                .submission(&id)
                .expect("memory store reads");
            if manifest_work && matches!(result, Err(NodeError::PolicyRejected(_))) {
                self.fail(format!(
                    "admission rejected valid manifest work {id}: {result:?}"
                ));
            }
            if stored.is_some() {
                self.ledger.as_mut().expect("policed").admitted(batch);
            }
        }
        if duplicate {
            if result.is_ok() {
                self.fail(format!("duplicate ID {id} was accepted"));
            }
            return;
        }
        match result {
            Ok(()) => {
                self.summary.submitted += 1;
                self.told.insert(id, Told::Accepted);
            }
            Err(NodeError::PolicyRejected(_)) => {
                self.summary.rejected += 1;
                // Rejected whole and never stored; the ID is not reused.
                self.told.insert(id.clone(), Told::Unknown);
                self.terminal.insert(
                    id,
                    SubmissionState::Failed {
                        error: "rejected".into(),
                    },
                );
            }
            Err(NodeError::Store(_)) | Err(NodeError::Halted(_)) => {
                self.told.insert(id, Told::Unknown);
            }
            Err(error) => self.fail(format!("submit failed unexpectedly: {error}")),
        }
    }

    fn sync(&mut self) {
        let view = {
            let mut log = self.log.state();
            log.view = if log.fork.is_some() && self.prng.chance(300) {
                View::Fork
            } else {
                View::Honest
            };
            log.view
        };
        let faults_before = self.log.state().stats.faults;
        let result = ready(self.node.sync_step(self.prng.bytes32()));
        let lied = self.log.state().stats.faults > faults_before;
        let last_root_honest = self.log.state().last_root_honest;
        self.log.state().view = View::Honest;
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(NodeError::Log(_)) | Err(NodeError::Store(_)) => return,
            Err(error) => self.fail(format!("sync failed unexpectedly: {error}")),
        };
        match outcome {
            SyncOutcome::UpToDate { .. } if !last_root_honest => {
                self.fail("a forged root was accepted as up to date")
            }
            SyncOutcome::Mismatch(mismatch) => {
                let rolled_back = self.log.state().lost.is_some();
                if matches!(mismatch, Mismatch::Rollback { .. }) && !rolled_back {
                    self.fail(format!(
                        "rollback reported for a log that kept history: {mismatch:?}"
                    ));
                }
                self.rollback_detected |= rolled_back;
                let crossed = self.adopted.is_some_and(|adopted| adopted != view);
                if !lied && !crossed && !rolled_back {
                    self.fail(format!("false mismatch from an honest log: {mismatch:?}"));
                }
                self.summary.mismatches += 1;
            }
            SyncOutcome::Halted(incident) => {
                self.summary.incident = Some(incident.kind());
                self.check_incident(&incident, lied);
            }
            _ => {}
        }
    }

    /// A halt must be the incident the scenario provoked, at the index it provoked it.
    fn check_incident(&self, incident: &Incident, lied: bool) {
        let expected = match (self.scenario.provoke, self.provoked_at) {
            (Some(Provoke::ForeignLeaf), Some(at)) => Incident::ForeignLeaf { log_index: at },
            (Some(Provoke::Reorder), Some(at)) => Incident::OutOfOrder { log_index: at },
            _ => {
                let cause = if lied {
                    "after a transient log fault"
                } else {
                    "with nothing provoked"
                };
                self.fail(format!("policed log halted {cause}: {incident:?}"))
            }
        };
        if *incident != expected {
            self.fail(format!("halted with {incident:?}, expected {expected:?}"));
        }
    }

    /// One action of one prove loop: lease a job, or finish (or die proving) the job it holds.
    fn prove(&mut self) {
        if !self.prover_started {
            return;
        }
        let holder = self.prove_prng.below(self.scenario.prove_loops);
        let Some(job) = self.in_flight[holder as usize].clone() else {
            self.lease(holder);
            return;
        };
        self.in_flight[holder as usize] = None;
        if self.prove_prng.chance(self.scenario.worker_crash_per_mille) {
            self.summary.worker_crashes += 1;
            return;
        }
        let expired = job
            .lease
            .is_some_and(|lease| lease.expires_ms <= self.clock_ms);
        self.summary.late_results += u64::from(expired);
        let result = self.prover.prove(&job.witness);
        match self.node.proof_finish(&job, holder, self.clock_ms, result) {
            Ok(ProveOutcome::Completed { job_id }) => {
                let count = self.completions.entry(job_id).or_insert(0);
                *count += 1;
                if *count > 1 {
                    self.fail(format!("job {job_id} completed twice"));
                }
            }
            Ok(ProveOutcome::Failed { job_id, error }) => {
                if self.scenario.prover_fault_per_mille == 0 {
                    self.fail(format!(
                        "job {job_id} failed with a reliable prover: {error}"
                    ));
                }
                if expired {
                    self.fail(format!(
                        "job {job_id} failed by holder {holder} after its lease expired"
                    ));
                }
            }
            Ok(ProveOutcome::Superseded { .. }) => self.summary.superseded += 1,
            Ok(ProveOutcome::Idle) => self.fail("finishing a job cannot be idle"),
            Err(NodeError::Store(_)) => {}
            Err(error) => self.fail(format!("prove failed unexpectedly: {error}")),
        }
    }

    /// `holder` leases a job. No other live prove loop may hold an unexpired lease on it.
    fn lease(&mut self, holder: u64) {
        let job = match self.node.proof_lease(holder, self.clock_ms) {
            Ok(Some(job)) => job,
            Ok(None) | Err(NodeError::Store(_)) => return,
            Err(error) => self.fail(format!("lease failed unexpectedly: {error}")),
        };
        for (other, held) in self.in_flight.iter().enumerate() {
            let Some(held) = held else { continue };
            let live = held
                .lease
                .is_some_and(|lease| self.clock_ms < lease.expires_ms);
            if held.id == job.id && live && other as u64 != holder {
                self.fail(format!(
                    "job {} leased to {holder} while {other} holds a live lease",
                    job.id
                ));
            }
        }
        self.in_flight[holder as usize] = Some(job);
    }

    fn settle(&mut self) {
        match self.node.settle_step(self.clock_ms) {
            Ok(_) | Err(NodeError::Store(_)) => {}
            Err(error) => self.fail(format!("settle failed unexpectedly: {error}")),
        }
    }

    fn requeue(&mut self) {
        match ready(self.node.requeue_step(self.clock_ms)) {
            Ok(_) | Err(NodeError::Store(_)) | Err(NodeError::Log(LogError::Unavailable(_))) => {}
            Err(error) => self.fail(format!("requeue failed unexpectedly: {error}")),
        }
    }

    /// Every invariant, against the durable store and the log's true history.
    fn check(&mut self) {
        self.check_checkpoint();
        self.check_jobs();
        self.check_submissions();
    }

    /// The checkpoint only grows, and always equals a prefix of one history the log served:
    /// the node never commits a lie, and never crosses from one side of a fork to the other.
    fn check_checkpoint(&mut self) {
        let checkpoint = self.checkpoint();
        let size = checkpoint.tree_size;
        if size < self.checkpoint_size {
            self.fail(format!(
                "checkpoint shrank from {} to {size}",
                self.checkpoint_size
            ));
        }
        self.checkpoint_size = size;
        let log = self.log.state();
        let on = |branch: &log::Branch| {
            size <= branch.size() && branch.roots[size as usize] == checkpoint.root
        };
        let honest = on(&log.honest);
        let fork = log.fork.as_ref().is_some_and(on) || log.lost.as_ref().is_some_and(on);
        let past_fork = log.fork.is_some() && size > log.fork_at;
        drop(log);
        if !honest && !fork {
            self.fail(format!("checkpoint at {size} is on no history the log has"));
        }
        self.check_manifest_open(&checkpoint);
        if past_fork {
            let side = if honest { View::Honest } else { View::Fork };
            if self.adopted.is_some_and(|adopted| adopted != side) {
                self.fail("checkpoint crossed a fork");
            }
            self.adopted = Some(side);
        }
    }

    /// A policed checkpoint records an open time exactly while manifest entries are pending; it
    /// is the admission time of the submission holding the first pending entry, and it never
    /// changes while that manifest stays open, across any crash and restart.
    fn check_manifest_open(&mut self, checkpoint: &Checkpoint) {
        let Some(cursor) = &checkpoint.policy else {
            return;
        };
        let pending = State::decode(&cursor.state)
            .expect("stored state decodes")
            .entries_pending();
        let Some(open) = cursor.manifest_open else {
            if pending > 0 {
                self.fail(format!(
                    "{pending} manifest entries pending with no open time"
                ));
            }
            self.manifest_open = None;
            return;
        };
        if pending == 0 || open.first_log_index != checkpoint.tree_size - u64::from(pending) {
            self.fail(format!(
                "open time {open:?} does not match {pending} pending entries"
            ));
        }
        if let Some(previous) = self.manifest_open {
            if previous.first_log_index == open.first_log_index && previous != open {
                self.fail(format!(
                    "manifest open time moved from {previous:?} to {open:?}"
                ));
            }
        }
        let admitted_ms = self
            .store
            .inner
            .submissions()
            .iter()
            .find(|s| s.log_indexes.contains(&Some(open.first_log_index)))
            .map(|s| s.created_ms);
        if admitted_ms != Some(open.opened_ms) {
            self.fail(format!("open time {open:?}, admitted at {admitted_ms:?}"));
        }
        self.manifest_open = Some(open);
        self.summary.manifests_open_seen += 1;
    }

    /// Proof jobs tile `0..checkpoint` with no gap or overlap; a terminal job stays terminal;
    /// a stored proof never changes or disappears, across any crash.
    fn check_jobs(&mut self) {
        let jobs = self.store.inner.proof_jobs();
        let mut size = 0;
        for (index, job) in jobs.iter().enumerate() {
            if job.id != index as u64 || job.size_old != size || job.size_new <= job.size_old {
                self.fail(format!("proof jobs do not tile the log at job {index}"));
            }
            size = job.size_new;
            let recorded = self.proofs.get(&job.id);
            match job.state {
                ProofJobState::Completed => {
                    use arbor_store::Store;
                    let proof = self
                        .store
                        .inner
                        .proof(job.size_old, job.size_new)
                        .expect("memory store reads")
                        .unwrap_or_else(|| self.fail(format!("job {} lost its proof", job.id)));
                    let statement = &proof.statement;
                    if statement.root_old != job.root_old || statement.root_new != job.root_new {
                        self.fail(format!("job {} stored a proof of another range", job.id));
                    }
                    if proof.proof_bytes != pinned_key_id() {
                        self.fail(format!(
                            "job {}'s proof was made under an unpinned key",
                            job.id
                        ));
                    }
                    if recorded.is_some_and(|recorded| *recorded != proof) {
                        self.fail(format!("job {}'s proof changed", job.id));
                    }
                    self.proofs.insert(job.id, proof);
                }
                _ if recorded.is_some() => {
                    self.fail(format!("job {} left the completed state", job.id))
                }
                _ => {}
            }
        }
        if size != self.checkpoint_size {
            self.fail(format!(
                "proof jobs end at {size}, checkpoint at {}",
                self.checkpoint_size
            ));
        }
    }

    /// Accepted submissions are never lost; matched log indexes and terminal states never
    /// change; every match points at the submission's own leaf in the log.
    fn check_submissions(&mut self) {
        let submissions = self.store.inner.submissions();
        let jobs = self.store.inner.proof_jobs();
        let stored: BTreeMap<&str, &Submission> =
            submissions.iter().map(|s| (s.id.as_str(), s)).collect();
        if stored.len() != submissions.len() {
            self.fail("two stored submissions share an ID");
        }
        for (id, told) in &self.told {
            if *told == Told::Accepted && !stored.contains_key(id.as_str()) {
                self.fail(format!("accepted submission {id} was lost"));
            }
        }
        let log = self.log.state();
        let adopted_fork = self.adopted == Some(View::Fork);
        let history = if adopted_fork {
            log.fork.as_ref().expect("adopted fork exists")
        } else if let Some(lost) = &log.lost {
            // Every match was made before the rollback, against the history the log lost.
            lost
        } else {
            &log.honest
        };
        let mut failures = Vec::new();
        for submission in &submissions {
            if !self.told.contains_key(&submission.id) {
                failures.push(format!("store holds unknown submission {}", submission.id));
            }
            let first = self
                .first_leaves
                .entry(submission.id.clone())
                .or_insert_with(|| submission.leaves.clone());
            if *first != submission.leaves {
                failures.push(format!("submission {} changed its leaves", submission.id));
            }
            for (ordinal, log_index) in submission.log_indexes.iter().enumerate() {
                let key = (submission.id.clone(), ordinal);
                match (log_index, self.log_indexes.get(&key)) {
                    (Some(index), _)
                        if history.leaves.get(*index as usize)
                            != Some(&submission.leaves[ordinal]) =>
                    {
                        failures.push(format!(
                            "{}#{ordinal} matched the wrong leaf",
                            submission.id
                        ))
                    }
                    (Some(index), Some(known)) if index != known => {
                        failures.push(format!("{}#{ordinal} moved", submission.id))
                    }
                    (None, Some(_)) => {
                        failures.push(format!("{}#{ordinal} unmatched", submission.id))
                    }
                    (Some(index), None) => {
                        self.log_indexes.insert(key, *index);
                    }
                    _ => {}
                }
            }
            if let SubmissionState::Completed { proof_size_new, .. } = submission.state {
                // Completed means proven: every leaf sits in a completed job, the last ending
                // where the reported proof ends.
                let covered = |index: u64| {
                    jobs.iter()
                        .find(|job| job.size_old <= index && index < job.size_new)
                };
                let proven = submission.log_indexes.iter().all(|index| {
                    index
                        .and_then(covered)
                        .is_some_and(|job| job.state == ProofJobState::Completed)
                });
                let last = submission.log_indexes.iter().flatten().max().copied();
                if !proven || last.and_then(covered).map(|job| job.size_new) != Some(proof_size_new)
                {
                    failures.push(format!("{} completed before its proofs", submission.id));
                }
            }
            if submission.state.is_terminal() {
                match self.terminal.get(&submission.id) {
                    Some(known) if *known != submission.state => {
                        failures.push(format!("submission {} changed its outcome", submission.id))
                    }
                    Some(_) => {}
                    None => {
                        if self.scenario.policed
                            && matches!(submission.state, SubmissionState::Failed { .. })
                        {
                            failures.push(format!(
                                "admitted submission {} failed: {:?}",
                                submission.id, submission.state
                            ));
                        }
                        self.terminal
                            .insert(submission.id.clone(), submission.state.clone());
                    }
                }
            } else if self.terminal.contains_key(&submission.id) {
                failures.push(format!("submission {} reopened", submission.id));
            }
        }
        drop(log);
        if let Some(failure) = failures.first() {
            self.fail(failure);
        }
    }

    /// Turn every fault off and run the node until it settles, then check liveness.
    fn heal(&mut self) {
        self.log.state().faults = LogFaults::default();
        self.store.faults.lock().expect("faults").rate_per_mille = 0;
        self.prover.faults.lock().expect("prover").1 = 0;
        self.scenario.misconfigured_per_mille = 0;
        self.restart();
        for _ in 0..HEAL_ROUNDS_MAX {
            self.clock_ms += REQUEUE_INTERVAL_MS;
            for _ in 0..OPEN_SUBMISSIONS_MAX * 2 {
                let sent = ready(self.node.requeue_step(self.clock_ms))
                    .unwrap_or_else(|e| self.fail(format!("healed requeue: {e}")));
                self.log.state().integrate_all();
                if !self.sync_to_date() {
                    break;
                }
                if sent == 0 {
                    break;
                }
            }
            loop {
                let clock_ms = self.clock_ms;
                match self.node.prove_step(0, || clock_ms) {
                    Ok(ProveOutcome::Idle) => break,
                    Ok(ProveOutcome::Completed { job_id }) => {
                        let count = self.completions.entry(job_id).or_insert(0);
                        *count += 1;
                        if *count > 1 {
                            self.fail(format!("job {job_id} completed twice"));
                        }
                    }
                    other => self.fail(format!("healed prove: {other:?}")),
                }
            }
            self.node
                .settle_step(self.clock_ms)
                .unwrap_or_else(|e| self.fail(format!("healed settle: {e}")));
            self.check();
            if self.settled() {
                break;
            }
        }
        self.check_settled();
    }

    /// Sync until up to date; false when the node cannot progress (halted or forked).
    fn sync_to_date(&mut self) -> bool {
        for _ in 0..HEAL_SYNCS_MAX {
            let outcome = ready(self.node.sync_step(self.prng.bytes32()))
                .unwrap_or_else(|e| self.fail(format!("healed sync: {e}")));
            match outcome {
                SyncOutcome::Advanced { .. } => {}
                SyncOutcome::UpToDate { .. } => return true,
                SyncOutcome::Halted(incident) => {
                    self.summary.incident = Some(incident.kind());
                    self.check_incident(&incident, false);
                    return false;
                }
                SyncOutcome::Mismatch(_) if self.adopted == Some(View::Fork) => return false,
                // A rolled-back log must surface as a mismatch within a bounded number of
                // syncs, never as a stale root forever.
                SyncOutcome::StaleRoot { .. } if self.log.state().lost.is_some() => {}
                SyncOutcome::Mismatch(_) if self.log.state().lost.is_some() => {
                    self.rollback_detected = true;
                    return false;
                }
                other => self.fail(format!("healed sync: {other:?}")),
            }
        }
        self.fail("sync did not catch up")
    }

    fn stuck(&self) -> bool {
        self.node.incident().is_some()
            || self.adopted == Some(View::Fork)
            || self.log.state().lost.is_some()
    }

    fn settled(&self) -> bool {
        if self.stuck() {
            return true;
        }
        let log = self.log.state();
        log.queue.is_empty()
            && self.checkpoint_size == log.honest.size()
            && self
                .store
                .inner
                .submissions()
                .iter()
                .all(|s| s.state.is_terminal())
            && self
                .store
                .inner
                .proof_jobs()
                .iter()
                .all(|job| job.state != ProofJobState::Pending)
    }

    fn check_settled(&mut self) {
        if let (Some(_), Some(_)) = (self.scenario.provoke, self.provoked_at) {
            if self.node.incident().is_none() {
                self.fail("a provoked incident went undetected");
            }
            return;
        }
        if self.log.state().lost.is_some() {
            if !self.rollback_detected {
                self.fail("a log rollback went undetected");
            }
            return;
        }
        if self.adopted == Some(View::Fork) {
            // The node committed to the fork; the honest log contradicts it from now on.
            return;
        }
        if !self.settled() {
            self.fail("did not settle after healing");
        }
        if !self.scenario.policed {
            return;
        }
        for submission in self.store.inner.submissions() {
            if !matches!(submission.state, SubmissionState::Completed { .. }) {
                self.fail(format!(
                    "admitted {} ended {:?}",
                    submission.id, submission.state
                ));
            }
            // GetJobStatus's covering proofs: each one stored, together every leaf once.
            match self.node.covering_proofs(&submission) {
                Ok(covering) => {
                    for proof in covering {
                        if !matches!(
                            Store::proof(&*self.store.inner, proof.size_old, proof.size_new),
                            Ok(Some(_))
                        ) {
                            self.fail(format!(
                                "{} lists proof {}..{}, which is not stored",
                                submission.id, proof.size_old, proof.size_new
                            ));
                        }
                    }
                }
                Err(e) => self.fail(format!("{} covering proofs: {e}", submission.id)),
            }
        }
        // Speculative state equals the proven state once everything is settled.
        let checkpoint = self.checkpoint();
        let proven = match &checkpoint.policy {
            Some(cursor) => State::decode(&cursor.state).expect("stored state decodes"),
            None => State::default(),
        };
        let speculative = self
            .node
            .speculative_state()
            .unwrap_or_else(|e| self.fail(format!("speculative state: {e}")));
        if speculative != Some(proven) {
            self.fail("speculative state differs from the proven state");
        }
        // An auditor accepts the whole proof chain.
        if self.proofs.is_empty() {
            return;
        }
        let ledger = self.ledger.as_ref().expect("policed");
        let rules = ChainRules {
            leaf_mode: LeafMode::Committed,
            policy: Some(PolicyRequirement {
                policy_id: ledger.policy.id(),
                window: WINDOW,
            }),
        };
        let statements: Vec<_> = self.proofs.values().map(|p| p.statement).collect();
        let head = check_links(&ChainHead::genesis(), &rules, &statements)
            .unwrap_or_else(|e| self.fail(format!("an auditor rejects the chain: {e:?}")));
        if head.tree_size != checkpoint.tree_size || head.root != checkpoint.root {
            self.fail("the proof chain does not end at the checkpoint");
        }
    }
}
