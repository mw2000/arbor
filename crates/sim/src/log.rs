//! A simulated log: an honest history, an optional fork, a write queue, and per-call faults.
//!
//! Faults model a flaky or lying log and network: transient errors, stale roots from a lagging
//! replica, forged roots (equivocation), short reads, corrupted leaves and proofs, dropped
//! writes, and writes acknowledged as failed that the log kept. A fork is a second, internally
//! consistent history that a sync can be shown instead of the honest one.

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

use arbor_core::{hash_node, hash_rfc6962_leaf, CompactRange, Hash};
use arbor_log::{
    ConsistencyProof, InclusionProof, LogBackend, LogError, LogWriter, SignedRoot,
    LEAVES_PER_FETCH_MAX,
};

use crate::prng::Prng;

/// Most queued write calls the log holds; more are refused, as a real log sheds load.
pub const QUEUE_CALLS_MAX: usize = 256;
/// Most leaves one history holds, bounding every simulation.
pub const HISTORY_LEAVES_MAX: usize = 1 << 16;

/// Per-call fault rates, per mille. [`LogFaults::default`] is an honest, reliable log.
#[derive(Clone, Copy, Debug, Default)]
pub struct LogFaults {
    pub error: u32,
    pub stale_root: u32,
    pub forged_root: u32,
    pub short_read: u32,
    pub corrupt_leaf: u32,
    pub corrupt_proof: u32,
    /// The write is acknowledged and lost.
    pub drop_write: u32,
    /// The write is kept but reported failed.
    pub ack_lost: u32,
}

/// One history: leaves, their hashes, and the root at every size.
#[derive(Clone)]
pub struct Branch {
    pub leaves: Vec<Vec<u8>>,
    hashes: Vec<Hash>,
    /// `roots[n]` is the root of the first `n` leaves.
    pub roots: Vec<Hash>,
    compact: CompactRange,
}

impl Branch {
    fn new() -> Self {
        let compact = CompactRange::new();
        Self {
            leaves: Vec::new(),
            hashes: Vec::new(),
            roots: vec![compact.root()],
            compact,
        }
    }

    fn push(&mut self, leaf: Vec<u8>) {
        assert!(self.leaves.len() < HISTORY_LEAVES_MAX, "history bound");
        self.compact.append(&leaf);
        self.hashes.push(hash_rfc6962_leaf(&leaf));
        self.roots.push(self.compact.root());
        self.leaves.push(leaf);
        assert_eq!(self.roots.len(), self.leaves.len() + 1);
    }

    pub fn size(&self) -> u64 {
        self.leaves.len() as u64
    }
}

/// Which history reads see.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Honest,
    Fork,
}

pub struct LogState {
    pub prng: Prng,
    pub faults: LogFaults,
    pub honest: Branch,
    pub fork: Option<Branch>,
    /// The history the log had before it rolled back, if it did.
    pub lost: Option<Branch>,
    /// Where the fork diverges from the honest history.
    pub fork_at: u64,
    pub view: View,
    /// Write calls the log accepted and has not sequenced, each in call order.
    pub queue: VecDeque<Vec<Vec<u8>>>,
    /// Values that must never reach the log: every plaintext entry and nonce.
    pub forbidden: BTreeSet<Vec<u8>>,
    /// Whether the last signed root served was the truth of the view it was served from.
    pub last_root_honest: bool,
    pub stats: LogStats,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct LogStats {
    pub faults: u64,
    pub writes: u64,
    pub sequenced: u64,
}

#[derive(Clone)]
pub struct SimLog(pub Arc<Mutex<LogState>>);

impl SimLog {
    pub fn new(prng: Prng) -> Self {
        SimLog(Arc::new(Mutex::new(LogState {
            prng,
            faults: LogFaults::default(),
            honest: Branch::new(),
            fork: None,
            lost: None,
            fork_at: 0,
            view: View::Honest,
            queue: VecDeque::new(),
            forbidden: BTreeSet::new(),
            last_root_honest: true,
            stats: LogStats::default(),
        })))
    }

    pub fn state(&self) -> std::sync::MutexGuard<'_, LogState> {
        self.0.lock().expect("log lock")
    }
}

impl LogState {
    fn branch(&self) -> &Branch {
        match self.view {
            View::Honest => &self.honest,
            View::Fork => self.fork.as_ref().expect("fork view needs a fork"),
        }
    }

    fn fault(&mut self, per_mille: u32) -> bool {
        let fired = self.prng.chance(per_mille);
        self.stats.faults += u64::from(fired);
        fired
    }

    /// Whether a leaf value is already sequenced or queued (logs deduplicate, like Trillian).
    fn known(&self, leaf: &[u8]) -> bool {
        self.honest.leaves.iter().any(|known| known == leaf)
            || self.queue.iter().flatten().any(|known| known == leaf)
    }

    /// Sequence a prefix of one queued call, chosen at random. When `reverse` is set, a call
    /// of two or more leaves is sequenced in reverse (a writer that breaks call order), and the
    /// index of its first leaf is returned.
    pub fn integrate_one(&mut self, reverse: bool) -> Option<u64> {
        if self.queue.is_empty() {
            return None;
        }
        let call_index = self.prng.below(self.queue.len() as u64) as usize;
        let call_len = self.queue[call_index].len() as u64;
        let take = self.prng.range(1, call_len) as usize;
        let mut taken: Vec<Vec<u8>> = self.queue[call_index].drain(..take).collect();
        if self.queue[call_index].is_empty() {
            self.queue.remove(call_index);
        }
        let reversed = reverse && taken.len() >= 2;
        if reversed {
            taken.reverse();
        }
        let first = self.honest.size();
        for leaf in taken {
            self.honest.push(leaf);
            self.stats.sequenced += 1;
        }
        reversed.then_some(first)
    }

    pub fn integrate_all(&mut self) {
        for _ in 0..QUEUE_CALLS_MAX * crate::LEAVES_PER_CALL_MAX {
            if self.queue.is_empty() {
                return;
            }
            self.integrate_one(false);
        }
        assert!(
            self.queue.is_empty(),
            "integrate_all is bounded by the queue size"
        );
    }

    /// Another writer appends directly.
    pub fn append_foreign(&mut self, leaf: Vec<u8>) {
        assert!(!self.known(&leaf));
        self.honest.push(leaf);
    }

    /// The log loses every leaf from `size` on, as a recreated tree or a restored backup does,
    /// along with its write queue.
    pub fn rollback(&mut self, size: u64) {
        assert!(size < self.honest.size());
        assert!(self.fork.is_none() && self.lost.is_none());
        let mut kept = Branch::new();
        for leaf in &self.honest.leaves[..size as usize] {
            kept.push(leaf.clone());
        }
        self.lost = Some(std::mem::replace(&mut self.honest, kept));
        self.queue.clear();
    }

    /// Split history: the fork gets `fork_leaves`, the honest history a different leaf.
    pub fn fork(&mut self, fork_leaves: Vec<Vec<u8>>, honest_leaf: Vec<u8>) {
        assert!(self.fork.is_none());
        assert!(!fork_leaves.is_empty());
        let mut fork = self.honest.clone();
        self.fork_at = fork.size();
        for leaf in fork_leaves {
            assert_ne!(leaf, honest_leaf);
            fork.push(leaf);
        }
        self.fork = Some(fork);
        self.append_foreign(honest_leaf);
    }
}

impl LogWriter for SimLog {
    async fn queue_leaves(&self, leaves: &[Vec<u8>]) -> Result<(), LogError> {
        let mut state = self.state();
        assert!(!leaves.is_empty());
        assert!(leaves.len() <= crate::LEAVES_PER_CALL_MAX);
        state.stats.writes += 1;
        for leaf in leaves {
            assert_eq!(leaf.len(), 32, "only 32-byte commitments reach the log");
            assert!(
                !state.forbidden.contains(leaf),
                "a plaintext entry or nonce reached the log"
            );
        }
        let error = state.faults.error;
        if state.fault(error) || state.queue.len() >= QUEUE_CALLS_MAX {
            return Err(LogError::Unavailable("injected write error".into()));
        }
        let drop_write = state.faults.drop_write;
        if state.fault(drop_write) {
            return Ok(());
        }
        let fresh: Vec<Vec<u8>> = leaves
            .iter()
            .filter(|leaf| !state.known(leaf))
            .cloned()
            .collect();
        // Dedup within the call too: a leaf repeated in one call is sequenced once.
        let mut call: Vec<Vec<u8>> = Vec::with_capacity(fresh.len());
        for leaf in fresh {
            if !call.contains(&leaf) {
                call.push(leaf);
            }
        }
        if !call.is_empty() {
            state.queue.push_back(call);
        }
        let ack_lost = state.faults.ack_lost;
        if state.fault(ack_lost) {
            return Err(LogError::Unavailable("injected lost acknowledgment".into()));
        }
        Ok(())
    }
}

impl LogBackend for SimLog {
    async fn latest_root(&self) -> Result<SignedRoot, LogError> {
        let mut state = self.state();
        let faults = state.faults;
        if state.fault(faults.error) {
            return Err(LogError::Unavailable("injected root error".into()));
        }
        let size = state.branch().size();
        let mut tree_size = size;
        if state.fault(faults.stale_root) {
            tree_size = state.prng.below(size + 1);
        }
        let mut root_hash = state.branch().roots[tree_size as usize];
        state.last_root_honest = true;
        if state.fault(faults.forged_root) {
            root_hash = state.prng.bytes32();
            state.last_root_honest = false;
        }
        Ok(SignedRoot {
            tree_size,
            root_hash,
            ..SignedRoot::default()
        })
    }

    async fn leaves(&self, start: u64, count: u64) -> Result<Vec<Vec<u8>>, LogError> {
        assert!(count > 0 && count <= LEAVES_PER_FETCH_MAX);
        let mut state = self.state();
        let faults = state.faults;
        if state.fault(faults.error) {
            return Err(LogError::Unavailable("injected read error".into()));
        }
        let size = state.branch().size();
        let end = start.saturating_add(count).min(size);
        let mut leaves = state.branch().leaves[start.min(end) as usize..end as usize].to_vec();
        if leaves.len() > 1 && state.fault(faults.short_read) {
            let keep = state.prng.range(1, leaves.len() as u64 - 1);
            leaves.truncate(keep as usize);
        }
        if !leaves.is_empty() && state.fault(faults.corrupt_leaf) {
            let index = state.prng.below(leaves.len() as u64) as usize;
            let byte = state.prng.below(leaves[index].len() as u64) as usize;
            leaves[index][byte] ^= 0x01;
        }
        Ok(leaves)
    }

    async fn inclusion_proof(&self, _: u64, _: u64) -> Result<InclusionProof, LogError> {
        Err(LogError::Unavailable(
            "the engine does not use inclusion proofs".into(),
        ))
    }

    async fn consistency_proof(
        &self,
        size_old: u64,
        size_new: u64,
    ) -> Result<ConsistencyProof, LogError> {
        let mut state = self.state();
        let faults = state.faults;
        if state.fault(faults.error) {
            return Err(LogError::Unavailable("injected proof error".into()));
        }
        if size_old > size_new || size_new > state.branch().size() {
            return Err(LogError::OutOfRange(format!("{size_old}..{size_new}")));
        }
        let mut hashes = Vec::new();
        if size_old > 0 {
            subproof(
                size_old as usize,
                &state.branch().hashes[..size_new as usize],
                true,
                &mut hashes,
            );
        }
        if !hashes.is_empty() && state.fault(faults.corrupt_proof) {
            let index = state.prng.below(hashes.len() as u64) as usize;
            hashes[index][0] ^= 0x01;
        }
        Ok(ConsistencyProof {
            old_size: size_old,
            new_size: size_new,
            hashes,
        })
    }
}

/// RFC 6962 section 2.1.2 SUBPROOF(m, D[n], b). Recursion depth is the tree height (< 64).
fn subproof(m: usize, hashes: &[Hash], complete: bool, proof: &mut Vec<Hash>) {
    let n = hashes.len();
    assert!(m >= 1 && m <= n);
    if m == n {
        if !complete {
            proof.push(root(hashes));
        }
        return;
    }
    let k = n.next_power_of_two() / 2;
    if m <= k {
        subproof(m, &hashes[..k], complete, proof);
        proof.push(root(&hashes[k..]));
    } else {
        subproof(m - k, &hashes[k..], false, proof);
        proof.push(root(&hashes[..k]));
    }
}

fn root(hashes: &[Hash]) -> Hash {
    assert!(!hashes.is_empty());
    if hashes.len() == 1 {
        return hashes[0];
    }
    let k = hashes.len().next_power_of_two() / 2;
    hash_node(&root(&hashes[..k]), &root(&hashes[k..]))
}
