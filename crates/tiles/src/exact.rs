//! Exactly-once submission to a tile log whose write API may duplicate.
//!
//! Tessera's `POST /add` returns the index once an entry is sequenced, but a
//! request that times out may still have been sequenced, and Tessera's
//! antispam is documented as best effort only (no uniqueness guarantee, an
//! in-memory cache that forgets on error and on restart). Resending blindly
//! can land a second copy, which a policed Arbor log must never contain.
//!
//! [`ExactWriter`] makes resends safe without trusting the log to dedupe:
//!
//! 1. **Outbox.** Before each `/add` it records the leaf as ambiguous, with a
//!    lower bound on where the leaf can land: the size of the newest verified
//!    checkpoint, which is at most the log's size when the request is sent.
//! 2. **Answer.** An index answer makes the leaf sequenced; later calls for it
//!    succeed without sending. A request that provably never left (connect
//!    failure) clears the record. Anything else stays ambiguous.
//! 3. **Wait, then prove absence.** An ambiguous leaf is not resent until
//!    `window_ms` after the failure. Then the writer reads the log's leaves
//!    from the recorded lower bound to a verified checkpoint. If the leaf is
//!    there, it is sequenced; only if it is absent is it sent again.
//! 4. **Restart.** A previous process may have left a write in flight. The
//!    writer reads a baseline checkpoint when it starts, sends nothing for
//!    `window_ms`, then indexes every leaf in `[baseline, checkpoint)`; a leaf
//!    found there is not sent. Leaves below the baseline are the caller's to
//!    see: the Arbor node syncs before it resends, and the baseline is read
//!    before the node starts.
//!
//! Soundness rests on one stated bound: the log sequences or drops an accepted
//! request within `window_ms` of the client giving up on it. Tessera POSIX
//! sequences and integrates each batch synchronously within its batching
//! interval (1 s in the conformance personality), so the default 60 s leaves
//! a wide margin. If the bound is violated, the duplicate is not silent: the
//! node sees a second copy at sync and halts the log as an incident.
//!
//! Committed leaves carry a fresh random nonce, so any copy of one is our own
//! resend. One call's leaves are sent one at a time, in order, so the log
//! keeps their order. The writer reads no clock and does no I/O of its own:
//! time comes from a [`Clock`], writes from an [`Adder`], reads from a
//! [`TileLog`].

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use arbor_core::{hash_rfc6962_leaf, Hash};
use arbor_log::{
    LogBackend, LogError, LogWriter, LEAF_BYTES_MAX, LEAVES_PER_FETCH_MAX, LEAVES_PER_QUEUE_MAX,
};

use crate::client::TileLog;
use crate::fetch::Fetcher;

/// Default wait after an ambiguous `/add` before proving absence and resending.
pub const AMBIGUITY_WINDOW_MS_DEFAULT: u64 = 60_000;
/// Most log leaves read to decide one ambiguous leaf, or at startup.
pub const SCAN_LEAVES_MAX: u64 = 1 << 16;
/// Most leaves the writer remembers; the oldest sequenced ones go first.
pub const RECORDS_MAX: usize = 1 << 16;

/// How one write attempt failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddError {
    /// The request never reached the log (for example, the connection was
    /// refused). Nothing can have been sequenced.
    NotSent(String),
    /// The log may or may not have sequenced the entry: a timeout, a dropped
    /// connection, an error status.
    Ambiguous(String),
}

/// One write attempt to the log.
pub trait Adder: Send + Sync {
    /// Submit one entry; `Ok` is the index the log assigned.
    fn add(&self, entry: &[u8]) -> impl Future<Output = Result<u64, AddError>> + Send;
}

/// Milliseconds since an arbitrary fixed epoch, from the caller.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Record {
    /// In the log at this index.
    Sequenced { index: u64 },
    /// Maybe in the log, at an index of at least `floor`, as of a failure at `failed_ms`.
    Ambiguous { failed_ms: u64, floor: u64 },
}

struct State {
    records: BTreeMap<Hash, Record>,
    /// Leaves found in `[baseline, ..)` at startup; `None` until indexed.
    startup: Option<BTreeMap<Hash, u64>>,
}

/// A [`LogWriter`] that lands each leaf at most once (see the module docs).
pub struct ExactWriter<A, F, C> {
    adder: A,
    log: Arc<TileLog<F>>,
    clock: C,
    window_ms: u64,
    started_ms: u64,
    baseline: u64,
    state: Mutex<State>,
    busy: AtomicBool,
}

impl<A: Adder, F: Fetcher, C: Clock> ExactWriter<A, F, C> {
    /// Read the baseline checkpoint. Call before anything else reads or syncs
    /// the log after a restart.
    pub async fn start(
        adder: A,
        log: Arc<TileLog<F>>,
        clock: C,
        window_ms: u64,
    ) -> Result<ExactWriter<A, F, C>, LogError> {
        assert!(window_ms > 0);
        let baseline = log.checkpoint().await?.size();
        let started_ms = clock.now_ms();
        Ok(ExactWriter {
            adder,
            log,
            clock,
            window_ms,
            started_ms,
            baseline,
            state: Mutex::new(State {
                records: BTreeMap::new(),
                startup: None,
            }),
            busy: AtomicBool::new(false),
        })
    }

    /// Where the leaf is, if this writer knows it is in the log.
    pub fn sequenced_index(&self, leaf: &[u8]) -> Option<u64> {
        let state = self.state.lock().expect("writer lock");
        match state.records.get(&hash_rfc6962_leaf(leaf)) {
            Some(Record::Sequenced { index }) => Some(*index),
            _ => None,
        }
    }

    async fn queue(&self, leaves: &[Vec<u8>]) -> Result<(), LogError> {
        self.index_startup().await?;
        for leaf in leaves {
            self.queue_one(leaf).await?;
        }
        Ok(())
    }

    /// After the startup window, index leaves a previous process may have written.
    async fn index_startup(&self) -> Result<(), LogError> {
        if self.state.lock().expect("writer lock").startup.is_some() {
            return Ok(());
        }
        let now_ms = self.clock.now_ms();
        if now_ms < self.started_ms.saturating_add(self.window_ms) {
            return Err(LogError::Unavailable(
                "waiting out writes a previous process may have left in flight".into(),
            ));
        }
        let size = self.log.checkpoint().await?.size();
        let found = self.read_range(self.baseline, size).await?;
        let mut state = self.state.lock().expect("writer lock");
        state.startup = Some(found);
        Ok(())
    }

    async fn queue_one(&self, leaf: &[u8]) -> Result<(), LogError> {
        assert!(leaf.len() <= LEAF_BYTES_MAX);
        let id = hash_rfc6962_leaf(leaf);
        let known = {
            let state = self.state.lock().expect("writer lock");
            let startup = state.startup.as_ref().expect("indexed before queueing");
            match (state.records.get(&id), startup.get(&id)) {
                (Some(record), _) => Some(*record),
                (None, Some(&index)) => Some(Record::Sequenced { index }),
                (None, None) => None,
            }
        };
        match known {
            Some(Record::Sequenced { index }) => {
                return self.record(id, Record::Sequenced { index })
            }
            Some(Record::Ambiguous { failed_ms, floor }) => {
                if let Some(index) = self.resolve(&id, failed_ms, floor).await? {
                    return self.record(id, Record::Sequenced { index });
                }
            }
            None => {}
        }
        self.send(id, leaf).await
    }

    /// For an ambiguous leaf: `Some(index)` if it is in the log, `None` if it
    /// provably is not and may be resent, `Err` while it is too early to tell.
    async fn resolve(
        &self,
        id: &Hash,
        failed_ms: u64,
        floor: u64,
    ) -> Result<Option<u64>, LogError> {
        let now_ms = self.clock.now_ms();
        if now_ms < failed_ms.saturating_add(self.window_ms) {
            return Err(LogError::Unavailable(format!(
                "an earlier write may still land; resending after {} ms",
                failed_ms + self.window_ms - now_ms
            )));
        }
        let size = self.log.checkpoint().await?.size();
        let found = self.read_range(floor, size).await?;
        Ok(found.get(id).copied())
    }

    async fn send(&self, id: Hash, leaf: &[u8]) -> Result<(), LogError> {
        // Any verified checkpoint read so far is no larger than the log now,
        // so the leaf cannot land below it.
        let floor = self
            .log
            .latest_checkpoint()
            .map_or(self.baseline, |c| c.size())
            .max(self.baseline);
        // Outbox: record before the effect.
        let failed_ms = self.clock.now_ms();
        self.record(id, Record::Ambiguous { failed_ms, floor })?;
        match self.adder.add(leaf).await {
            Ok(index) => {
                if index < floor {
                    return Err(LogError::Invalid(format!(
                        "the log put a new entry at {index}, below its verified size {floor}"
                    )));
                }
                self.record(id, Record::Sequenced { index })
            }
            Err(AddError::NotSent(why)) => {
                self.state.lock().expect("writer lock").records.remove(&id);
                Err(LogError::Unavailable(why))
            }
            Err(AddError::Ambiguous(why)) => {
                let failed_ms = self.clock.now_ms();
                self.record(id, Record::Ambiguous { failed_ms, floor })?;
                Err(LogError::Unavailable(format!(
                    "write outcome unknown: {why}"
                )))
            }
        }
    }

    fn record(&self, id: Hash, record: Record) -> Result<(), LogError> {
        let mut state = self.state.lock().expect("writer lock");
        if !state.records.contains_key(&id) && state.records.len() == RECORDS_MAX {
            // Forget the earliest sequenced leaf; never an ambiguous one.
            let oldest = state
                .records
                .iter()
                .filter_map(|(key, r)| match r {
                    Record::Sequenced { index } => Some((*index, *key)),
                    Record::Ambiguous { .. } => None,
                })
                .min();
            let Some((_, key)) = oldest else {
                return Err(LogError::Unavailable(format!(
                    "{RECORDS_MAX} writes are unresolved"
                )));
            };
            state.records.remove(&key);
        }
        state.records.insert(id, record);
        assert!(state.records.len() <= RECORDS_MAX);
        Ok(())
    }

    /// Leaf hash to index for every leaf in `[start, end)`; the first index of
    /// each wins.
    async fn read_range(&self, start: u64, end: u64) -> Result<BTreeMap<Hash, u64>, LogError> {
        let start = start.min(end);
        if end - start > SCAN_LEAVES_MAX {
            return Err(LogError::Invalid(format!(
                "{} leaves to scan for an unresolved write, over {SCAN_LEAVES_MAX}",
                end - start
            )));
        }
        let mut found = BTreeMap::new();
        let mut next = start;
        // Every call returns at least one leaf, so this ends within the bound.
        for _ in 0..(end - start) {
            if next == end {
                break;
            }
            let count = (end - next).min(LEAVES_PER_FETCH_MAX);
            for leaf in self.log.leaves(next, count).await? {
                found.entry(hash_rfc6962_leaf(&leaf)).or_insert(next);
                next += 1;
            }
        }
        assert_eq!(next, end);
        Ok(found)
    }
}

impl<A: Adder, F: Fetcher, C: Clock> LogWriter for ExactWriter<A, F, C> {
    /// Callers must not overlap calls: one call's leaves go out one at a time,
    /// in order, and an overlapping call fails as unavailable.
    async fn queue_leaves(&self, leaves: &[Vec<u8>]) -> Result<(), LogError> {
        assert!(leaves.len() <= LEAVES_PER_QUEUE_MAX);
        if self.busy.swap(true, Ordering::AcqRel) {
            return Err(LogError::Unavailable(
                "another queue_leaves is in flight".into(),
            ));
        }
        // Cleared on return and when the caller drops the future.
        let _busy = Busy(&self.busy);
        self.queue(leaves).await
    }
}

struct Busy<'a>(&'a AtomicBool);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        assert!(self.0.swap(false, Ordering::AcqRel));
    }
}
