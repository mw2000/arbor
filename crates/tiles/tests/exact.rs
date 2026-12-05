//! ExactWriter lands each leaf once when `/add` fails ambiguously.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use arbor_log::{LogError, LogWriter};
use arbor_tiles::testing::MemoryLog;
use arbor_tiles::{
    AddError, Adder, CheckpointVerifier, Clock, EntryFormat, ExactWriter, MemoryFetcher, TileLog,
    WitnessPolicy,
};

const ORIGIN: &str = "example.com/exact";
const WINDOW_MS: u64 = 60_000;

/// What the next `/add` does.
#[derive(Clone, Copy, Debug)]
enum Fault {
    None,
    /// The log sequences the entry, then the client times out.
    TimeoutAfterWrite,
    /// The request is lost before the log sees it, but the client cannot tell.
    TimeoutBeforeWrite,
    /// The connection is refused.
    Refused,
}

struct FakeTessera {
    log: Mutex<MemoryLog>,
    faults: Mutex<Vec<Fault>>,
    calls: AtomicUsize,
}

impl FakeTessera {
    fn append(&self, entry: &[u8]) -> u64 {
        let mut log = self.log.lock().unwrap();
        let index = log.append(entry);
        log.publish();
        index
    }

    fn copies(&self, entry: &[u8]) -> usize {
        self.entries()
            .iter()
            .filter(|e| e.as_slice() == entry)
            .count()
    }

    fn entries(&self) -> Vec<Vec<u8>> {
        self.log.lock().unwrap().entries().to_vec()
    }
}

/// The writer's handle on the fake log.
struct Handle(Arc<FakeTessera>);

impl Adder for Handle {
    async fn add(&self, entry: &[u8]) -> Result<u64, AddError> {
        let fake = &self.0;
        fake.calls.fetch_add(1, Ordering::SeqCst);
        let fault = {
            let mut faults = fake.faults.lock().unwrap();
            if faults.is_empty() {
                Fault::None
            } else {
                faults.remove(0)
            }
        };
        match fault {
            Fault::None => Ok(fake.append(entry)),
            Fault::TimeoutAfterWrite => {
                fake.append(entry);
                Err(AddError::Ambiguous("timed out".into()))
            }
            Fault::TimeoutBeforeWrite => Err(AddError::Ambiguous("timed out".into())),
            Fault::Refused => Err(AddError::NotSent("connection refused".into())),
        }
    }
}

#[derive(Clone)]
struct ManualClock(Arc<AtomicU64>);

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl ManualClock {
    fn set(&self, ms: u64) {
        self.0.store(ms, Ordering::SeqCst);
    }
}

type Writer = ExactWriter<Handle, Arc<MemoryFetcher>, ManualClock>;

fn tessera() -> Arc<FakeTessera> {
    let log = MemoryLog::new(ORIGIN);
    log.publish();
    Arc::new(FakeTessera {
        log: Mutex::new(log),
        faults: Mutex::new(Vec::new()),
        calls: AtomicUsize::new(0),
    })
}

async fn writer(tessera: &Arc<FakeTessera>, clock: &ManualClock) -> Writer {
    let (fetcher, key) = {
        let log = tessera.log.lock().unwrap();
        (log.fetcher.clone(), log.log.key())
    };
    let verifier = CheckpointVerifier::new(ORIGIN, vec![key], WitnessPolicy::none()).unwrap();
    let log = Arc::new(TileLog::new(fetcher, verifier, EntryFormat::TlogTiles));
    ExactWriter::start(Handle(tessera.clone()), log, clock.clone(), WINDOW_MS)
        .await
        .unwrap()
}

fn leaf(name: &str) -> Vec<u8> {
    // Stands in for a commitment: unique per entry.
    name.as_bytes().to_vec()
}

fn unavailable(result: Result<(), LogError>) -> bool {
    matches!(result, Err(LogError::Unavailable(_)))
}

#[tokio::test]
async fn ambiguous_add_lands_exactly_once() {
    let tessera = tessera();
    let clock = ManualClock(Arc::new(AtomicU64::new(1_000)));
    let writer = writer(&tessera, &clock).await;
    let a = leaf("a");

    // Nothing goes out during the startup window.
    assert!(unavailable(
        writer.queue_leaves(std::slice::from_ref(&a)).await
    ));
    assert_eq!(tessera.calls.load(Ordering::SeqCst), 0);

    // The write takes effect, then the client times out.
    clock.set(1_000 + WINDOW_MS);
    tessera
        .faults
        .lock()
        .unwrap()
        .push(Fault::TimeoutAfterWrite);
    assert!(unavailable(
        writer.queue_leaves(std::slice::from_ref(&a)).await
    ));
    assert_eq!(tessera.copies(&a), 1);

    // The node resends: refused while the earlier write might still land.
    clock.set(1_000 + WINDOW_MS + 30_000);
    assert!(unavailable(
        writer.queue_leaves(std::slice::from_ref(&a)).await
    ));
    // After the window the writer finds it in the log and does not send.
    clock.set(1_000 + 2 * WINDOW_MS + 1);
    writer.queue_leaves(std::slice::from_ref(&a)).await.unwrap();
    writer.queue_leaves(std::slice::from_ref(&a)).await.unwrap();
    assert_eq!(tessera.calls.load(Ordering::SeqCst), 1);
    assert_eq!(tessera.copies(&a), 1);
    assert_eq!(writer.sequenced_index(&a), Some(0));
}

#[tokio::test]
async fn lost_add_is_resent_once_absence_is_proven() {
    let tessera = tessera();
    let clock = ManualClock(Arc::new(AtomicU64::new(WINDOW_MS)));
    let writer = writer(&tessera, &clock).await;
    clock.set(2 * WINDOW_MS);
    let b = leaf("b");
    tessera
        .faults
        .lock()
        .unwrap()
        .extend([Fault::TimeoutBeforeWrite, Fault::Refused]);
    assert!(unavailable(
        writer.queue_leaves(std::slice::from_ref(&b)).await
    ));
    assert_eq!(tessera.copies(&b), 0);

    // Another writer's entry lands meanwhile; the scan must not confuse it.
    tessera.append(b"foreign");
    clock.set(3 * WINDOW_MS + 1);
    // Proven absent, resent, but the connection is refused: still nothing.
    assert!(unavailable(
        writer.queue_leaves(std::slice::from_ref(&b)).await
    ));
    // A refused request never reached the log, so the retry needs no wait.
    writer.queue_leaves(std::slice::from_ref(&b)).await.unwrap();
    assert_eq!(tessera.copies(&b), 1);
    assert_eq!(tessera.calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn restart_does_not_resend_a_write_in_flight_at_the_crash() {
    let tessera = tessera();
    let clock = ManualClock(Arc::new(AtomicU64::new(0)));
    tessera.append(b"older");
    // The previous process crashed with C in flight. The new one starts...
    let writer = writer(&tessera, &clock).await;
    // ...and C lands after it read its baseline.
    let c = leaf("c");
    tessera.append(&c);
    assert!(unavailable(
        writer.queue_leaves(std::slice::from_ref(&c)).await
    ));
    clock.set(WINDOW_MS);
    writer.queue_leaves(std::slice::from_ref(&c)).await.unwrap();
    assert_eq!(tessera.calls.load(Ordering::SeqCst), 0);
    assert_eq!(tessera.copies(&c), 1);
}

#[tokio::test]
async fn one_call_lands_in_order() {
    let tessera = tessera();
    let clock = ManualClock(Arc::new(AtomicU64::new(0)));
    let writer = writer(&tessera, &clock).await;
    clock.set(WINDOW_MS);
    let batch: Vec<Vec<u8>> = (0..5).map(|i| leaf(&format!("d{i}"))).collect();
    // The third write is ambiguous; the call stops there, keeping order.
    tessera
        .faults
        .lock()
        .unwrap()
        .extend([Fault::None, Fault::None, Fault::TimeoutAfterWrite]);
    assert!(unavailable(writer.queue_leaves(&batch).await));
    clock.set(2 * WINDOW_MS + 1);
    writer.queue_leaves(&batch).await.unwrap();
    let entries: Vec<Vec<u8>> = tessera.entries();
    assert_eq!(entries, batch);
}
