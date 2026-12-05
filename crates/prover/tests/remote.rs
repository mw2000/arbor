//! `RemoteProver` against real TCP workers whose provers misbehave.
//!
//! Each test names the wrong dispatcher it is built to catch. Stub provers return the
//! statement the guest computes natively, with fake proof bytes, so no Jolt proving runs.

use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arbor_core::{AppendProof, AppendWitness, CommittedEntry, EntriesNew, PolicyWitness};
use arbor_policy::{EntryBuilder, OriginId, Policy, State, TimeRule};
use arbor_prover::worker::{self, ProveFn};
use arbor_prover::{RemoteProver, RemoteProverConfig};
use arbor_server::node::Prover;

fn witness(timestamps: &[u64]) -> AppendWitness {
    let policy = Policy {
        time: Some(TimeRule { strict: true }),
        ..Policy::new("example.com/remote")
    };
    AppendWitness {
        frontier_old: vec![],
        tree_size_old: 0,
        entries_new: EntriesNew::Committed(
            timestamps
                .iter()
                .map(|t| CommittedEntry {
                    nonce: [*t as u8; 32],
                    entry: EntryBuilder::new(OriginId::of("example.com/remote"), 0, *t)
                        .build(&[0; 32], |_| [0; 64]),
                })
                .collect(),
        ),
        policy: Some(PolicyWitness {
            policy_bytes: policy.encode(),
            state_before: State::default().encode(),
            salt_before: [0; 32],
            salt_after: [9; 32],
            window_not_before: 100,
            window_not_after: 200,
        }),
    }
}

fn honest(witness: &AppendWitness) -> Result<AppendProof, String> {
    let statement = guest::append_checked(witness).map_err(|e| format!("{e:?}"))?;
    Ok(AppendProof::new(statement, vec![0xAB]))
}

/// Starts a worker on a free local port; returns its address and how many proofs it ran.
fn spawn(
    prove: impl Fn(&AppendWitness) -> Result<AppendProof, String> + Send + Sync + 'static,
) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let prove: Arc<ProveFn> = Arc::new(move |w: &AppendWitness| {
        counted.fetch_add(1, Ordering::SeqCst);
        prove(w)
    });
    std::thread::spawn(move || worker::serve(listener, prove, None));
    (address, calls)
}

/// An address with nothing listening: a crashed worker.
fn dead() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    drop(listener);
    address
}

fn config() -> RemoteProverConfig {
    RemoteProverConfig {
        lease_ms: 500,
        attempts_max: 4,
        connect_timeout_ms: 200,
        idle_wait_ms: 50,
    }
}

#[test]
fn returns_the_honest_proof() {
    let (good, calls) = spawn(honest);
    let prover = RemoteProver::new(&[good], config(), None, None).unwrap();
    let w = witness(&[100, 150]);
    let proof = prover.prove(&w).unwrap();
    assert_eq!(proof.statement, guest::append_checked(&w).unwrap());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn a_dead_worker_is_skipped() {
    // Catches: failing the job on the first connection error.
    let (good, calls) = spawn(honest);
    let prover = RemoteProver::new(&[dead(), good], config(), None, None).unwrap();
    for _ in 0..3 {
        assert!(prover.prove(&witness(&[100])).is_ok());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[test]
fn a_restarting_worker_gets_the_job_when_it_is_back() {
    // Catches: re-leasing a refused connection at once, which burns every lease in
    // microseconds and fails the job while the only worker restarts.
    let address = dead();
    let restarted = address.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(80));
        let listener = TcpListener::bind(&restarted).unwrap();
        let prove: Arc<ProveFn> = Arc::new(|w: &AppendWitness| honest(w));
        worker::serve(listener, prove, None)
    });
    let prover = RemoteProver::new(&[address], config(), None, None).unwrap();
    assert!(prover.prove(&witness(&[100])).is_ok());
}

#[test]
fn a_worker_not_yet_in_dns_is_skipped_not_fatal() {
    // Catches: resolving workers once at startup, which fails the service while a worker pod
    // is not ready and pins a restarted pod's old IP forever.
    let (good, calls) = spawn(honest);
    let missing = "arbor-prover-9.arbor-prover.invalid:7400".to_string();
    let prover = RemoteProver::new(&[missing, good], config(), None, None).unwrap();
    for _ in 0..2 {
        assert!(prover.prove(&witness(&[100])).is_ok());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn a_hung_worker_loses_its_lease_at_the_deadline() {
    // Catches: waiting forever on a worker that accepted the job and stalled.
    let (slow, slow_calls) = spawn(|w| {
        std::thread::sleep(Duration::from_secs(5));
        honest(w)
    });
    let (good, good_calls) = spawn(honest);
    let prover = RemoteProver::new(&[slow, good], config(), None, None).unwrap();
    let started = Instant::now();
    // Two calls, so one of them lands on the slow worker first whichever it starts at.
    assert!(prover.prove(&witness(&[100])).is_ok());
    assert!(prover.prove(&witness(&[100])).is_ok());
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(slow_calls.load(Ordering::SeqCst), 1);
    assert_eq!(good_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn a_proof_of_another_statement_is_never_returned() {
    // Catches: trusting the worker's statement. A worker that proves a different (valid)
    // transition, or the same transition under a different policy state, must not be accepted.
    let (lying, _) = spawn(|w| {
        let mut proof = honest(w)?;
        proof.statement.policy.as_mut().unwrap().state_after[0] ^= 1;
        Ok(proof)
    });
    let prover = RemoteProver::new(std::slice::from_ref(&lying), config(), None, None).unwrap();
    let error = prover.prove(&witness(&[100])).unwrap_err();
    assert!(error.contains("different statement"), "{error}");

    let (good, _) = spawn(honest);
    let prover = RemoteProver::new(&[lying, good], config(), None, None).unwrap();
    let w = witness(&[100]);
    assert_eq!(
        prover.prove(&w).unwrap().statement,
        guest::append_checked(&w).unwrap()
    );
}

#[test]
fn the_proof_check_runs_and_failures_re_lease() {
    // Catches: skipping verification of the proof bytes when the statement matches.
    let (bad_bytes, _) = spawn(|w| {
        let mut proof = honest(w)?;
        proof.proof_bytes = vec![0x00];
        Ok(proof)
    });
    let (good, _) = spawn(honest);
    let check = Arc::new(|p: &AppendProof| {
        (p.proof_bytes == [0xAB])
            .then_some(())
            .ok_or("bad proof bytes".to_string())
    });
    let prover = RemoteProver::new(&[bad_bytes, good], config(), Some(check), None).unwrap();
    for _ in 0..3 {
        assert_eq!(prover.prove(&witness(&[100])).unwrap().proof_bytes, [0xAB]);
    }
}

#[test]
fn a_rejected_witness_fails_without_proving_anywhere() {
    // Catches: retrying a deterministic rejection on every worker (each a two-minute proof).
    let (good, calls) = spawn(honest);
    let prover = RemoteProver::new(&[good], config(), None, None).unwrap();
    // 99 is outside the window [100, 200].
    let error = prover.prove(&witness(&[99])).unwrap_err();
    assert!(error.contains("witness"), "{error}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn erroring_workers_exhaust_a_bounded_number_of_leases() {
    // Catches: retrying forever.
    let (failing, calls) = spawn(|_| Err("out of memory".to_string()));
    let prover = RemoteProver::new(&[failing], config(), None, None).unwrap();
    let error = prover.prove(&witness(&[100])).unwrap_err();
    assert!(error.contains("no proof after 4 leases"), "{error}");
    assert_eq!(calls.load(Ordering::SeqCst), 4);
}

#[test]
fn concurrent_calls_each_prove_exactly_once() {
    // Catches: a call that returns without a proof under contention, and a lease that is not
    // released (later calls would find every worker leased and fail).
    let mut workers = vec![];
    let mut counters = vec![];
    for _ in 0..3 {
        let (address, calls) = spawn(|w| {
            std::thread::sleep(Duration::from_millis(100));
            honest(w)
        });
        workers.push(address);
        counters.push(calls);
    }
    let prover = Arc::new(RemoteProver::new(&workers, config(), None, None).unwrap());
    let threads: Vec<_> = (0..6)
        .map(|_| {
            let prover = Arc::clone(&prover);
            std::thread::spawn(move || prover.prove(&witness(&[100])))
        })
        .collect();
    for thread in threads {
        assert!(thread.join().unwrap().is_ok());
    }
    let total: usize = counters.iter().map(|c| c.load(Ordering::SeqCst)).sum();
    // Exactly one proof per call, none proven twice.
    assert_eq!(total, 6);
}

#[test]
fn pool_size_is_bounded() {
    assert!(RemoteProver::new(&[], config(), None, None).is_err());
}

/// The lease count of `worker` that ended in `outcome`.
fn leases(worker: &str, outcome: &str) -> u64 {
    arbor_prover::metrics::REMOTE_LEASES
        .with_label_values(&[worker, outcome])
        .get()
}

#[test]
fn leases_are_counted_by_worker_and_outcome() {
    // Catches: misclassifying failures (a dead worker counted as a timeout, a lying worker as
    // a transport failure), counting a lease twice, or leaving a worker marked leased. Each
    // worker gets its own prover so the counts are exact; the registry is shared by every
    // test in this process, but each worker's address is unique.
    use arbor_prover::metrics::{REMOTE_LEASED, REMOTE_LEASED_SECONDS, REMOTE_PROOF_SECONDS};
    let w = witness(&[100]);
    let one = |worker: &String| {
        RemoteProver::new(std::slice::from_ref(worker), config(), None, None).unwrap()
    };

    let dead = dead();
    let (good, _) = spawn(honest);
    let (hung, _) = spawn(|w| {
        std::thread::sleep(Duration::from_secs(2));
        honest(w)
    });
    let (lying, _) = spawn(|w| {
        let mut proof = honest(w)?;
        proof.statement.policy.as_mut().unwrap().state_after[0] ^= 1;
        Ok(proof)
    });
    let (erroring, _) = spawn(|_| Err("out of memory".to_string()));
    // Every worker shows at zero before its first lease.
    let _pool = RemoteProver::new(&[dead.clone(), good.clone()], config(), None, None).unwrap();
    assert!(arbor_metrics::encode().contains(&format!(
        "prover_remote_leases_total{{outcome=\"timeout\",worker=\"{dead}\"}} 0"
    )));

    assert!(one(&dead).prove(&w).is_err());
    assert!(one(&good).prove(&w).is_ok());
    assert!(one(&hung).prove(&w).is_err());
    assert!(one(&lying).prove(&w).is_err());
    assert!(one(&erroring).prove(&w).is_err());

    let attempts = u64::from(config().attempts_max);
    for (worker, outcome, count) in [
        (&dead, "refused", attempts),
        (&good, "proved", 1),
        (&lying, "invalid", attempts),
        (&erroring, "failed", attempts),
    ] {
        for other in arbor_prover::metrics::LEASE_OUTCOMES {
            let expected = if other == outcome { count } else { 0 };
            assert_eq!(leases(worker, other), expected, "{worker} {other}");
        }
        assert_eq!(REMOTE_LEASED.with_label_values(&[worker]).get(), 0);
    }
    // The hung worker times out its first lease, then answers 409 while it still proves it.
    let (timeouts, busy) = (leases(&hung, "timeout"), leases(&hung, "busy"));
    assert!(timeouts >= 1, "{timeouts}");
    assert_eq!(timeouts + busy, attempts);
    assert_eq!(leases(&hung, "failed") + leases(&hung, "refused"), 0);
    // Proof time counts only the proved lease; leased time counts every lease.
    assert_eq!(
        REMOTE_PROOF_SECONDS
            .with_label_values(&[&good])
            .get_sample_count(),
        1
    );
    assert_eq!(
        REMOTE_PROOF_SECONDS
            .with_label_values(&[&hung])
            .get_sample_count(),
        0
    );
    let hung_seconds = REMOTE_LEASED_SECONDS.with_label_values(&[&hung]).get();
    let lease_seconds = config().lease_ms as f64 / 1000.0;
    assert!(
        hung_seconds >= lease_seconds * timeouts as f64,
        "{hung_seconds}"
    );
}

/// One GET to the monitoring port: status, head, body.
fn get(address: &str, path: &str) -> (u16, String, String) {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, head.to_string(), body.to_string())
}

#[test]
fn readyz_answers_503_until_the_key_is_loaded() {
    // Catches: a readiness probe that passes while the worker still loads its key (Kubernetes
    // would publish it in DNS and the service would lease it), and a /metrics without the
    // Content-Type Prometheus 3 requires.
    use std::sync::atomic::AtomicBool;
    arbor_prover::metrics::init_worker();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let ready = Arc::new(AtomicBool::new(false));
    let serving = Arc::clone(&ready);
    std::thread::spawn(move || worker::serve_monitoring(listener, serving));

    assert_eq!(get(&address, "/healthz").0, 200);
    assert_eq!(get(&address, "/readyz").0, 503);
    ready.store(true, Ordering::Release);
    assert_eq!(get(&address, "/readyz").0, 200);
    let (status, head, body) = get(&address, "/metrics");
    assert_eq!(status, 200);
    assert!(
        head.contains("Content-Type: text/plain; version=0.0.4"),
        "{head}"
    );
    assert!(body.contains("arbor_prover_worker_ready"), "{body}");
    assert!(
        body.contains("arbor_prover_worker_requests_total{outcome=\"busy\"}"),
        "{body}"
    );
    assert_eq!(get(&address, "/prove").0, 404);
}
