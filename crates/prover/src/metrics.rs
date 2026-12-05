//! Prover fleet metrics, registered in `arbor_metrics::REGISTRY`.
//!
//! The service side (`prover_remote_*`, from [`crate::RemoteProver`]) labels by `worker`, the
//! configured `host:port`: a bounded set (at most [`crate::WORKERS_MAX`]) the operator chose.
//! The worker side (`prover_worker_*`) is served by each `arbor-prover` on its monitoring port.

use std::sync::LazyLock;

use arbor_metrics::prometheus::{
    CounterVec, Histogram, HistogramVec, IntCounterVec, IntGauge, IntGaugeVec,
};
use arbor_metrics::{counter_vec, float_counter_vec, gauge, gauge_vec, histogram, histogram_vec};

/// Two minutes is a full 2^24 chunk on 8 cores; slow machines take several times that.
const PROOF_SECONDS_BUCKETS: &[f64] = &[1.0, 5.0, 15.0, 30.0, 60.0, 120.0, 240.0, 480.0, 900.0];

/// How a lease ended. `rejected` is the witness's fault; the other failures are the worker's.
pub const LEASE_OUTCOMES: [&str; 7] = [
    "proved", "rejected", "refused", "timeout", "busy", "failed", "invalid",
];

/// How a worker answered one `POST /prove`.
pub const REQUEST_OUTCOMES: [&str; 5] = ["proved", "failed", "rejected", "busy", "malformed"];

pub static REMOTE_WORKERS: LazyLock<IntGauge> = LazyLock::new(|| {
    gauge(
        "prover_remote_workers",
        "Prover workers configured with --prover-worker",
    )
});

pub static REMOTE_LEASES: LazyLock<IntCounterVec> = LazyLock::new(|| {
    counter_vec(
        "prover_remote_leases_total",
        "Leases of a witness to a prover worker, by worker and how they ended",
        &["worker", "outcome"],
    )
});

pub static REMOTE_PROOF_SECONDS: LazyLock<HistogramVec> = LazyLock::new(|| {
    histogram_vec(
        "prover_remote_proof_seconds",
        "Time from lease to returned proof, for leases that ended in a proof",
        PROOF_SECONDS_BUCKETS,
        &["worker"],
    )
});

pub static REMOTE_LEASED_SECONDS: LazyLock<CounterVec> = LazyLock::new(|| {
    float_counter_vec(
        "prover_remote_leased_seconds_total",
        "Time each worker held a lease, whatever the outcome; idle fraction is 1 - rate",
        &["worker"],
    )
});

pub static REMOTE_LEASED: LazyLock<IntGaugeVec> = LazyLock::new(|| {
    gauge_vec(
        "prover_remote_leased",
        "1 while the worker holds a lease",
        &["worker"],
    )
});

pub static WORKER_READY: LazyLock<IntGauge> = LazyLock::new(|| {
    gauge(
        "prover_worker_ready",
        "1 once the worker loaded and checked its proving key and accepts witnesses",
    )
});

pub static WORKER_BUSY: LazyLock<IntGauge> =
    LazyLock::new(|| gauge("prover_worker_busy", "1 while the worker is proving"));

pub static WORKER_REQUESTS: LazyLock<IntCounterVec> = LazyLock::new(|| {
    counter_vec(
        "prover_worker_requests_total",
        "POST /prove requests, by outcome",
        &["outcome"],
    )
});

pub static WORKER_PROOF_SECONDS: LazyLock<Histogram> = LazyLock::new(|| {
    histogram(
        "prover_worker_proof_seconds",
        "Time to prove one witness on this worker",
        PROOF_SECONDS_BUCKETS,
    )
});

/// Registers the service-side metrics with every worker and outcome at zero, so a worker that
/// never got a lease still shows (the all-workers-failing alert counts them).
pub fn init_remote(workers: &[String]) {
    assert!(!workers.is_empty());
    assert!(workers.len() <= crate::WORKERS_MAX);
    REMOTE_WORKERS.set(workers.len() as i64);
    for worker in workers {
        for outcome in LEASE_OUTCOMES {
            REMOTE_LEASES.with_label_values(&[worker, outcome]);
        }
        REMOTE_PROOF_SECONDS.with_label_values(&[worker]);
        REMOTE_LEASED_SECONDS.with_label_values(&[worker]);
        REMOTE_LEASED.with_label_values(&[worker]).set(0);
    }
}

/// Registers the worker-side metrics, not ready and idle.
pub fn init_worker() {
    WORKER_READY.set(0);
    WORKER_BUSY.set(0);
    for outcome in REQUEST_OUTCOMES {
        WORKER_REQUESTS.with_label_values(&[outcome]);
    }
    LazyLock::force(&WORKER_PROOF_SECONDS);
}
