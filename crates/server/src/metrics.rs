//! Prometheus metrics for the engine and the gRPC service, registered in the shared
//! `arbor_metrics::REGISTRY`. See that crate for naming conventions.

use std::sync::LazyLock;

use arbor_metrics::prometheus::{Histogram, HistogramVec, IntCounter, IntCounterVec, IntGauge};
use arbor_metrics::{counter, counter_vec, gauge, histogram, histogram_vec};

/// Proving takes from about a second (small batches, stub) to minutes (large Jolt traces).
const PROOF_SECONDS_BUCKETS: &[f64] = &[0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0];
const RPC_SECONDS_BUCKETS: &[f64] = &[0.001, 0.005, 0.025, 0.1, 0.5, 1.0, 5.0, 30.0, 120.0];
const LOG_SECONDS_BUCKETS: &[f64] = &[0.001, 0.005, 0.025, 0.1, 0.25, 1.0, 2.5, 10.0, 30.0];

pub static PROOF_SECONDS: LazyLock<Histogram> = LazyLock::new(|| {
    histogram(
        "proof_seconds",
        "Time to prove one proof job",
        PROOF_SECONDS_BUCKETS,
    )
});

pub static PROOF_JOBS: LazyLock<IntCounterVec> = LazyLock::new(|| {
    counter_vec(
        "proof_jobs_total",
        "Proof jobs finished, by outcome",
        &["outcome"],
    )
});

pub static JOBS_SUBMITTED: LazyLock<IntCounter> =
    LazyLock::new(|| counter("jobs_submitted_total", "Client jobs accepted"));

pub static JOB_OUTCOMES: LazyLock<IntCounterVec> = LazyLock::new(|| {
    counter_vec(
        "jobs_settled_total",
        "Client jobs settled, by outcome",
        &["outcome"],
    )
});

pub static JOBS_OPEN: LazyLock<IntGauge> =
    LazyLock::new(|| gauge("jobs_open", "Client jobs not yet completed or failed"));

pub static PROOF_QUEUE_DEPTH: LazyLock<IntGauge> =
    LazyLock::new(|| gauge("proof_queue_depth", "Leaves synced but not yet proven"));

pub static LOG_TREE_SIZE: LazyLock<IntGauge> =
    LazyLock::new(|| gauge("log_tree_size", "Tree size of the log's latest signed root"));

pub static LOCAL_TREE_SIZE: LazyLock<IntGauge> = LazyLock::new(|| {
    gauge(
        "local_tree_size",
        "Tree size of the last verified checkpoint",
    )
});

pub static SYNC_LAG_LEAVES: LazyLock<IntGauge> = LazyLock::new(|| {
    gauge(
        "sync_lag_leaves",
        "Leaves in the log's latest signed root not yet verified and committed locally",
    )
});

pub static POLICY_ENTRIES_PENDING: LazyLock<IntGauge> = LazyLock::new(|| {
    gauge(
        "policy_entries_pending",
        "Entries of an open signed manifest at the checkpoint; the head is fully signed at 0",
    )
});

pub static POLICY_PENDING_OLDEST_SECONDS: LazyLock<IntGauge> = LazyLock::new(|| {
    gauge(
        "policy_pending_oldest_seconds",
        "How long the oldest entry of the open signed manifest has been pending (0 when none)",
    )
});

pub static LOG_SECONDS: LazyLock<HistogramVec> = LazyLock::new(|| {
    histogram_vec(
        "log_seconds",
        "Latency of calls to the log, by operation",
        LOG_SECONDS_BUCKETS,
        &["operation"],
    )
});

pub static ROOT_MISMATCHES: LazyLock<IntCounter> = LazyLock::new(|| {
    counter(
        "root_mismatches_total",
        "Signed roots that contradicted verified history (log misbehavior)",
    )
});

pub static ADMISSION_REJECTIONS: LazyLock<IntCounter> = LazyLock::new(|| {
    counter(
        "admission_rejections_total",
        "Submissions the policy rejected at admission (nothing reached the log)",
    )
});

pub static INCIDENTS: LazyLock<IntCounterVec> = LazyLock::new(|| {
    counter_vec(
        "incidents_total",
        "Policed-log incidents that halted the log, by kind",
        &["kind"],
    )
});

pub static STALE_ROOTS: LazyLock<IntCounter> = LazyLock::new(|| {
    counter(
        "stale_roots_total",
        "Signed roots older than the local checkpoint",
    )
});

pub static LOG_ERRORS: LazyLock<IntCounterVec> = LazyLock::new(|| {
    counter_vec(
        "log_errors_total",
        "Failed calls to the log, by operation",
        &["operation"],
    )
});

pub static STEP_ERRORS: LazyLock<IntCounterVec> = LazyLock::new(|| {
    counter_vec(
        "step_errors_total",
        "Engine steps that returned an error",
        &["step"],
    )
});

pub static RPC_SECONDS: LazyLock<HistogramVec> = LazyLock::new(|| {
    histogram_vec(
        "rpc_seconds",
        "gRPC handler latency",
        RPC_SECONDS_BUCKETS,
        &["method", "code"],
    )
});

/// Register every server metric so `/metrics` lists them before their first event.
pub fn init() {
    LazyLock::force(&PROOF_SECONDS);
    LazyLock::force(&PROOF_JOBS);
    LazyLock::force(&JOBS_SUBMITTED);
    LazyLock::force(&JOB_OUTCOMES);
    LazyLock::force(&JOBS_OPEN);
    LazyLock::force(&PROOF_QUEUE_DEPTH);
    LazyLock::force(&LOG_TREE_SIZE);
    LazyLock::force(&LOCAL_TREE_SIZE);
    LazyLock::force(&ROOT_MISMATCHES);
    LazyLock::force(&STALE_ROOTS);
    LazyLock::force(&ADMISSION_REJECTIONS);
    LazyLock::force(&INCIDENTS);
    LazyLock::force(&LOG_ERRORS);
    LazyLock::force(&STEP_ERRORS);
    LazyLock::force(&RPC_SECONDS);
    LazyLock::force(&SYNC_LAG_LEAVES);
    LazyLock::force(&POLICY_ENTRIES_PENDING);
    LazyLock::force(&POLICY_PENDING_OLDEST_SECONDS);
    LazyLock::force(&LOG_SECONDS);
    LazyLock::force(&arbor_store::STORE_SECONDS);
}
