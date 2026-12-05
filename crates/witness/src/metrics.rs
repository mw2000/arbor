//! Prometheus counters for the witness, in the shared `arbor_metrics` registry.

use std::sync::LazyLock;

use arbor_metrics::prometheus::IntCounterVec;

use crate::AddError;

/// Witness requests by operation (`add`, `attest`) and outcome (`ok` or an
/// [`AddError::outcome`] label).
pub static WITNESS_REQUESTS_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    arbor_metrics::counter_vec(
        "witness_requests_total",
        "Witness add-checkpoint and attest-checkpoint requests by outcome",
        &["operation", "outcome"],
    )
});

/// Pull-mode follow steps by outcome (`cosigned`, `behind`, `log_error`, `witness_error`).
pub static WITNESS_FOLLOW_TOTAL: LazyLock<IntCounterVec> = LazyLock::new(|| {
    arbor_metrics::counter_vec(
        "witness_follow_total",
        "Witness pull-mode follow steps by outcome",
        &["outcome"],
    )
});

/// Register every witness metric so it appears on /metrics before its first event.
pub fn init() {
    LazyLock::force(&WITNESS_REQUESTS_TOTAL);
    LazyLock::force(&WITNESS_FOLLOW_TOTAL);
}

pub(crate) fn record(operation: &'static str, error: Option<&AddError>) {
    assert!(operation == "add" || operation == "attest");
    let outcome = error.map_or("ok", AddError::outcome);
    WITNESS_REQUESTS_TOTAL
        .with_label_values(&[operation, outcome])
        .inc();
}
