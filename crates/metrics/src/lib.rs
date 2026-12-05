//! The one Prometheus registry every Arbor crate registers its metrics in.
//!
//! Depends only on `prometheus`, so any crate (server, witness, tiles) can add metrics without
//! pulling in the others. Binaries serve [`encode`] at `/metrics`.
//!
//! Conventions:
//! - Declare metrics as `pub static NAME: LazyLock<T>` in the crate that owns the behavior,
//!   built with the helpers below, and list them in that crate's `init()` so they appear on
//!   `/metrics` before their first event.
//! - Names are `snake_case`, prefixed with the component (`witness_`, `sync_`, ...), and end in
//!   the unit: `_total` for counters, `_seconds` or `_bytes` for histograms. The registry adds
//!   the `arbor_` namespace.
//! - Labels have small fixed value sets (an outcome, an operation), never IDs or sizes. One
//!   exception: `worker` on `prover_remote_*`, the operator's `--prover-worker` addresses,
//!   which are configured and bounded by `arbor_prover::WORKERS_MAX`.
//! - Every failure mode gets a counter.

use std::sync::LazyLock;

pub use prometheus;
use prometheus::{
    CounterVec, Encoder, Histogram, HistogramOpts, HistogramVec, IntCounter, IntCounterVec,
    IntGauge, IntGaugeVec, Opts, Registry, TextEncoder,
};

/// Namespace prefixed to every metric name.
pub const NAMESPACE: &str = "arbor";

pub static REGISTRY: LazyLock<Registry> =
    LazyLock::new(|| Registry::new_custom(Some(NAMESPACE.into()), None).expect("registry"));

/// Register a collector. Panics on a duplicate name: that is a programming error.
pub fn register<T: prometheus::core::Collector + Clone + 'static>(collector: T) -> T {
    REGISTRY
        .register(Box::new(collector.clone()))
        .expect("metric names are unique");
    collector
}

pub fn counter(name: &str, help: &str) -> IntCounter {
    register(IntCounter::new(name, help).expect("valid counter"))
}

pub fn counter_vec(name: &str, help: &str, labels: &[&str]) -> IntCounterVec {
    register(IntCounterVec::new(Opts::new(name, help), labels).expect("valid counter"))
}

/// A counter of a fractional quantity, such as `_seconds_total` of busy time.
pub fn float_counter_vec(name: &str, help: &str, labels: &[&str]) -> CounterVec {
    register(CounterVec::new(Opts::new(name, help), labels).expect("valid counter"))
}

pub fn gauge_vec(name: &str, help: &str, labels: &[&str]) -> IntGaugeVec {
    register(IntGaugeVec::new(Opts::new(name, help), labels).expect("valid gauge"))
}

pub fn gauge(name: &str, help: &str) -> IntGauge {
    register(IntGauge::new(name, help).expect("valid gauge"))
}

pub fn histogram(name: &str, help: &str, buckets: &[f64]) -> Histogram {
    assert!(!buckets.is_empty());
    let opts = HistogramOpts::new(name, help).buckets(buckets.to_vec());
    register(Histogram::with_opts(opts).expect("valid histogram"))
}

pub fn histogram_vec(name: &str, help: &str, buckets: &[f64], labels: &[&str]) -> HistogramVec {
    assert!(!buckets.is_empty());
    let opts = HistogramOpts::new(name, help).buckets(buckets.to_vec());
    register(HistogramVec::new(opts, labels).expect("valid histogram"))
}

/// Render every registered metric in the Prometheus text format.
pub fn encode() -> String {
    let mut buffer = Vec::new();
    TextEncoder::new()
        .encode(&REGISTRY.gather(), &mut buffer)
        .expect("text encoding cannot fail");
    String::from_utf8(buffer).expect("text format is UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registered_metrics_are_namespaced() {
        let total = counter("test_events_total", "Events in this test");
        total.inc();
        let text = encode();
        assert!(text.contains("arbor_test_events_total 1"), "{text}");
        assert!(!text.contains("\ntest_events_total"), "{text}");
    }
}
