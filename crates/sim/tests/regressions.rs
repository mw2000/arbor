//! Seeds that once found a bug, replayed on every test run. Each names what it caught.

/// Sync checked a policed log's admission order before verifying fetched leaves against the
/// signed root, so one corrupted read looked like a foreign leaf and halted the log for good.
/// Seed 37 hit the same bug during a provoked reorder (expected out-of-order, got foreign).
#[test]
fn corrupted_read_does_not_halt_a_policed_log() {
    for seed in [1, 2, 3, 37] {
        arbor_sim::run(seed);
    }
}

#[test]
fn a_seed_replays_exactly() {
    assert_eq!(arbor_sim::run(100), arbor_sim::run(100));
}
