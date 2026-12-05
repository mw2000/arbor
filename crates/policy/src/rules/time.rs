//! Time rule: timestamps lie in the public batch window and never go backwards.
//!
//! The window is part of the public statement, so a verifier decides whether
//! it is acceptable (for example, that it ends before the proof was received).
//! Monotonicity carries across batches through the committed state's last
//! timestamp.

use super::Violation;
use crate::batch::Window;
use crate::policy::TimeRule;

/// Checks `timestamp` against the window and the previous timestamp.
pub fn check(
    rule: &TimeRule,
    window: &Window,
    timestamp_previous: Option<u64>,
    timestamp: u64,
) -> Result<(), Violation> {
    assert!(window.not_before <= window.not_after);
    if timestamp < window.not_before || timestamp > window.not_after {
        return Err(Violation::TimestampOutsideWindow);
    }
    if let Some(previous) = timestamp_previous {
        let monotonic = if rule.strict {
            timestamp > previous
        } else {
            timestamp >= previous
        };
        if !monotonic {
            return Err(Violation::TimestampNotMonotonic);
        }
    }
    Ok(())
}
