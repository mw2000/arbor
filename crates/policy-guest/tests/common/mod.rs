//! Capturing the tracer's cycle-marker log lines.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
pub struct Captured(pub Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Sums "<label>: ... = N total cycles" tracer lines by label.
pub fn marker_totals(log: &str) -> BTreeMap<String, u64> {
    let mut totals = BTreeMap::new();
    for line in log.lines() {
        let Some(start) = line.find('"') else {
            continue;
        };
        let rest = &line[start + 1..];
        let Some(end) = rest.find('"') else { continue };
        // Newer tracers append structured fields after the message.
        let Some(total) = rest
            .split_once(" total cycles")
            .and_then(|(head, _)| head.rsplit_once(" = "))
            .map(|(_, total)| total)
        else {
            continue;
        };
        *totals.entry(rest[..end].to_string()).or_insert(0) += total.trim().parse::<u64>().unwrap();
    }
    totals
}
