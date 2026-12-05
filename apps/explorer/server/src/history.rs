//! Checkpoint and attestation history, as observed by polling.
//!
//! Tessera serves only its latest checkpoint and a witness only its latest
//! cosigned one, so the explorer keeps what it saw. The history is a
//! convenience for the page, not evidence: the page verifies each note.

use std::sync::Mutex;
use std::time::Duration;

use arbor_tiles::note::NOTE_BYTES_MAX;
use arbor_tiles::{FetchError, Fetcher};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tracing::warn;

use crate::{now_s, AppState};

/// Distinct notes kept; the oldest are dropped first.
pub const NOTES_MAX: usize = 1024;

#[derive(Debug, Clone, Serialize)]
pub struct Observed {
    /// `log`, or the witness's name.
    pub source: String,
    /// `checkpoint` or `attestation`.
    pub kind: &'static str,
    pub note: String,
    pub first_seen_s: u64,
    pub last_seen_s: u64,
}

#[derive(Default)]
pub struct History {
    notes: Mutex<Vec<Observed>>,
}

impl History {
    pub fn record(&self, source: &str, kind: &'static str, note: String, now_s: u64) {
        assert!(note.len() <= NOTE_BYTES_MAX);
        let mut notes = self.notes.lock().expect("history lock");
        // A witness re-cosigns the same tree on every poll with a new timestamp: keep one
        // entry per source and signed body, holding the newest note.
        if let Some(seen) = notes
            .iter_mut()
            .find(|o| o.source == source && o.kind == kind && body(&o.note) == body(&note))
        {
            seen.note = note;
            seen.last_seen_s = now_s;
            return;
        }
        if notes.len() == NOTES_MAX {
            notes.remove(0);
        }
        notes.push(Observed {
            source: source.to_string(),
            kind,
            note,
            first_seen_s: now_s,
            last_seen_s: now_s,
        });
        assert!(notes.len() <= NOTES_MAX);
    }

    pub fn snapshot(&self) -> Vec<Observed> {
        self.notes.lock().expect("history lock").clone()
    }
}

/// The signed text of a note, without its signature lines.
fn body(note: &str) -> &str {
    note.split_once("\n\n").map_or(note, |(body, _)| body)
}

/// `hex(SHA-256(origin))`, the tlog-witness monitoring path segment.
pub fn origin_hash(origin: &str) -> String {
    Sha256::digest(origin.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub async fn poll_forever(app: AppState, interval: Duration) {
    loop {
        poll_once(&app).await;
        tokio::time::sleep(interval).await;
    }
}

async fn poll_once(app: &AppState) {
    let now = now_s();
    fetch_note(app, &app.log, "checkpoint", "log", "checkpoint", now).await;
    let hash = origin_hash(&app.origin);
    for witness in &app.witnesses {
        let checkpoint = format!("{hash}/checkpoint");
        fetch_note(
            app,
            &witness.fetcher,
            &checkpoint,
            &witness.name,
            "checkpoint",
            now,
        )
        .await;
        let attestation = format!("{hash}/attestation");
        fetch_note(
            app,
            &witness.fetcher,
            &attestation,
            &witness.name,
            "attestation",
            now,
        )
        .await;
    }
}

async fn fetch_note<F: Fetcher>(
    app: &AppState,
    fetcher: &F,
    path: &str,
    source: &str,
    kind: &'static str,
    now: u64,
) {
    match fetcher.fetch(path, NOTE_BYTES_MAX).await {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(note) => app.history.record(source, kind, note, now),
            Err(_) => warn!(source, path, "note is not UTF-8"),
        },
        // A witness that has not cosigned or attested yet answers 404.
        Err(FetchError::NotFound(_)) => {}
        Err(error) => warn!(source, path, %error, "poll failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_dedups_and_drops_oldest() {
        let history = History::default();
        history.record("log", "checkpoint", "a".into(), 1);
        history.record("log", "checkpoint", "a".into(), 5);
        history.record("w1", "checkpoint", "a".into(), 6);
        let notes = history.snapshot();
        assert_eq!(notes.len(), 2);
        assert_eq!((notes[0].first_seen_s, notes[0].last_seen_s), (1, 5));
        // A re-cosigned note (same body, new signatures) replaces the old one in place.
        history.record("w1", "checkpoint", "o\n4\nr\n\n— w1 t1".into(), 8);
        history.record("w1", "checkpoint", "o\n4\nr\n\n— w1 t2".into(), 9);
        history.record("w1", "checkpoint", "o\n5\nr\n\n— w1 t3".into(), 9);
        let notes = history.snapshot();
        assert_eq!(notes.len(), 4);
        assert_eq!(notes[2].note, "o\n4\nr\n\n— w1 t2");
        assert_eq!((notes[2].first_seen_s, notes[2].last_seen_s), (8, 9));
        for index in 0..NOTES_MAX {
            history.record("log", "checkpoint", index.to_string(), 7);
        }
        let notes = history.snapshot();
        assert_eq!(notes.len(), NOTES_MAX);
        assert_eq!(notes[0].note, "0");
    }

    #[test]
    fn origin_hash_matches_witness_paths() {
        // printf %s example.com/log/testdata | sha256sum
        assert_eq!(
            origin_hash("example.com/log/testdata"),
            "6994c64086cc171ca46c749d036fd313bac575a8b2b2a2b9874ef097775714d5"
        );
    }
}
