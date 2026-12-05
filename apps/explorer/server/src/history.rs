//! Checkpoint and attestation history, as observed by polling.
//!
//! Tessera serves only its latest checkpoint and a witness only its latest
//! cosigned one, so the explorer keeps what it saw. The history is a
//! convenience for the page, not evidence: the page verifies each note.
//!
//! With a path, the history is saved there (one JSON snapshot, replaced
//! atomically at most once per poll) and loaded at startup, so a restart keeps
//! the notes the log and witnesses no longer serve. A damaged file is never
//! trusted more than a fetched note: each loaded note is bounded here and
//! verified by the page like any other.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use arbor_tiles::note::NOTE_BYTES_MAX;
use arbor_tiles::{FetchError, Fetcher};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::warn;

use crate::{now_s, AppState};

/// Distinct notes kept; the oldest are dropped first.
pub const NOTES_MAX: usize = 1024;
/// Largest history file read back: every note at its limit, JSON-escaped.
const FILE_BYTES_MAX: u64 = (NOTES_MAX * (2 * NOTE_BYTES_MAX + 256)) as u64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observed {
    /// `log`, or the witness's name.
    pub source: String,
    /// `checkpoint` or `attestation`.
    pub kind: String,
    pub note: String,
    pub first_seen_s: u64,
    pub last_seen_s: u64,
}

const KINDS: [&str; 2] = ["checkpoint", "attestation"];

#[derive(Default)]
pub struct History {
    state: Mutex<State>,
    path: Option<PathBuf>,
}

#[derive(Default)]
struct State {
    notes: Vec<Observed>,
    /// Changed since the last save.
    dirty: bool,
}

impl History {
    /// A history saved at `path`, starting from what is there. A missing file
    /// starts empty; an unreadable or malformed one is an error, so a typo in
    /// the path cannot silently discard the history.
    pub fn open(path: Option<PathBuf>) -> Result<History, String> {
        let notes = match &path {
            Some(path) => load(path)?,
            None => Vec::new(),
        };
        assert!(notes.len() <= NOTES_MAX);
        Ok(History {
            state: Mutex::new(State {
                notes,
                dirty: false,
            }),
            path,
        })
    }

    pub fn record(&self, source: &str, kind: &'static str, note: String, now_s: u64) {
        assert!(note.len() <= NOTE_BYTES_MAX);
        assert!(KINDS.contains(&kind));
        let mut state = self.state.lock().expect("history lock");
        state.dirty = true;
        let notes = &mut state.notes;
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
            kind: kind.to_string(),
            note,
            first_seen_s: now_s,
            last_seen_s: now_s,
        });
        assert!(notes.len() <= NOTES_MAX);
    }

    pub fn snapshot(&self) -> Vec<Observed> {
        self.state.lock().expect("history lock").notes.clone()
    }

    /// Save the history if it changed: write a temporary file, then rename it
    /// over the old one, so a crash leaves either snapshot whole.
    pub fn save(&self) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let bytes = {
            let mut state = self.state.lock().expect("history lock");
            if !state.dirty {
                return Ok(());
            }
            state.dirty = false;
            serde_json::to_vec(&state.notes).expect("history serializes")
        };
        assert!(bytes.len() as u64 <= FILE_BYTES_MAX);
        let temporary = path.with_extension("tmp");
        std::fs::write(&temporary, &bytes)
            .and_then(|()| std::fs::rename(&temporary, path))
            .map_err(|e| {
                self.state.lock().expect("history lock").dirty = true;
                format!("{}: {e}", path.display())
            })
    }
}

fn load(path: &Path) -> Result<Vec<Observed>, String> {
    let bytes = match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
        Ok(meta) if meta.len() > FILE_BYTES_MAX => {
            return Err(format!("{}: over {FILE_BYTES_MAX} bytes", path.display()))
        }
        Ok(_) => std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?,
    };
    let mut notes: Vec<Observed> =
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    let total = notes.len();
    notes.retain(|o| {
        o.note.len() <= NOTE_BYTES_MAX
            && KINDS.contains(&o.kind.as_str())
            && o.first_seen_s <= o.last_seen_s
    });
    if notes.len() < total {
        warn!(path = %path.display(), dropped = total - notes.len(), "dropped malformed history entries");
    }
    // Keep the newest, as `record` would have.
    let excess = notes.len().saturating_sub(NOTES_MAX);
    notes.drain(..excess);
    Ok(notes)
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
    poll_sources(app).await;
    if let Err(error) = app.history.save() {
        warn!(%error, "saving history failed; retrying after the next poll");
    }
}

async fn poll_sources(app: &AppState) {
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
    fn history_survives_a_restart_and_drops_malformed_entries() {
        let dir =
            std::env::temp_dir().join(format!("arbor-explorer-history-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("history.json");
        let _ = std::fs::remove_file(&path);

        let history = History::open(Some(path.clone())).unwrap();
        assert!(history.snapshot().is_empty());
        history.record("log", "checkpoint", "o\n4\nr\n\n— log s".into(), 1);
        history.record("w1", "attestation", "a\n\n— w1 s".into(), 2);
        history.save().unwrap();
        let reopened = History::open(Some(path.clone())).unwrap();
        assert_eq!(
            serde_json::to_value(reopened.snapshot()).unwrap(),
            serde_json::to_value(history.snapshot()).unwrap()
        );
        assert_eq!(reopened.snapshot()[1].kind, "attestation");

        // Entries the server would never have recorded are dropped on load.
        let mut notes = serde_json::to_value(history.snapshot()).unwrap();
        notes[0]["kind"] = "tree".into();
        notes[1]["first_seen_s"] = 9.into();
        notes.as_array_mut().unwrap().push(serde_json::json!({
            "source": "w2", "kind": "checkpoint", "note": "x".repeat(NOTE_BYTES_MAX + 1),
            "first_seen_s": 1, "last_seen_s": 1 }));
        std::fs::write(&path, serde_json::to_vec(&notes).unwrap()).unwrap();
        assert!(History::open(Some(path.clone()))
            .unwrap()
            .snapshot()
            .is_empty());

        // A file that is not a history is an error, not an empty start.
        std::fs::write(&path, b"{not json").unwrap();
        assert!(History::open(Some(path.clone())).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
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
