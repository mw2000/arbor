//! Durable per-log witness state behind [`WitnessStore`].
//!
//! The witness keeps, per log origin, the latest checkpoint it cosigned. The
//! store's one write is an atomic compare-and-swap on the stored tree size,
//! which is what tlog-witness requires to prevent a rollback race between two
//! concurrent `add-checkpoint` requests.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Mutex;

use arbor_core::Hash;
use arbor_tiles::note::NOTE_BYTES_MAX;
use arbor_tiles::{Checkpoint, Note};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::attest::AttestationHead;

/// The latest checkpoint a witness cosigned for one log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogState {
    pub size: u64,
    pub root_hash: Hash,
    /// The cosigned checkpoint note: the log's verified signatures and the
    /// witness's cosignatures. Served to monitors.
    pub note: Vec<u8>,
    /// The attested policy chain reaching `size`, if the growth to it was
    /// attested (or did not grow since). `None` once unproven growth happens.
    pub head: Option<AttestationHead>,
    /// The latest signed attestation note.
    pub attestation: Option<Vec<u8>>,
}

impl LogState {
    /// Rebuild a state from a stored note, checking it parses.
    pub fn from_note(note: Vec<u8>) -> Result<LogState, StoreError> {
        let parsed = Note::parse(&note).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let checkpoint =
            Checkpoint::parse_text(&parsed.text).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        Ok(LogState {
            size: checkpoint.size,
            root_hash: checkpoint.root_hash,
            note,
            head: None,
            attestation: None,
        })
    }

    /// The on-disk record: versioned JSON with the notes as text.
    pub fn to_record(&self) -> Vec<u8> {
        let record = Record {
            version: RECORD_VERSION,
            note: String::from_utf8(self.note.clone()).expect("notes are UTF-8"),
            head: self.head,
            attestation: self
                .attestation
                .as_ref()
                .map(|a| String::from_utf8(a.clone()).expect("notes are UTF-8")),
        };
        serde_json::to_vec(&record).expect("serializable")
    }

    /// Parse an on-disk record, re-deriving size and root from the note.
    pub fn from_record(bytes: &[u8]) -> Result<LogState, StoreError> {
        if bytes.len() > RECORD_BYTES_MAX {
            return Err(StoreError::Corrupt("record too large".into()));
        }
        let record: Record =
            serde_json::from_slice(bytes).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        if record.version != RECORD_VERSION {
            return Err(StoreError::Corrupt(format!(
                "record version {}",
                record.version
            )));
        }
        let mut state = LogState::from_note(record.note.into_bytes())?;
        if record.head.is_some_and(|head| head.since_size > state.size) {
            return Err(StoreError::Corrupt(
                "attestation head beyond the checkpoint".into(),
            ));
        }
        state.head = record.head;
        state.attestation = record.attestation.map(String::into_bytes);
        Ok(state)
    }
}

const RECORD_VERSION: u32 = 1;
/// A checkpoint note, an attestation note, and the head.
const RECORD_BYTES_MAX: usize = 2 * NOTE_BYTES_MAX + 4096;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u32,
    note: String,
    head: Option<AttestationHead>,
    attestation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The stored size is not the one the caller expected.
    #[error("stored size is {size_stored}")]
    Conflict { size_stored: u64 },
    #[error("stored state is corrupt: {0}")]
    Corrupt(String),
    #[error("storage failed: {0}")]
    Io(String),
}

/// Per-log witness state. Implementations must make
/// [`WitnessStore::compare_and_swap`] atomic with respect to every other call.
pub trait WitnessStore: Send + Sync {
    /// The latest cosigned state for `origin`, if any.
    fn load(&self, origin: &str) -> Result<Option<LogState>, StoreError>;

    /// Replace the state for `origin` with `state`, durably, only if the
    /// stored size is `size_expected` (0 when nothing is stored). Otherwise
    /// return [`StoreError::Conflict`] with the stored size.
    fn compare_and_swap(
        &self,
        origin: &str,
        size_expected: u64,
        state: &LogState,
    ) -> Result<(), StoreError>;
}

/// Lowercase hex SHA-256 of the origin, as tlog-witness monitoring paths use.
pub fn origin_hash(origin: &str) -> String {
    Sha256::digest(origin.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// State in memory, for tests and the deterministic simulator.
#[derive(Debug, Default)]
pub struct MemoryStore {
    states: Mutex<BTreeMap<String, LogState>>,
}

impl MemoryStore {
    pub fn new() -> MemoryStore {
        MemoryStore::default()
    }
}

impl WitnessStore for MemoryStore {
    fn load(&self, origin: &str) -> Result<Option<LogState>, StoreError> {
        Ok(self.states.lock().expect("lock").get(origin).cloned())
    }

    fn compare_and_swap(
        &self,
        origin: &str,
        size_expected: u64,
        state: &LogState,
    ) -> Result<(), StoreError> {
        assert!(state.size >= size_expected);
        let mut states = self.states.lock().expect("lock");
        let size_stored = states.get(origin).map_or(0, |s| s.size);
        if size_stored != size_expected {
            return Err(StoreError::Conflict { size_stored });
        }
        states.insert(origin.to_string(), state.clone());
        Ok(())
    }
}

/// State as one file per log under a directory, written by rename so a crash
/// leaves either the old or the new checkpoint. Only one process may use a
/// directory at a time: the compare-and-swap lock is in-process.
#[derive(Debug)]
pub struct DirectoryStore {
    root: PathBuf,
    lock: Mutex<()>,
}

impl DirectoryStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<DirectoryStore, StoreError> {
        let root = root.into();
        std::fs::create_dir_all(&root).map_err(|e| StoreError::Io(e.to_string()))?;
        Ok(DirectoryStore {
            root,
            lock: Mutex::new(()),
        })
    }

    fn path(&self, origin: &str) -> PathBuf {
        self.root
            .join(format!("{}.checkpoint", origin_hash(origin)))
    }

    fn read(&self, origin: &str) -> Result<Option<LogState>, StoreError> {
        let bytes = match std::fs::read(self.path(origin)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(StoreError::Io(e.to_string())),
        };
        Ok(Some(LogState::from_record(&bytes)?))
    }

    fn write(&self, origin: &str, state: &LogState) -> Result<(), StoreError> {
        let io = |e: std::io::Error| StoreError::Io(e.to_string());
        let path = self.path(origin);
        let temporary = path.with_extension("tmp");
        let mut file = std::fs::File::create(&temporary).map_err(io)?;
        file.write_all(&state.to_record()).map_err(io)?;
        file.sync_all().map_err(io)?;
        std::fs::rename(&temporary, &path).map_err(io)?;
        std::fs::File::open(&self.root)
            .and_then(|dir| dir.sync_all())
            .map_err(io)?;
        Ok(())
    }
}

impl WitnessStore for DirectoryStore {
    fn load(&self, origin: &str) -> Result<Option<LogState>, StoreError> {
        let _guard = self.lock.lock().expect("lock");
        self.read(origin)
    }

    fn compare_and_swap(
        &self,
        origin: &str,
        size_expected: u64,
        state: &LogState,
    ) -> Result<(), StoreError> {
        assert!(state.size >= size_expected);
        let _guard = self.lock.lock().expect("lock");
        let size_stored = self.read(origin)?.map_or(0, |s| s.size);
        if size_stored != size_expected {
            return Err(StoreError::Conflict { size_stored });
        }
        self.write(origin, state)
    }
}
