//! SQLite implementation of the engine [`Store`]. Each method runs in one transaction.

use std::path::Path;
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

use arbor_metrics::prometheus::HistogramVec;

use arbor_core::{AppendProof, AppendWitness, CommittedEntry, Hash};
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::engine::{
    check_submission, check_sync_commit, lease_expires_ms, Checkpoint, ManifestOpen, PolicyCursor,
    ProofJob, ProofJobState, ProofLease, ProofListing, Store, Submission, SubmissionState,
    SyncCommit, PROOFS_LIST_MAX, SUBMISSIONS_OPEN_MAX, SUBMISSION_LEAVES_MAX,
};
use crate::StoreError;

/// Version of this file's tables. Bump on any table or column change.
pub const STORE_SCHEMA_VERSION: u32 = 2;
/// Version of the stored witness encoding: the append statement version, which changes
/// whenever the witness the guest decodes changes shape.
pub const WITNESS_VERSION: u32 = arbor_core::APPEND_STATEMENT_VERSION;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (
    id              INTEGER PRIMARY KEY CHECK (id = 0),
    schema_version  INTEGER NOT NULL,
    witness_version INTEGER NOT NULL
);
-- The log this store's checkpoint and proofs belong to; bound on first start.
CREATE TABLE IF NOT EXISTS log_binding (
    id          INTEGER PRIMARY KEY CHECK (id = 0),
    identity    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS checkpoint (
    id          INTEGER PRIMARY KEY CHECK (id = 0),
    tree_size   INTEGER NOT NULL,
    root        BLOB NOT NULL,
    frontier    BLOB NOT NULL,
    policy      BLOB
);
CREATE TABLE IF NOT EXISTS proof_jobs (
    id          INTEGER PRIMARY KEY,
    size_old    INTEGER NOT NULL,
    size_new    INTEGER NOT NULL UNIQUE,
    root_old    BLOB NOT NULL,
    root_new    BLOB NOT NULL,
    witness     BLOB NOT NULL,
    state       TEXT NOT NULL,
    error       TEXT,
    -- Schema v2: the prover holding the job while it is pending.
    lease_holder     INTEGER,
    lease_expires_ms INTEGER
);
CREATE INDEX IF NOT EXISTS proof_jobs_state ON proof_jobs(state, id);
CREATE TABLE IF NOT EXISTS proofs (
    size_old    INTEGER NOT NULL,
    size_new    INTEGER NOT NULL,
    root_old    BLOB NOT NULL,
    root_new    BLOB NOT NULL,
    proof       BLOB NOT NULL,
    proof_bytes_len INTEGER NOT NULL,
    PRIMARY KEY (size_old, size_new)
);
CREATE TABLE IF NOT EXISTS submissions (
    idx         INTEGER PRIMARY KEY,
    id          TEXT NOT NULL UNIQUE,
    leaves      BLOB NOT NULL,
    leaf_hashes BLOB NOT NULL,
    log_indexes BLOB NOT NULL,
    created_ms  INTEGER NOT NULL,
    state       BLOB NOT NULL,
    open        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS submissions_open ON submissions(open, idx);
-- Operator-private openings of submitted leaves: entry plus nonce opens the commitment.
CREATE TABLE IF NOT EXISTS submission_entries (
    submission_idx  INTEGER NOT NULL,
    ordinal         INTEGER NOT NULL,
    nonce           BLOB NOT NULL,
    entry           BLOB NOT NULL,
    commitment      BLOB NOT NULL,
    PRIMARY KEY (submission_idx, ordinal)
);
";

/// SQLite-backed engine store (WAL mode, synchronous commits).
pub struct SqliteStore {
    conn: Mutex<Connection>,
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let conn = Connection::open(path.as_ref())?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        Self::with_connection(conn)
    }

    pub fn in_memory() -> Result<Self, StoreError> {
        Self::with_connection(Connection::open_in_memory()?)
    }

    fn with_connection(mut conn: Connection) -> Result<Self, StoreError> {
        let transaction = conn.transaction()?;
        let legacy = transaction
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE name = 'proof_jobs'",
                [],
                |_| Ok(()),
            )
            .optional()?
            .is_some()
            && transaction
                .query_row(
                    "SELECT 1 FROM sqlite_master WHERE name = 'meta'",
                    [],
                    |_| Ok(()),
                )
                .optional()?
                .is_none();
        if legacy {
            return Err(StoreError::Schema(format!(
                "store written by an unversioned binary (schema v0), this binary expects \
                 schema v{STORE_SCHEMA_VERSION}; start from a new store"
            )));
        }
        transaction.execute_batch(SCHEMA)?;
        check_versions(&transaction)?;
        transaction.commit()?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// The identity of the log this store is bound to, or `None` for a fresh store.
    pub fn bound_log(&self) -> Result<Option<String>, StoreError> {
        self.read("bound_log", |conn| {
            Ok(conn
                .query_row("SELECT identity FROM log_binding WHERE id = 0", [], |row| {
                    row.get(0)
                })
                .optional()?)
        })
    }

    /// Bind this store to the log named `identity` (such as `trillian:<tree id>` or
    /// `tlog-tiles:<verifier key>`), or check that it is already bound to it. A store's
    /// checkpoint and proofs describe one log; syncing them against another would stall or
    /// mislead, so a mismatch is refused with both identities named.
    pub fn bind_log(&self, identity: &str) -> Result<(), StoreError> {
        assert!(!identity.is_empty());
        self.write("bind_log", |tx| {
            let bound: Option<String> = tx
                .query_row("SELECT identity FROM log_binding WHERE id = 0", [], |row| {
                    row.get(0)
                })
                .optional()?;
            match bound {
                Some(bound) if bound == identity => Ok(()),
                Some(bound) => Err(StoreError::Schema(format!(
                    "store belongs to log {bound}, but this service is configured for log \
                     {identity}; use that log's store, or a new --store-path for this log"
                ))),
                None => {
                    tx.execute(
                        "INSERT INTO log_binding (id, identity) VALUES (0, ?1)",
                        params![identity],
                    )?;
                    Ok(())
                }
            }
        })
    }

    fn write<T>(
        &self,
        operation: &'static str,
        body: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        timed(operation, || {
            let mut conn = self.conn.lock().expect("store lock");
            let transaction = conn.transaction()?;
            let result = body(&transaction)?;
            transaction.commit()?;
            Ok(result)
        })
    }

    fn read<T>(
        &self,
        operation: &'static str,
        body: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        timed(operation, || {
            let conn = self.conn.lock().expect("store lock");
            body(&conn)
        })
    }
}

/// Latency of store operations, by operation and result.
pub static STORE_SECONDS: LazyLock<HistogramVec> = LazyLock::new(|| {
    arbor_metrics::histogram_vec(
        "store_seconds",
        "Engine store operation latency, by operation and result",
        &[0.0001, 0.0005, 0.001, 0.005, 0.025, 0.1, 0.5, 2.5],
        &["operation", "result"],
    )
});

/// Run one store operation in a span, timed in `store_seconds`.
fn timed<T>(
    operation: &'static str,
    body: impl FnOnce() -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    let _span = tracing::debug_span!("store", operation).entered();
    let started = Instant::now();
    let result = body();
    let outcome = if result.is_ok() { "ok" } else { "error" };
    STORE_SECONDS
        .with_label_values(&[operation, outcome])
        .observe(started.elapsed().as_secs_f64());
    result
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, StoreError> {
    serde_json::to_vec(value).map_err(|error| StoreError::Serialization(error.to_string()))
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, StoreError> {
    serde_json::from_slice(bytes).map_err(|error| StoreError::Serialization(error.to_string()))
}

fn hash_column(row: &Row<'_>, index: usize) -> rusqlite::Result<Hash> {
    let bytes: Vec<u8> = row.get(index)?;
    bytes.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Blob,
            "hash is not 32 bytes".into(),
        )
    })
}

fn u64_column(row: &Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    Ok(value as u64)
}

fn job_state_str(state: ProofJobState) -> &'static str {
    match state {
        ProofJobState::Pending => "pending",
        ProofJobState::Completed => "completed",
        ProofJobState::Failed => "failed",
    }
}

fn job_state_parse(text: &str) -> Result<ProofJobState, StoreError> {
    match text {
        "pending" => Ok(ProofJobState::Pending),
        "completed" => Ok(ProofJobState::Completed),
        "failed" => Ok(ProofJobState::Failed),
        _ => Err(StoreError::Serialization(format!("job state {text}"))),
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PolicyCursorRecord {
    state: Vec<u8>,
    salt: Hash,
    commitment: Hash,
    /// Absent in stores written before it existed.
    #[serde(default)]
    manifest_open: Option<ManifestOpen>,
}

#[derive(serde::Serialize, serde::Deserialize)]
enum SubmissionStateRecord {
    Pending,
    Completed {
        proof_size_old: u64,
        proof_size_new: u64,
    },
    Failed {
        error: String,
    },
}

impl From<&SubmissionState> for SubmissionStateRecord {
    fn from(state: &SubmissionState) -> Self {
        match state {
            SubmissionState::Pending => SubmissionStateRecord::Pending,
            SubmissionState::Completed {
                proof_size_old,
                proof_size_new,
            } => SubmissionStateRecord::Completed {
                proof_size_old: *proof_size_old,
                proof_size_new: *proof_size_new,
            },
            SubmissionState::Failed { error } => SubmissionStateRecord::Failed {
                error: error.clone(),
            },
        }
    }
}

impl From<SubmissionStateRecord> for SubmissionState {
    fn from(record: SubmissionStateRecord) -> Self {
        match record {
            SubmissionStateRecord::Pending => SubmissionState::Pending,
            SubmissionStateRecord::Completed {
                proof_size_old,
                proof_size_new,
            } => SubmissionState::Completed {
                proof_size_old,
                proof_size_new,
            },
            SubmissionStateRecord::Failed { error } => SubmissionState::Failed { error },
        }
    }
}

/// Record this binary's versions in a new store, or check an existing store's. A witness
/// version change migrates the store when no job is pending (stored witnesses of finished jobs
/// are never proven again) and refuses it otherwise, so an old witness never reaches the prover.
fn check_versions(tx: &Transaction<'_>) -> Result<(), StoreError> {
    let stored: Option<(u32, u32)> = tx
        .query_row(
            "SELECT schema_version, witness_version FROM meta WHERE id = 0",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((mut schema_version, witness_version)) = stored else {
        tx.execute(
            "INSERT INTO meta (id, schema_version, witness_version) VALUES (0, ?1, ?2)",
            params![STORE_SCHEMA_VERSION, WITNESS_VERSION],
        )?;
        return Ok(());
    };
    if schema_version == 1 {
        // v2 adds proof job leases; existing jobs start unleased.
        tx.execute_batch(
            "ALTER TABLE proof_jobs ADD COLUMN lease_holder INTEGER;
             ALTER TABLE proof_jobs ADD COLUMN lease_expires_ms INTEGER;
             UPDATE meta SET schema_version = 2 WHERE id = 0;",
        )?;
        schema_version = 2;
    }
    if schema_version != STORE_SCHEMA_VERSION {
        return Err(StoreError::Schema(format!(
            "store written by schema v{schema_version}, this binary expects \
             v{STORE_SCHEMA_VERSION}"
        )));
    }
    if witness_version == WITNESS_VERSION {
        return Ok(());
    }
    let pending: u64 = tx.query_row(
        "SELECT COUNT(*) FROM proof_jobs WHERE state = ?1",
        params![job_state_str(ProofJobState::Pending)],
        |row| row.get(0),
    )?;
    if pending > 0 {
        return Err(StoreError::Schema(format!(
            "store holds {pending} pending proof jobs with witnesses written by v{witness_version}, \
             this binary expects v{WITNESS_VERSION}; finish them with the old binary first"
        )));
    }
    tx.execute(
        "UPDATE meta SET witness_version = ?1 WHERE id = 0",
        params![WITNESS_VERSION],
    )?;
    Ok(())
}

fn read_checkpoint(conn: &Connection) -> Result<Option<Checkpoint>, StoreError> {
    let row = conn
        .query_row(
            "SELECT tree_size, root, frontier, policy FROM checkpoint WHERE id = 0",
            [],
            |row| {
                Ok((
                    u64_column(row, 0)?,
                    hash_column(row, 1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((tree_size, root, frontier, policy)) = row else {
        return Ok(None);
    };
    let policy = match policy {
        Some(bytes) => {
            let record: PolicyCursorRecord = decode(&bytes)?;
            Some(PolicyCursor {
                state: record.state,
                salt: record.salt,
                commitment: record.commitment,
                manifest_open: record.manifest_open,
            })
        }
        None => None,
    };
    Ok(Some(Checkpoint {
        tree_size,
        root,
        frontier: decode(&frontier)?,
        policy,
    }))
}

const JOB_COLUMNS: &str =
    "id, size_old, size_new, root_old, root_new, witness, state, error, lease_holder, lease_expires_ms";

fn read_job(row: &Row<'_>) -> rusqlite::Result<(ProofJob, Vec<u8>, String)> {
    let job = ProofJob {
        id: u64_column(row, 0)?,
        size_old: u64_column(row, 1)?,
        size_new: u64_column(row, 2)?,
        root_old: hash_column(row, 3)?,
        root_new: hash_column(row, 4)?,
        witness: AppendWitness {
            frontier_old: Vec::new(),
            tree_size_old: 0,
            entries_new: arbor_core::EntriesNew::Plain(Vec::new()),
            policy: None,
        },
        state: ProofJobState::Pending,
        error: row.get(7)?,
        lease: match (row.get::<_, Option<i64>>(8)?, row.get::<_, Option<i64>>(9)?) {
            (Some(holder), Some(expires_ms)) => Some(ProofLease {
                holder: holder as u64,
                expires_ms: expires_ms as u64,
            }),
            _ => None,
        },
    };
    Ok((job, row.get(5)?, row.get(6)?))
}

fn finish_job(parts: (ProofJob, Vec<u8>, String)) -> Result<ProofJob, StoreError> {
    let (mut job, witness, state) = parts;
    job.witness = decode(&witness)?;
    job.state = job_state_parse(&state)?;
    Ok(job)
}

fn query_job(
    conn: &Connection,
    sql_where: &str,
    value: i64,
) -> Result<Option<ProofJob>, StoreError> {
    let sql = format!("SELECT {JOB_COLUMNS} FROM proof_jobs WHERE {sql_where} LIMIT 1");
    let parts = conn.query_row(&sql, [value], read_job).optional()?;
    parts.map(finish_job).transpose()
}

const SUBMISSION_COLUMNS: &str = "idx, id, leaves, leaf_hashes, log_indexes, created_ms, state";

fn read_submission(row: &Row<'_>) -> rusqlite::Result<[Vec<u8>; 4]> {
    Ok([row.get(2)?, row.get(3)?, row.get(4)?, row.get(6)?])
}

fn query_submissions(
    conn: &Connection,
    sql_where: &str,
    value: &dyn rusqlite::ToSql,
    limit: usize,
) -> Result<Vec<Submission>, StoreError> {
    let sql = format!(
        "SELECT {SUBMISSION_COLUMNS} FROM submissions WHERE {sql_where} ORDER BY idx LIMIT {limit}"
    );
    let mut statement = conn.prepare(&sql)?;
    let rows = statement.query_map([value], |row| {
        Ok((
            u64_column(row, 0)?,
            row.get::<_, String>(1)?,
            u64_column(row, 5)?,
            read_submission(row)?,
        ))
    })?;
    let mut submissions = Vec::new();
    for row in rows {
        let (index, id, created_ms, [leaves, leaf_hashes, log_indexes, state]) = row?;
        let state: SubmissionStateRecord = decode(&state)?;
        submissions.push(Submission {
            index,
            id,
            leaves: decode(&leaves)?,
            leaf_hashes: decode(&leaf_hashes)?,
            log_indexes: decode(&log_indexes)?,
            created_ms,
            state: state.into(),
        });
    }
    assert!(submissions.len() <= limit);
    Ok(submissions)
}

impl Store for SqliteStore {
    fn checkpoint(&self) -> Result<Option<Checkpoint>, StoreError> {
        self.read("checkpoint", read_checkpoint)
    }

    fn commit_sync(&self, commit: &SyncCommit) -> Result<(), StoreError> {
        self.write("commit_sync", |tx| {
            let stored = read_checkpoint(tx)?.unwrap_or_else(Checkpoint::empty);
            check_sync_commit(&stored, commit)?;
            for leaf_match in &commit.leaf_matches {
                let index = leaf_match.submission_index as i64;
                let bytes: Vec<u8> = tx.query_row(
                    "SELECT log_indexes FROM submissions WHERE idx = ?1",
                    [index],
                    |row| row.get(0),
                )?;
                let mut log_indexes: Vec<Option<u64>> = decode(&bytes)?;
                let slot = &mut log_indexes[leaf_match.ordinal as usize];
                assert!(slot.is_none(), "a submitted leaf matches once");
                *slot = Some(leaf_match.log_index);
                tx.execute(
                    "UPDATE submissions SET log_indexes = ?1 WHERE idx = ?2",
                    params![encode(&log_indexes)?, index],
                )?;
            }
            let checkpoint = &commit.checkpoint;
            let policy = match &checkpoint.policy {
                Some(cursor) => Some(encode(&PolicyCursorRecord {
                    state: cursor.state.clone(),
                    salt: cursor.salt,
                    commitment: cursor.commitment,
                    manifest_open: cursor.manifest_open,
                })?),
                None => None,
            };
            tx.execute(
                "INSERT OR REPLACE INTO checkpoint (id, tree_size, root, frontier, policy)
                 VALUES (0, ?1, ?2, ?3, ?4)",
                params![
                    checkpoint.tree_size as i64,
                    checkpoint.root.as_slice(),
                    encode(&checkpoint.frontier)?,
                    policy
                ],
            )?;
            let job = &commit.proof_job;
            tx.execute(
                "INSERT INTO proof_jobs
                    (id, size_old, size_new, root_old, root_new, witness, state, error)
                 VALUES ((SELECT COUNT(*) FROM proof_jobs), ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    job.size_old as i64,
                    job.size_new as i64,
                    job.root_old.as_slice(),
                    job.root_new.as_slice(),
                    encode(&job.witness)?,
                    job_state_str(job.state),
                    job.error
                ],
            )?;
            Ok(())
        })
    }

    fn proof_job_lease(
        &self,
        holder: u64,
        now_ms: u64,
        lease_ms: u64,
    ) -> Result<Option<ProofJob>, StoreError> {
        let expires_ms = lease_expires_ms(now_ms, lease_ms);
        self.write("proof_job_lease", |tx| {
            // The same condition as `ProofJob::leasable`.
            let sql = format!(
                "SELECT {JOB_COLUMNS} FROM proof_jobs WHERE state = 'pending'
                 AND (lease_holder IS NULL OR lease_holder = ?1 OR lease_expires_ms <= ?2)
                 ORDER BY id LIMIT 1"
            );
            let parts = tx
                .query_row(&sql, params![holder as i64, now_ms as i64], read_job)
                .optional()?;
            let Some(mut job) = parts.map(finish_job).transpose()? else {
                return Ok(None);
            };
            assert!(job.leasable(holder, now_ms));
            tx.execute(
                "UPDATE proof_jobs SET lease_holder = ?1, lease_expires_ms = ?2 WHERE id = ?3",
                params![holder as i64, expires_ms as i64, job.id as i64],
            )?;
            job.lease = Some(ProofLease { holder, expires_ms });
            assert!(job.leased_by(holder, now_ms));
            Ok(Some(job))
        })
    }

    fn proof_queue_leaves(&self) -> Result<u64, StoreError> {
        self.read("proof_queue_leaves", |conn| {
            let leaves: i64 = conn.query_row(
                "SELECT COALESCE(SUM(size_new - size_old), 0) FROM proof_jobs
                 WHERE state = 'pending'",
                [],
                |row| row.get(0),
            )?;
            Ok(leaves as u64)
        })
    }

    fn proof_job_covering(&self, log_index: u64) -> Result<Option<ProofJob>, StoreError> {
        self.read("proof_job_covering", |conn| {
            query_job(conn, "size_old <= ?1 AND ?1 < size_new", log_index as i64)
        })
    }

    fn proof_job_complete(&self, id: u64, proof: &AppendProof) -> Result<bool, StoreError> {
        self.write("proof_job_complete", |tx| {
            let job = query_job(tx, "id = ?1", id as i64)?
                .ok_or_else(|| StoreError::JobNotFound(id.to_string()))?;
            if job.state != ProofJobState::Pending {
                return Ok(false);
            }
            assert_eq!(proof.statement.tree_size_old, job.size_old);
            assert_eq!(proof.statement.tree_size_new, job.size_new);
            tx.execute(
                "INSERT OR REPLACE INTO proofs
                    (size_old, size_new, root_old, root_new, proof, proof_bytes_len)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    job.size_old as i64,
                    job.size_new as i64,
                    proof.statement.root_old.as_slice(),
                    proof.statement.root_new.as_slice(),
                    encode(proof)?,
                    proof.proof_bytes.len() as i64
                ],
            )?;
            tx.execute(
                "UPDATE proof_jobs SET state = ?1 WHERE id = ?2",
                params![job_state_str(ProofJobState::Completed), id as i64],
            )?;
            Ok(true)
        })
    }

    fn proof_job_fail(
        &self,
        id: u64,
        holder: u64,
        now_ms: u64,
        error: &str,
    ) -> Result<bool, StoreError> {
        self.write("proof_job_fail", |tx| {
            // The same condition as `ProofJob::leased_by`.
            let updated = tx.execute(
                "UPDATE proof_jobs SET state = 'failed', error = ?1
                 WHERE id = ?2 AND state = 'pending' AND lease_holder = ?3
                 AND lease_expires_ms > ?4",
                params![error, id as i64, holder as i64, now_ms as i64],
            )?;
            assert!(updated <= 1);
            Ok(updated == 1)
        })
    }

    fn submission_create(
        &self,
        submission: &Submission,
        entries: &[CommittedEntry],
    ) -> Result<(), StoreError> {
        check_submission(submission, entries);
        self.write("submission_create", |tx| {
            let exists: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM submissions WHERE id = ?1)",
                [&submission.id],
                |row| row.get(0),
            )?;
            if exists {
                return Err(StoreError::Conflict(format!(
                    "job {} exists",
                    submission.id
                )));
            }
            let open: i64 = tx.query_row(
                "SELECT COUNT(*) FROM submissions WHERE open = 1",
                [],
                |row| row.get(0),
            )?;
            if open as usize >= SUBMISSIONS_OPEN_MAX {
                return Err(StoreError::Conflict("too many open jobs".into()));
            }
            let log_indexes: Vec<Option<u64>> = vec![None; submission.leaves.len()];
            tx.execute(
                "INSERT INTO submissions
                    (idx, id, leaves, leaf_hashes, log_indexes, created_ms, state, open)
                 VALUES ((SELECT COUNT(*) FROM submissions), ?1, ?2, ?3, ?4, ?5, ?6, 1)",
                params![
                    submission.id,
                    encode(&submission.leaves)?,
                    encode(&submission.leaf_hashes)?,
                    encode(&log_indexes)?,
                    submission.created_ms as i64,
                    encode(&SubmissionStateRecord::Pending)?
                ],
            )?;
            let index: i64 = tx.query_row("SELECT idx FROM submissions WHERE id = ?1", [&submission.id], |row| row.get(0))?;
            for (ordinal, entry) in entries.iter().enumerate() {
                tx.execute(
                    "INSERT INTO submission_entries (submission_idx, ordinal, nonce, entry, commitment)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        index,
                        ordinal as i64,
                        entry.nonce.as_slice(),
                        entry.entry,
                        entry.leaf().as_slice()
                    ],
                )?;
            }
            Ok(())
        })
    }

    fn submission_entries(&self, submission_index: u64) -> Result<Vec<CommittedEntry>, StoreError> {
        self.read("submission_entries", |conn| {
            let sql = format!(
                "SELECT nonce, entry FROM submission_entries WHERE submission_idx = ?1
                 ORDER BY ordinal LIMIT {SUBMISSION_LEAVES_MAX}"
            );
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([submission_index as i64], |row| {
                Ok(CommittedEntry {
                    nonce: hash_column(row, 0)?,
                    entry: row.get(1)?,
                })
            })?;
            let entries = rows.collect::<Result<Vec<_>, _>>()?;
            if entries.is_empty() {
                return Err(StoreError::JobNotFound(submission_index.to_string()));
            }
            Ok(entries)
        })
    }

    fn submissions_open(&self) -> Result<Vec<Submission>, StoreError> {
        self.read("submissions_open", |conn| {
            query_submissions(conn, "open = ?1", &1i64, SUBMISSIONS_OPEN_MAX)
        })
    }

    fn submission(&self, id: &str) -> Result<Option<Submission>, StoreError> {
        let id = id.to_string();
        self.read("submission", |conn| {
            Ok(query_submissions(conn, "id = ?1", &id, 1)?.pop())
        })
    }

    fn submission_settle(&self, id: &str, settled: &SubmissionState) -> Result<(), StoreError> {
        assert!(settled.is_terminal());
        self.write("submission_settle", |tx| {
            let updated = tx.execute(
                "UPDATE submissions SET state = ?1, open = 0 WHERE id = ?2 AND open = 1",
                params![encode(&SubmissionStateRecord::from(settled))?, id],
            )?;
            if updated == 0 {
                let exists: bool = tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM submissions WHERE id = ?1)",
                    [id],
                    |row| row.get(0),
                )?;
                if !exists {
                    return Err(StoreError::JobNotFound(id.to_string()));
                }
            }
            Ok(())
        })
    }

    fn proof(&self, size_old: u64, size_new: u64) -> Result<Option<AppendProof>, StoreError> {
        self.read("proof", |conn| {
            let bytes: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT proof FROM proofs WHERE size_old = ?1 AND size_new = ?2",
                    params![size_old as i64, size_new as i64],
                    |row| row.get(0),
                )
                .optional()?;
            bytes.map(|bytes| decode(&bytes)).transpose()
        })
    }

    fn proofs(&self) -> Result<Vec<ProofListing>, StoreError> {
        self.read("proofs", |conn| {
            let sql = format!(
                "SELECT size_old, size_new, root_old, root_new, proof_bytes_len FROM proofs
                 ORDER BY size_new, size_old LIMIT {PROOFS_LIST_MAX}"
            );
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map([], |row| {
                Ok(ProofListing {
                    size_old: u64_column(row, 0)?,
                    size_new: u64_column(row, 1)?,
                    root_old: hash_column(row, 2)?,
                    root_new: hash_column(row, 3)?,
                    proof_bytes_len: u64_column(row, 4)? as usize,
                })
            })?;
            let listings = rows.collect::<Result<Vec<_>, _>>()?;
            assert!(listings.len() <= PROOFS_LIST_MAX);
            Ok(listings)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(path: &Path) -> Result<SqliteStore, String> {
        SqliteStore::open(path)
            .map(|_| ())
            .map_err(|e| e.to_string())?;
        SqliteStore::open(path).map_err(|e| e.to_string())
    }

    fn sql(path: &Path, statements: &str) {
        Connection::open(path)
            .unwrap()
            .execute_batch(statements)
            .unwrap();
    }

    #[test]
    fn upgrades_refuse_old_stores_before_any_witness_reaches_the_prover() {
        let directory = tempfile::tempdir().unwrap();

        // A store from before versioning: its witnesses are an unknown shape.
        let legacy = directory.path().join("legacy.db");
        sql(&legacy, "CREATE TABLE proof_jobs (id INTEGER PRIMARY KEY);");
        let error = open(&legacy).err().unwrap();
        assert!(error.contains("schema v0"), "{error}");

        // Another table schema.
        let schema = directory.path().join("schema.db");
        open(&schema).unwrap();
        sql(&schema, "UPDATE meta SET schema_version = 99;");
        let error = open(&schema).err().unwrap();
        assert!(
            error.contains("store written by schema v99, this binary expects v2"),
            "{error}"
        );

        // An older witness encoding with a pending job: refused, the job untouched.
        let pending = directory.path().join("pending.db");
        open(&pending).unwrap();
        let old = WITNESS_VERSION - 1;
        sql(
            &pending,
            &format!(
                "UPDATE meta SET witness_version = {old};
                 INSERT INTO proof_jobs VALUES (0, 0, 1, x'00', x'00', x'7b7d', 'pending', NULL, NULL, NULL);"
            ),
        );
        let error = open(&pending).err().unwrap();
        assert!(error.contains("1 pending proof jobs"), "{error}");
        assert!(error.contains(&format!("written by v{old}")), "{error}");

        // A v1 store (before proof job leases) migrates; its jobs start unleased.
        let v1 = directory.path().join("v1.db");
        open(&v1).unwrap();
        sql(
            &v1,
            "INSERT INTO proof_jobs (id, size_old, size_new, root_old, root_new, witness, state)
                 VALUES (0, 0, 1, x'00', x'00', x'7b7d', 'completed');
             ALTER TABLE proof_jobs DROP COLUMN lease_holder;
             ALTER TABLE proof_jobs DROP COLUMN lease_expires_ms;
             UPDATE meta SET schema_version = 1;",
        );
        open(&v1).unwrap();
        let (version, unleased): (u32, u32) = Connection::open(&v1)
            .unwrap()
            .query_row(
                "SELECT (SELECT schema_version FROM meta),
                        (SELECT COUNT(*) FROM proof_jobs WHERE lease_holder IS NULL)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((version, unleased), (2, 1));

        // A store is bound to one log.
        let bound = SqliteStore::open(schema.with_extension("bound")).unwrap();
        bound.bind_log("trillian:1").unwrap();
        bound.bind_log("trillian:1").unwrap();
        assert_eq!(bound.bound_log().unwrap().as_deref(), Some("trillian:1"));
        let error = bound.bind_log("trillian:2").unwrap_err().to_string();
        assert!(error.contains("store belongs to log trillian:1"), "{error}");

        // Once nothing is pending, the store migrates to this binary's witness version.
        sql(&pending, "UPDATE proof_jobs SET state = 'completed';");
        open(&pending).unwrap();
        let version: u32 = Connection::open(&pending)
            .unwrap()
            .query_row("SELECT witness_version FROM meta", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, WITNESS_VERSION);
    }
}
