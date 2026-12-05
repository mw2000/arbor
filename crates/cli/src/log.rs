//! The logs `arbor` talks to: a Trillian tree over gRPC or a C2SP tile log
//! (Tessera) over HTTP, behind one small adapter.
//!
//! Locators: `trillian://host:port/<log id>` or `http(s)://host/prefix/`.

use std::path::Path;
use std::time::Duration;

use arbor_core::{CompactRange, Hash};
use arbor_log::{LogBackend, LogWriter, SignedRoot, LEAF_BYTES_MAX, LEAVES_PER_FETCH_MAX};
use arbor_proof_file::Anchor;
use arbor_tiles::{
    CheckpointVerifier, EntryFormat, HttpFetcher, TesseraWriter, TileLog, VerifierKey,
    WitnessPolicy,
};
use arbor_trillian::TrillianBackend;

/// Polls while waiting for the log to sequence entries, 500 ms apart.
const WAIT_POLLS_MAX: u32 = 120;
const WAIT_POLL_INTERVAL_MS: u64 = 500;
/// Most leaves replayed to rebuild a Trillian frontier on first use.
const REPLAY_LEAVES_MAX: u64 = 1 << 20;

/// How to reach and trust a log.
#[derive(clap::Args, Clone, Debug, Default)]
pub struct LogArgs {
    /// The log: `http(s)://...` for a tile log (Tessera, Sunlight, Rekor v2), or
    /// `trillian://host:port/<log id>`.
    #[arg(long)]
    pub log: Option<String>,
    /// The tile log's signing key, as a vkey (`name+id+base64`) or a file holding one.
    #[arg(long = "log-key", value_name = "VKEY")]
    pub log_key: Option<String>,
    /// The checkpoint origin, when it differs from the log key's name.
    #[arg(long)]
    pub origin: Option<String>,
    /// A trusted witness's cosigner vkey (repeatable).
    #[arg(long = "witness", value_name = "VKEY")]
    pub witnesses: Vec<String>,
    /// How many distinct --witness keys must have cosigned a tree head that
    /// contains the audited head (counted across the anchor, the live log, and
    /// every --witness-url).
    #[arg(long, default_value_t = 0)]
    pub quorum: usize,
    /// A witness's monitoring prefix (arbor-witness, such as http://localhost:7380/).
    /// Its latest cosigned checkpoint of this log is fetched and counted (repeatable).
    #[arg(long = "witness-url", value_name = "URL")]
    pub witness_urls: Vec<String>,
    /// Require an arbor-attestation/v1 note, signed by this key, from one of the
    /// --witness-url witnesses, covering the audited chain (repeatable: any key).
    #[arg(long = "require-attestation", value_name = "VKEY")]
    pub attestation_keys: Vec<String>,
}

/// A value given inline or as the path of a file holding it.
pub fn text_or_file(value: &str) -> Result<String, String> {
    let path = Path::new(value);
    if value.len() < 4096 && path.is_file() {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{value}: {e}"))?;
        return Ok(text.trim().to_string());
    }
    Ok(value.trim().to_string())
}

impl LogArgs {
    /// The checkpoint verifier from `--log-key` and the witness policy, if a key was given.
    pub fn checkpoint_verifier(&self) -> Result<Option<CheckpointVerifier>, String> {
        let Some(vkey) = &self.log_key else {
            let witness_options = !self.witnesses.is_empty()
                || self.quorum > 0
                || !self.witness_urls.is_empty()
                || !self.attestation_keys.is_empty();
            if witness_options {
                return Err(
                    "--witness, --quorum, --witness-url, and --require-attestation need --log-key"
                        .into(),
                );
            }
            return Ok(None);
        };
        let key =
            VerifierKey::parse_vkey(&text_or_file(vkey)?).map_err(|e| format!("--log-key: {e}"))?;
        let origin = self.origin.clone().unwrap_or_else(|| key.name.clone());
        let mut witnesses = Vec::with_capacity(self.witnesses.len());
        for witness in &self.witnesses {
            let text = text_or_file(witness)?;
            witnesses.push(VerifierKey::parse_vkey(&text).map_err(|e| format!("--witness: {e}"))?);
        }
        if self.quorum > witnesses.len() {
            return Err(format!(
                "--quorum {} is more than the {} --witness keys",
                self.quorum,
                witnesses.len()
            ));
        }
        if self.witness_urls.len() > crate::witness::WITNESS_URLS_MAX {
            return Err(format!(
                "at most {} --witness-url",
                crate::witness::WITNESS_URLS_MAX
            ));
        }
        if !self.attestation_keys.is_empty() && self.witness_urls.is_empty() {
            return Err(
                "--require-attestation needs a --witness-url to fetch the attestation from".into(),
            );
        }
        // Quorum 0 per note: cosigners on every note are verified and reported,
        // and the quorum is enforced once, over a tree head containing the head.
        let policy = WitnessPolicy::new(witnesses, 0).map_err(|e| e.to_string())?;
        let verifier = CheckpointVerifier::new(&origin, vec![key], policy)
            .map_err(|e| format!("log key and witnesses: {e}"))?;
        Ok(Some(verifier))
    }
}

pub enum Log {
    Trillian {
        backend: TrillianBackend,
        locator: String,
    },
    Tiles {
        log: TileLog<HttpFetcher>,
        writer: TesseraWriter,
        locator: String,
    },
}

impl LogArgs {
    /// The trusted attestation keys from --require-attestation.
    pub fn attestation_verifier_keys(&self) -> Result<Vec<VerifierKey>, String> {
        let mut keys = Vec::with_capacity(self.attestation_keys.len());
        for text in &self.attestation_keys {
            keys.push(
                VerifierKey::parse_vkey(&text_or_file(text)?)
                    .map_err(|e| format!("--require-attestation: {e}"))?,
            );
        }
        Ok(keys)
    }
}

pub fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub async fn open(args: &LogArgs) -> Result<Log, String> {
    let locator = args.log.clone().ok_or("--log is required")?;
    if let Some(rest) = locator.strip_prefix("trillian://") {
        let (host, id) = rest
            .rsplit_once('/')
            .ok_or("Trillian logs look like trillian://host:port/<log id>")?;
        let log_id: i64 = id
            .parse()
            .map_err(|_| format!("bad Trillian log id {id:?}"))?;
        if log_id == 0 {
            return Err("Trillian log ids are nonzero".into());
        }
        let backend = TrillianBackend::connect(&format!("http://{host}"), log_id)
            .await
            .map_err(|e| e.to_string())?;
        return Ok(Log::Trillian { backend, locator });
    }
    if !locator.starts_with("http://") && !locator.starts_with("https://") {
        return Err(format!(
            "unknown log {locator:?}: use http(s)://... or trillian://..."
        ));
    }
    let locator = if locator.ends_with('/') {
        locator
    } else {
        format!("{locator}/")
    };
    let verifier = args
        .checkpoint_verifier()?
        .ok_or("a tile log needs --log-key to verify its checkpoints")?;
    let fetcher = HttpFetcher::new(&locator).map_err(|e| e.to_string())?;
    let log = TileLog::new(fetcher, verifier, EntryFormat::TlogTiles);
    // The CLI is allowed a clock: reject cosignatures from the future.
    log.set_now(now_s());
    let writer = TesseraWriter::new(&locator).map_err(|e| e.to_string())?;
    Ok(Log::Tiles {
        log,
        writer,
        locator,
    })
}

impl Log {
    pub fn locator(&self) -> &str {
        match self {
            Log::Trillian { locator, .. } | Log::Tiles { locator, .. } => locator,
        }
    }

    /// The origin a policy for this log names: the checkpoint origin, or
    /// `trillian/<log id>`.
    pub fn origin(&self) -> String {
        match self {
            Log::Tiles { log, .. } => log.verifier_origin().to_string(),
            Log::Trillian { locator, .. } => {
                arbor_proof_file::trillian_locator_origin(locator).expect("open parsed the locator")
            }
        }
    }

    /// The latest tree head. For tile logs its signature and witness quorum verified.
    pub async fn latest(&self) -> Result<SignedRoot, String> {
        let root = match self {
            Log::Trillian { backend, .. } => backend.latest_root().await,
            Log::Tiles { log, .. } => log.latest_root().await,
        };
        root.map_err(|e| e.to_string())
    }

    pub async fn consistency(&self, size_old: u64, size_new: u64) -> Result<Vec<Hash>, String> {
        assert!(size_old <= size_new);
        if size_old == 0 || size_old == size_new {
            return Ok(Vec::new());
        }
        let proof = match self {
            Log::Trillian { backend, .. } => backend.consistency_proof(size_old, size_new).await,
            Log::Tiles { log, .. } => log.consistency_proof(size_old, size_new).await,
        };
        Ok(proof.map_err(|e| e.to_string())?.hashes)
    }

    /// Leaves `start..end`, read from the log (checked against tiles for tile logs).
    pub async fn read_range(&self, start: u64, end: u64) -> Result<Vec<Vec<u8>>, String> {
        assert!(start <= end);
        let mut leaves = Vec::with_capacity((end - start) as usize);
        // Every call returns at least one leaf, so this ends within the bound.
        for _ in 0..(end - start) {
            let next = start + leaves.len() as u64;
            if next == end {
                break;
            }
            let count = (end - next).min(LEAVES_PER_FETCH_MAX);
            let batch = match self {
                Log::Trillian { backend, .. } => backend.leaves(next, count).await,
                Log::Tiles { log, .. } => log.leaves(next, count).await,
            }
            .map_err(|e| e.to_string())?;
            if batch.is_empty() {
                return Err(format!("the log returned no leaves at index {next}"));
            }
            leaves.extend(batch);
        }
        assert_eq!(leaves.len() as u64, end - start);
        Ok(leaves)
    }

    /// The compact range of the first `size` leaves.
    pub async fn frontier_at(&self, size: u64) -> Result<CompactRange, String> {
        match self {
            Log::Tiles { log, .. } => log.compact_range_at(size).await.map_err(|e| e.to_string()),
            Log::Trillian { .. } => {
                if size > REPLAY_LEAVES_MAX {
                    return Err(format!(
                        "rebuilding a Trillian frontier replays the log; {size} leaves is over \
                         the {REPLAY_LEAVES_MAX} limit"
                    ));
                }
                let mut range = CompactRange::new();
                for leaf in self.read_range(0, size).await? {
                    range.append(&leaf);
                }
                Ok(range)
            }
        }
    }

    /// Submit one leaf, which must land at `index_expected`.
    pub async fn submit(&self, leaf: &[u8], index_expected: u64) -> Result<(), String> {
        if leaf.len() > LEAF_BYTES_MAX {
            return Err(format!(
                "entry is over the {LEAF_BYTES_MAX}-byte leaf limit"
            ));
        }
        match self {
            Log::Tiles { writer, .. } => {
                let index = writer.add(leaf).await.map_err(|e| e.to_string())?;
                if index != index_expected {
                    return Err(format!(
                        "the log put the entry at index {index}, not {index_expected}: \
                         another writer is appending to this log"
                    ));
                }
                Ok(())
            }
            Log::Trillian { backend, .. } => {
                backend
                    .queue_leaves(&[leaf.to_vec()])
                    .await
                    .map_err(|e| e.to_string())?;
                // Queue one at a time so Trillian sequences them in order.
                self.wait_for_size(index_expected + 1).await.map(|_| ())
            }
        }
    }

    /// Poll until the log's tree head covers `size` leaves.
    pub async fn wait_for_size(&self, size: u64) -> Result<SignedRoot, String> {
        for _ in 0..WAIT_POLLS_MAX {
            let root = self.latest().await?;
            if root.tree_size >= size {
                return Ok(root);
            }
            tokio::time::sleep(Duration::from_millis(WAIT_POLL_INTERVAL_MS)).await;
        }
        Err(format!(
            "the log did not reach {size} leaves within {} s",
            u64::from(WAIT_POLLS_MAX) * WAIT_POLL_INTERVAL_MS / 1000
        ))
    }

    /// The anchor for a batch ending at `size_new`: the tree head and a consistency path to it.
    pub async fn anchor(&self, root: &SignedRoot, size_new: u64) -> Result<Anchor, String> {
        let consistency = self.consistency(size_new, root.tree_size).await?;
        Ok(match self {
            Log::Tiles { locator, .. } => Anchor::Checkpoint {
                log: locator.clone(),
                note: String::from_utf8(root.signed_bytes.clone())
                    .map_err(|_| "checkpoint note is not UTF-8")?,
                consistency,
            },
            Log::Trillian { locator, .. } => Anchor::TrillianLogRoot {
                log: locator.clone(),
                log_root: root.signed_bytes.clone(),
                consistency,
            },
        })
    }
}
