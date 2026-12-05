//! An in-memory tile log for tests and the deterministic simulator.
//!
//! [`MemoryLog`] appends entries, then [`MemoryLog::publish`] writes the
//! checkpoint, hash tiles, and entry bundles for the current size into a
//! [`MemoryFetcher`], exactly as a Tessera log lays them out. Keys come from
//! fixed seeds, so everything is deterministic.

use std::sync::Arc;

use arbor_core::{hash_node, hash_rfc6962_leaf, Hash};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};

use crate::checkpoint::{cosignature_message, Checkpoint};
use crate::fetch::MemoryFetcher;
use crate::note::VerifierKey;
use crate::tile::{BundleId, EntryFormat, TileId, TILE_LEVEL_MAX, TILE_WIDTH};

/// Most entries a memory log holds.
pub const MEMORY_LOG_ENTRIES_MAX: u64 = 1 << 20;

/// A deterministic Ed25519 key from a one-byte seed.
pub fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

/// A log identity: origin, key name, and signing key.
pub struct TestLog {
    pub origin: String,
    pub name: String,
    pub signer: SigningKey,
}

impl TestLog {
    pub fn new(origin: &str) -> TestLog {
        TestLog {
            origin: origin.to_string(),
            name: origin.to_string(),
            signer: signing_key(1),
        }
    }

    pub fn key(&self) -> VerifierKey {
        VerifierKey::ed25519(&self.name, self.signer.verifying_key().to_bytes()).expect("valid")
    }
}

/// A checkpoint note signed with an Ed25519 log key (type 0x01).
pub fn sign_checkpoint(checkpoint: &Checkpoint, name: &str, signer: &SigningKey) -> Vec<u8> {
    let text = checkpoint.to_text();
    let key = VerifierKey::ed25519(name, signer.verifying_key().to_bytes()).expect("valid name");
    let mut body = key.key_id.to_be_bytes().to_vec();
    body.extend_from_slice(&signer.sign(text.as_bytes()).to_bytes());
    format!("{text}\n\u{2014} {name} {}\n", BASE64.encode(body)).into_bytes()
}

/// Append an Ed25519 witness cosignature (type 0x04) to a signed checkpoint.
pub fn cosign(note: &[u8], name: &str, signer: &SigningKey, timestamp: u64) -> Vec<u8> {
    let note = std::str::from_utf8(note).expect("UTF-8 note");
    let split = note.rfind("\n\n").expect("signed note");
    let text = &note[..split + 1];
    let key = VerifierKey::cosignature_ed25519(name, signer.verifying_key().to_bytes())
        .expect("valid name");
    let signature = signer.sign(cosignature_message(timestamp, text).as_bytes());
    let mut body = key.key_id.to_be_bytes().to_vec();
    body.extend_from_slice(&timestamp.to_be_bytes());
    body.extend_from_slice(&signature.to_bytes());
    format!("{note}\u{2014} {name} {}\n", BASE64.encode(body)).into_bytes()
}

/// A tlog-tiles log held in memory and served through a shared [`MemoryFetcher`].
pub struct MemoryLog {
    pub log: TestLog,
    pub fetcher: Arc<MemoryFetcher>,
    entries: Vec<Vec<u8>>,
    leaf_hashes: Vec<Hash>,
}

impl MemoryLog {
    pub fn new(origin: &str) -> MemoryLog {
        MemoryLog {
            log: TestLog::new(origin),
            fetcher: Arc::new(MemoryFetcher::new()),
            entries: Vec::new(),
            leaf_hashes: Vec::new(),
        }
    }

    /// Every entry appended, in log order.
    pub fn entries(&self) -> &[Vec<u8>] {
        &self.entries
    }

    pub fn size(&self) -> u64 {
        self.entries.len() as u64
    }

    /// Sequence an entry. It is not visible until [`MemoryLog::publish`].
    pub fn append(&mut self, entry: &[u8]) -> u64 {
        assert!(entry.len() <= usize::from(u16::MAX));
        assert!(self.size() < MEMORY_LOG_ENTRIES_MAX);
        self.entries.push(entry.to_vec());
        self.leaf_hashes.push(hash_rfc6962_leaf(entry));
        self.size() - 1
    }

    /// The checkpoint for the current size, unsigned.
    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            origin: self.log.origin.clone(),
            size: self.size(),
            root_hash: root(&self.leaf_hashes),
            extensions: vec![],
        }
    }

    /// Write tiles, bundles, and a signed checkpoint for the current size.
    /// Partial tiles of earlier sizes stay, as a real log may keep them.
    /// Returns the signed checkpoint note.
    pub fn publish(&self) -> Vec<u8> {
        let size = self.size();
        let mut level_hashes = self.leaf_hashes.clone();
        for level in 0..=TILE_LEVEL_MAX {
            if level_hashes.is_empty() {
                break;
            }
            let mut next = Vec::with_capacity(level_hashes.len() / TILE_WIDTH as usize);
            for (index, chunk) in level_hashes.chunks(TILE_WIDTH as usize).enumerate() {
                let id = TileId {
                    level,
                    index: index as u64,
                    width: chunk.len() as u16,
                };
                self.fetcher.insert(&id.path(), chunk.concat());
                if id.is_full() {
                    next.push(root(chunk));
                }
            }
            level_hashes = next;
        }
        for (index, chunk) in self.entries.chunks(TILE_WIDTH as usize).enumerate() {
            let id = BundleId::for_tree_size(index as u64, size).expect("bundle exists");
            let mut bundle = Vec::new();
            for entry in chunk {
                bundle.extend_from_slice(&(entry.len() as u16).to_be_bytes());
                bundle.extend_from_slice(entry);
            }
            self.fetcher
                .insert(&id.path(EntryFormat::TlogTiles), bundle);
        }
        let note = sign_checkpoint(&self.checkpoint(), &self.log.name, &self.log.signer);
        self.fetcher.insert("checkpoint", note.clone());
        note
    }
}

/// RFC 6962 root of a list of leaf hashes (iterative, for any count).
pub fn root(leaf_hashes: &[Hash]) -> Hash {
    if leaf_hashes.is_empty() {
        return arbor_core::empty_tree_root();
    }
    let mut layer = leaf_hashes.to_vec();
    // Pair from the left; an odd last node is promoted, which yields the RFC
    // 6962 split at the largest power of two below the size.
    for _ in 0..64 {
        if layer.len() == 1 {
            break;
        }
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            next.push(if pair.len() == 2 {
                hash_node(&pair[0], &pair[1])
            } else {
                pair[0]
            });
        }
        layer = next;
    }
    assert_eq!(layer.len(), 1);
    layer[0]
}
