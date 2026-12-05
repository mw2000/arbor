//! Append proof format v4: a public statement, a private witness, and the
//! proof bundle a verifier receives.
//!
//! The guest program reads an [`AppendWitness`] as a Jolt private input and
//! commits only to an [`AppendStatement`]. An auditor verifies that the log
//! grew from `(root_old, tree_size_old)` to `(root_new, tree_size_new)`
//! without seeing the old frontier or any new entry.
//!
//! In [`LeafMode::Committed`], the default, the log stores only
//! [`commit_entry`] commitments, so readers of the log (anyone, for a tile
//! log) learn nothing about entries either. [`LeafMode::Plain`] is an
//! explicit opt-in for logs whose leaves are already public, such as a
//! third-party Certificate Transparency log.

use alloc::vec::Vec;
use core::fmt;
use serde::{Deserialize, Serialize};

use crate::commitment::{commit_entry, Nonce};
use crate::compact_merkle::CompactRange;
use crate::Hash;

/// Version of the public statement and proof format. Version 1 shipped the
/// frontier and every new leaf in plain text; version 2 hid both from the
/// verifier; version 3 adds [`LeafMode`] so the log itself stores only
/// commitments; version 4 adds [`PolicyStatement::entries_pending`] for
/// signed batch manifests; version 5 adds `manifest_count`; version 6 adds
/// the policy transition fields; version 7 switches committed leaves to
/// leaf v2 (BLAKE3 keyed, see [`commit_entry`]), so a version-6 statement's
/// leaves are leaf v1 and are never checked against the v2 formula; version 8
/// adds [`PolicyStatement::transition_count`].
pub const APPEND_STATEMENT_VERSION: u32 = 8;

/// What the log's leaves are. Public: auditors and receipt holders need it to
/// interpret the tree.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LeafMode {
    /// Each leaf is `commit_entry(nonce, entry)`; entries and nonces stay
    /// with the operator and the entry's owner.
    Committed,
    /// Each leaf is the entry itself, readable by anyone who reads the log.
    Plain,
}

/// One new entry and the nonce that hides it in the log. Private.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommittedEntry {
    pub nonce: Nonce,
    #[serde(with = "serde_bytes")]
    pub entry: Vec<u8>,
}

impl CommittedEntry {
    /// The 32-byte leaf the log stores for this entry.
    pub fn leaf(&self) -> Hash {
        commit_entry(&self.nonce, &self.entry)
    }
}

/// Policies check the opened entry, never the commitment.
impl AsRef<[u8]> for CommittedEntry {
    fn as_ref(&self) -> &[u8] {
        &self.entry
    }
}

impl fmt::Debug for CommittedEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommittedEntry")
            .field("entry_len", &self.entry.len())
            .finish()
    }
}

/// The new entries of one batch, all in one [`LeafMode`].
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum EntriesNew {
    Committed(#[serde(with = "packed::committed")] Vec<CommittedEntry>),
    /// Leaf bytes as stored in the log.
    Plain(#[serde(with = "packed::plain")] Vec<Vec<u8>>),
}

impl EntriesNew {
    pub fn leaf_mode(&self) -> LeafMode {
        match self {
            EntriesNew::Committed(_) => LeafMode::Committed,
            EntriesNew::Plain(_) => LeafMode::Plain,
        }
    }

    pub fn len(&self) -> usize {
        match self {
            EntriesNew::Committed(entries) => entries.len(),
            EntriesNew::Plain(leaves) => leaves.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The leaf bytes to write to the log, in order: commitments in committed
    /// mode, the entries themselves in plain mode.
    pub fn log_leaves(&self) -> Vec<Vec<u8>> {
        match self {
            EntriesNew::Committed(entries) => entries.iter().map(|e| e.leaf().to_vec()).collect(),
            EntriesNew::Plain(leaves) => leaves.clone(),
        }
    }

    /// Append every leaf of the batch to `compact`.
    fn append_to(&self, compact: &mut CompactRange) {
        match self {
            EntriesNew::Committed(entries) => {
                for entry in entries {
                    compact.append(&entry.leaf());
                }
            }
            EntriesNew::Plain(leaves) => {
                for leaf in leaves {
                    compact.append(leaf);
                }
            }
        }
    }
}

/// Maximum number of leaves one append proof covers.
///
/// The guest's private-input region bounds the batch in bytes as well; see
/// `arbor-guest` for that limit.
pub const APPEND_BATCH_LEAVES_MAX: u64 = 1 << 16;

/// The public result of the policy check the guest ran over the batch.
///
/// Mirrors `arbor_policy::Statement` field for field, as plain hashes and
/// integers, so `arbor-core` does not depend on the policy engine. The guest
/// converts one into the other.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyStatement {
    /// Hash of the canonical policy encoding: the rules every leaf satisfied.
    pub policy_id: Hash,
    /// Salted commitment to the private policy state before the batch.
    pub state_before: Hash,
    /// Salted commitment to the private policy state after the batch.
    pub state_after: Hash,
    /// Inclusive timestamp window every leaf fell in.
    pub window_not_before: u64,
    pub window_not_after: u64,
    /// Leaves checked; always equals the statement's appended count.
    pub entry_count: u32,
    /// Manifest leaves among the `entry_count` leaves, at most `entry_count`.
    /// The batch logged `entry_count - manifest_count - transition_count`
    /// entries.
    pub manifest_count: u32,
    /// Governance leaves among the `entry_count` leaves: revocations,
    /// announcements, and activations. Announcements switch nothing and
    /// leave `transition_index` unset, so only this count shows them.
    /// `manifest_count + transition_count <= entry_count`.
    pub transition_count: u32,
    /// The policy in force after the batch. Equals `policy_id` unless a
    /// signed policy transition in the batch switched it.
    pub policy_id_after: Hash,
    /// The leaf, counted from the batch's first, where the policy switched.
    /// `None` when it did not; always `Some` when `policy_id_after` differs.
    pub transition_index: Option<u32>,
    /// A policy change governance announced but not yet in force, public so
    /// auditors see it during its delay; `pending_effective_time` is 0 when
    /// there is none.
    pub pending_policy_id: Option<Hash>,
    pub pending_effective_time: u64,
    /// Entries accepted under a signed manifest that is still open after the
    /// batch: their signer signed a digest the guest has not yet checked, so
    /// they are not yet proven signed. Verifiers must not treat a head with
    /// `entries_pending > 0` as fully signed.
    pub entries_pending: u32,
}

/// The public statement an append proof attests to.
///
/// This is everything a verifier learns: the log with root `root_old` and
/// `tree_size_old` leaves grew by appending `tree_size_new - tree_size_old`
/// leaves to root `root_new`, and, when `policy` is set, every appended leaf
/// satisfied that policy.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppendStatement {
    /// Always [`APPEND_STATEMENT_VERSION`] for statements this crate builds.
    pub version: u32,
    pub root_old: Hash,
    pub root_new: Hash,
    pub tree_size_old: u64,
    pub tree_size_new: u64,
    /// Whether the appended leaves are entry commitments or plain entries.
    pub leaf_mode: LeafMode,
    /// `None` when the batch was appended without a policy check.
    pub policy: Option<PolicyStatement>,
}

impl AppendStatement {
    /// Number of leaves the append added.
    pub fn leaves_appended_count(&self) -> u64 {
        assert!(self.tree_size_new >= self.tree_size_old);
        self.tree_size_new - self.tree_size_old
    }
}

/// The private inputs of a policy check. Raw bytes: the guest decodes them
/// with `arbor-policy`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyWitness {
    /// Canonical policy encoding (`arbor_policy::Policy::encode`).
    /// Byte strings (`serde_bytes`) are decoded with one copy, not one call
    /// per byte; postcard encodes both forms the same way.
    #[serde(with = "serde_bytes")]
    pub policy_bytes: Vec<u8>,
    /// Policy state before the batch: an `arbor_policy::PartialState` that
    /// opens the accounts the batch touches (`guest::open_policy_state`), or
    /// a whole `arbor_policy::State` encoding, which costs the guest a hash
    /// per account.
    #[serde(with = "serde_bytes")]
    pub state_before: Vec<u8>,
    pub salt_before: Hash,
    pub salt_after: Hash,
    pub window_not_before: u64,
    pub window_not_after: u64,
}

/// The prover's private input: the old frontier, the new entries (with their
/// nonces in committed mode), and the optional policy inputs.
///
/// Never send this to a verifier or write it to the log. Its `Debug` output
/// omits entries, nonces, state, and salts so they do not leak into logs.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppendWitness {
    /// Compact range of the old tree: subtree roots, largest first.
    pub frontier_old: Vec<Hash>,
    /// Leaf count of the old tree.
    pub tree_size_old: u64,
    /// Entries to append, in log order. Byte strings, which the guest
    /// decodes with one copy per entry instead of one call per byte.
    pub entries_new: EntriesNew,
    /// Policy inputs; `None` appends without a policy check.
    pub policy: Option<PolicyWitness>,
}

impl fmt::Debug for AppendWitness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppendWitness")
            .field("frontier_old_len", &self.frontier_old.len())
            .field("tree_size_old", &self.tree_size_old)
            .field("leaf_mode", &self.entries_new.leaf_mode())
            .field("entries_new_count", &self.entries_new.len())
            .field("policy", &self.policy.is_some())
            .finish()
    }
}

/// Serde for a batch's entries as one byte string: a `u32` count, then per
/// entry its nonce (committed mode only), a `u32` length, and its bytes, all
/// little-endian.
///
/// Inside the guest, serde costs about 1,400 cycles per element of a
/// sequence; one byte string decodes with a single copy, and the hand parser
/// below costs a few hundred cycles per entry.
mod packed {
    use alloc::vec::Vec;
    use serde::de::Error as _;
    use serde::ser::Error as _;
    use serde::{Deserialize, Deserializer, Serializer};
    use serde_bytes::ByteBuf;

    use super::{CommittedEntry, APPEND_BATCH_LEAVES_MAX};
    use crate::commitment::Nonce;

    const COUNT_BYTES: usize = 4;
    const LENGTH_BYTES: usize = 4;
    const NONCE_BYTES: usize = core::mem::size_of::<Nonce>();

    pub mod committed {
        use super::*;

        pub fn serialize<S: Serializer>(
            entries: &[CommittedEntry],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            let body: usize = entries.iter().map(|e| e.entry.len()).sum();
            let mut out = header(entries.len(), body + entries.len() * NONCE_BYTES)
                .map_err(S::Error::custom)?;
            for entry in entries {
                out.extend_from_slice(&entry.nonce);
                push_item(&mut out, &entry.entry).map_err(S::Error::custom)?;
            }
            serializer.serialize_bytes(&out)
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<CommittedEntry>, D::Error> {
            let blob = ByteBuf::deserialize(deserializer)?;
            let mut reader = Reader::new(&blob).map_err(D::Error::custom)?;
            let mut entries = Vec::with_capacity(reader.count);
            for _ in 0..reader.count {
                let nonce: Nonce = reader.take(NONCE_BYTES).map_err(D::Error::custom)?;
                let entry = reader.take_item().map_err(D::Error::custom)?.to_vec();
                entries.push(CommittedEntry { nonce, entry });
            }
            assert_eq!(entries.len(), reader.count);
            reader.finish().map_err(D::Error::custom)?;
            Ok(entries)
        }
    }

    pub mod plain {
        use super::*;

        pub fn serialize<S: Serializer>(
            leaves: &[Vec<u8>],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            let body: usize = leaves.iter().map(Vec::len).sum();
            let mut out = header(leaves.len(), body).map_err(S::Error::custom)?;
            for leaf in leaves {
                push_item(&mut out, leaf).map_err(S::Error::custom)?;
            }
            serializer.serialize_bytes(&out)
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<Vec<u8>>, D::Error> {
            let blob = ByteBuf::deserialize(deserializer)?;
            let mut reader = Reader::new(&blob).map_err(D::Error::custom)?;
            let mut leaves = Vec::with_capacity(reader.count);
            for _ in 0..reader.count {
                leaves.push(reader.take_item().map_err(D::Error::custom)?.to_vec());
            }
            assert_eq!(leaves.len(), reader.count);
            reader.finish().map_err(D::Error::custom)?;
            Ok(leaves)
        }
    }

    /// A buffer holding the count, sized for `count` items of `body` bytes.
    fn header(count: usize, body: usize) -> Result<Vec<u8>, &'static str> {
        if count as u64 > APPEND_BATCH_LEAVES_MAX {
            return Err("batch exceeds APPEND_BATCH_LEAVES_MAX");
        }
        let mut out = Vec::with_capacity(COUNT_BYTES + count * LENGTH_BYTES + body);
        out.extend_from_slice(&(count as u32).to_le_bytes());
        Ok(out)
    }

    fn push_item(out: &mut Vec<u8>, item: &[u8]) -> Result<(), &'static str> {
        let length = u32::try_from(item.len()).map_err(|_| "entry exceeds u32::MAX bytes")?;
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(item);
        Ok(())
    }

    /// Reads a packed batch front to back; every read is bounds-checked.
    struct Reader<'a> {
        rest: &'a [u8],
        count: usize,
    }

    impl<'a> Reader<'a> {
        fn new(blob: &'a [u8]) -> Result<Self, &'static str> {
            let mut reader = Reader {
                rest: blob,
                count: 0,
            };
            let count = u32::from_le_bytes(reader.take(COUNT_BYTES)?);
            if u64::from(count) > APPEND_BATCH_LEAVES_MAX {
                return Err("batch exceeds APPEND_BATCH_LEAVES_MAX");
            }
            reader.count = count as usize;
            Ok(reader)
        }

        fn take<const N: usize>(&mut self, n: usize) -> Result<[u8; N], &'static str> {
            assert_eq!(n, N);
            let bytes = self.take_slice(N)?;
            Ok(bytes.try_into().expect("take_slice returns N bytes"))
        }

        fn take_item(&mut self) -> Result<&'a [u8], &'static str> {
            let length = u32::from_le_bytes(self.take(LENGTH_BYTES)?);
            self.take_slice(length as usize)
        }

        fn take_slice(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
            if n > self.rest.len() {
                return Err("packed batch is truncated");
            }
            let (head, rest) = self.rest.split_at(n);
            self.rest = rest;
            assert_eq!(head.len(), n);
            Ok(head)
        }

        fn finish(self) -> Result<(), &'static str> {
            if self.rest.is_empty() {
                Ok(())
            } else {
                Err("packed batch has trailing bytes")
            }
        }
    }
}

/// Why a witness cannot produce a statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppendError {
    /// The frontier length is not the popcount of `tree_size_old`.
    FrontierShape,
    /// The batch exceeds [`APPEND_BATCH_LEAVES_MAX`] or overflows `u64`.
    BatchTooLarge,
}

/// Append the witness's entries to the tree its frontier describes and return
/// the statement, with `policy` left `None`; the guest fills it in after its
/// policy check. In committed mode each leaf is recomputed from its opening,
/// so the leaves in the tree are bound to the entries the policy sees.
///
/// The old root is computed from the private frontier, so the statement
/// binds the frontier to `root_old`: a prover who invents a different
/// history gets a different `root_old` (barring a SHA-256 collision), and
/// a verifier who expects the real one rejects the proof.
pub fn apply_append(witness: &AppendWitness) -> Result<AppendStatement, AppendError> {
    apply_append_with(witness, None)
}

/// [`apply_append`] with the committed leaves already computed, so a caller
/// that also needs them (the guest's policy check, for signed manifests)
/// hashes each entry once. `leaves` must be `entries[i].leaf()` for a
/// committed witness; this is checked by length and mode, and the caller
/// derives them from the same witness.
pub fn apply_append_committed(
    witness: &AppendWitness,
    leaves: &[Hash],
) -> Result<AppendStatement, AppendError> {
    assert_eq!(witness.entries_new.leaf_mode(), LeafMode::Committed);
    assert_eq!(witness.entries_new.len(), leaves.len());
    apply_append_with(witness, Some(leaves))
}

fn apply_append_with(
    witness: &AppendWitness,
    leaves: Option<&[Hash]>,
) -> Result<AppendStatement, AppendError> {
    let tree_size_old = witness.tree_size_old;
    if witness.frontier_old.len() != tree_size_old.count_ones() as usize {
        return Err(AppendError::FrontierShape);
    }
    let leaves_appended_count = witness.entries_new.len() as u64;
    if leaves_appended_count > APPEND_BATCH_LEAVES_MAX {
        return Err(AppendError::BatchTooLarge);
    }
    let tree_size_new = tree_size_old
        .checked_add(leaves_appended_count)
        .ok_or(AppendError::BatchTooLarge)?;

    let mut compact = CompactRange::from_parts(witness.frontier_old.clone(), tree_size_old);
    let root_old = compact.root();
    match leaves {
        Some(leaves) => {
            for leaf in leaves {
                compact.append(leaf);
            }
        }
        None => witness.entries_new.append_to(&mut compact),
    }
    assert_eq!(compact.size(), tree_size_new);
    assert!(tree_size_new >= tree_size_old);

    Ok(AppendStatement {
        version: APPEND_STATEMENT_VERSION,
        root_old,
        root_new: compact.root(),
        tree_size_old,
        tree_size_new,
        leaf_mode: witness.entries_new.leaf_mode(),
        policy: None,
    })
}

/// The append proof a verifier receives: the public statement and the
/// serialized zero-knowledge Jolt proof. It carries no frontier and no leaf.
///
/// Create with [`AppendProof::new`]. Verify with `arbor-verify`'s `Verifier`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AppendProof {
    pub statement: AppendStatement,
    /// Jolt proof, encoded with `jolt_sdk::serialize_verifier_object`.
    pub proof_bytes: Vec<u8>,
}

impl AppendProof {
    pub fn new(statement: AppendStatement, proof_bytes: Vec<u8>) -> Self {
        Self {
            statement,
            proof_bytes,
        }
    }

    pub fn root_old(&self) -> &Hash {
        &self.statement.root_old
    }
    pub fn root_new(&self) -> &Hash {
        &self.statement.root_new
    }
    pub fn tree_size_old(&self) -> u64 {
        self.statement.tree_size_old
    }
    pub fn tree_size_new(&self) -> u64 {
        self.statement.tree_size_new
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{empty_tree_root, hash_node, hash_rfc6962_leaf};
    use alloc::vec;

    fn witness_after(prefix_count: u8, entries_new: EntriesNew) -> AppendWitness {
        let mut compact = CompactRange::new();
        for i in 0..prefix_count {
            compact.append(&[i]);
        }
        AppendWitness {
            frontier_old: compact.frontier().to_vec(),
            tree_size_old: compact.size(),
            entries_new,
            policy: None,
        }
    }

    fn plain(leaves: Vec<Vec<u8>>) -> EntriesNew {
        EntriesNew::Plain(leaves)
    }

    fn committed(entries: &[&[u8]]) -> EntriesNew {
        let entries = entries.iter().enumerate();
        EntriesNew::Committed(
            entries
                .map(|(i, entry)| CommittedEntry {
                    nonce: [i as u8 + 0x40; 32],
                    entry: entry.to_vec(),
                })
                .collect(),
        )
    }

    #[test]
    fn plain_statement_matches_tree_built_from_scratch() {
        // Three old leaves, two new: roots computed by hand per RFC 6962.
        let witness = witness_after(3, plain(vec![vec![3], vec![4]]));
        let statement = apply_append(&witness).unwrap();

        let h = |b: u8| hash_rfc6962_leaf(&[b]);
        let root_old = hash_node(&hash_node(&h(0), &h(1)), &h(2));
        let left = hash_node(&hash_node(&h(0), &h(1)), &hash_node(&h(2), &h(3)));
        let root_new = hash_node(&left, &h(4));
        assert_eq!(statement.version, APPEND_STATEMENT_VERSION);
        assert_eq!(statement.root_old, root_old);
        assert_eq!(statement.root_new, root_new);
        assert_eq!((statement.tree_size_old, statement.tree_size_new), (3, 5));
        assert_eq!(statement.leaf_mode, LeafMode::Plain);
        assert_eq!(statement.policy, None);
    }

    #[test]
    fn committed_statement_appends_commitments_not_entries() {
        let witness = witness_after(1, committed(&[b"alpha", b"beta"]));
        let statement = apply_append(&witness).unwrap();
        assert_eq!(statement.leaf_mode, LeafMode::Committed);

        // Leaves are leaf v2 commitments, then RFC 6962 leaf hashes.
        let leaf = |nonce: u8, entry: &[u8]| hash_rfc6962_leaf(&commit_entry(&[nonce; 32], entry));
        let left = hash_node(&hash_rfc6962_leaf(&[0]), &leaf(0x40, b"alpha"));
        assert_eq!(statement.root_new, hash_node(&left, &leaf(0x41, b"beta")));

        // The same entries appended in plain give a different root, and so
        // does the same entry under another nonce.
        let as_plain = witness_after(1, plain(vec![b"alpha".to_vec(), b"beta".to_vec()]));
        assert_ne!(
            apply_append(&as_plain).unwrap().root_new,
            statement.root_new
        );
        let mut other_nonce = witness.clone();
        let EntriesNew::Committed(entries) = &mut other_nonce.entries_new else {
            unreachable!()
        };
        entries[1].nonce[0] ^= 1;
        assert_ne!(
            apply_append(&other_nonce).unwrap().root_new,
            statement.root_new
        );

        assert_eq!(
            witness.entries_new.log_leaves(),
            vec![
                commit_entry(&[0x40; 32], b"alpha").to_vec(),
                commit_entry(&[0x41; 32], b"beta").to_vec()
            ]
        );
    }

    #[test]
    fn empty_batch_keeps_root() {
        let witness = witness_after(0, committed(&[]));
        let statement = apply_append(&witness).unwrap();
        assert_eq!(statement.root_old, empty_tree_root());
        assert_eq!(statement.root_new, empty_tree_root());
        assert_eq!(statement.leaves_appended_count(), 0);
    }

    #[test]
    fn forged_frontier_changes_old_root() {
        let honest = witness_after(5, committed(&[b"x"]));
        let mut forged = honest.clone();
        forged.frontier_old[1][0] ^= 1;
        let honest_statement = apply_append(&honest).unwrap();
        let forged_statement = apply_append(&forged).unwrap();
        assert_ne!(honest_statement.root_old, forged_statement.root_old);
        assert_ne!(honest_statement.root_new, forged_statement.root_new);
    }

    #[test]
    fn frontier_shape_is_checked() {
        let mut witness = witness_after(5, committed(&[]));
        witness.frontier_old.pop();
        assert_eq!(apply_append(&witness), Err(AppendError::FrontierShape));
    }

    #[test]
    fn statement_holds_only_public_fields() {
        // Exhaustive destructuring: adding a field to the public statement
        // fails to compile here, so it cannot happen without review.
        let witness = witness_after(2, committed(&[b"private"]));
        let statement = apply_append(&witness).unwrap();
        let AppendStatement {
            version: _,
            root_old: _,
            root_new: _,
            tree_size_old: _,
            tree_size_new: _,
            leaf_mode: _,
            policy: _,
        } = statement;
        let PolicyStatement {
            policy_id: _,
            state_before: _,
            state_after: _,
            window_not_before: _,
            window_not_after: _,
            entry_count: _,
            manifest_count: _,
            transition_count: _,
            policy_id_after: _,
            transition_index: _,
            pending_policy_id: _,
            pending_effective_time: _,
            entries_pending: _,
        } = PolicyStatement {
            policy_id: [0; 32],
            state_before: [0; 32],
            state_after: [0; 32],
            window_not_before: 0,
            window_not_after: 0,
            entry_count: 0,
            manifest_count: 0,
            transition_count: 0,
            policy_id_after: [0; 32],
            transition_index: None,
            pending_policy_id: None,
            pending_effective_time: 0,
            entries_pending: 0,
        };

        let proof = AppendProof::new(statement, vec![0xAA; 8]);
        let json = serde_json::to_string(&proof).unwrap();
        assert!(!json.contains("entries"), "{json}");
        assert!(!json.contains("nonce"), "{json}");
        assert!(!json.contains("frontier"), "{json}");
        // b"private" as JSON bytes would be [112,114,105,...].
        assert!(!json.contains("112,114,105"), "{json}");
    }

    #[test]
    fn older_bundles_are_rejected() {
        let v1 = r#"{"input":{"frontier":[],"tree_size":0,"new_leaves":[[1]]},
            "output":{"old_root":[],"new_root":[],"old_size":0,"new_size":1},
            "proof_bytes":[]}"#;
        assert!(serde_json::from_str::<AppendProof>(v1).is_err());

        // A v2 statement has no leaf_mode and does not parse as v3.
        let statement = apply_append(&witness_after(0, committed(&[]))).unwrap();
        let mut value = serde_json::to_value(AppendProof::new(statement, vec![])).unwrap();
        value["statement"]
            .as_object_mut()
            .unwrap()
            .remove("leaf_mode");
        assert!(serde_json::from_value::<AppendProof>(value).is_err());

        // Extra fields cannot ride along either.
        let mut value = serde_json::to_value(AppendProof::new(statement, vec![])).unwrap();
        value["entries_new"] = serde_json::json!([[1, 2, 3]]);
        assert!(serde_json::from_value::<AppendProof>(value).is_err());
    }

    #[test]
    fn witness_round_trips_in_both_modes() {
        for entries in [
            plain(vec![vec![], vec![7; 200], b"abc".to_vec()]),
            committed(&[b"", &[7; 200], b"abc"]),
        ] {
            let witness = witness_after(3, entries);
            let json = serde_json::to_vec(&witness).unwrap();
            assert_eq!(
                serde_json::from_slice::<AppendWitness>(&json).unwrap(),
                witness
            );
        }
        // Plain leaves pack as count, then length and bytes per leaf.
        let leaves = vec![vec![1u8, 2], vec![3]];
        assert_eq!(
            serde_json::to_value(plain(leaves)).unwrap()["Plain"],
            serde_json::json!([2, 0, 0, 0, 2, 0, 0, 0, 1, 2, 1, 0, 0, 0, 3])
        );
    }

    #[test]
    fn packed_entries_reject_truncation_trailing_bytes_and_huge_counts() {
        let decode = |packed: serde_json::Value| {
            serde_json::from_value::<EntriesNew>(serde_json::json!({ "Plain": packed }))
        };
        assert!(decode(serde_json::json!([1, 0, 0, 0, 2, 0, 0, 0, 9, 9])).is_ok());
        // The length says 3 bytes, but only 2 follow.
        assert!(decode(serde_json::json!([1, 0, 0, 0, 3, 0, 0, 0, 9, 9])).is_err());
        assert!(decode(serde_json::json!([1, 0, 0, 0, 2, 0, 0, 0, 9, 9, 9])).is_err());
        // APPEND_BATCH_LEAVES_MAX empty leaves decode; one more does not.
        let empty_leaves = |count: u32| {
            let mut bytes = count.to_le_bytes().to_vec();
            bytes.resize(4 + 4 * count as usize, 0);
            serde_json::json!(bytes)
        };
        assert!(decode(empty_leaves(1 << 16)).is_ok());
        assert!(decode(empty_leaves((1 << 16) + 1)).is_err());
        // A committed entry is a nonce, then a length and bytes.
        let mut committed_bytes = vec![1u8, 0, 0, 0];
        committed_bytes.extend_from_slice(&[5; 32]);
        committed_bytes.extend_from_slice(&[1, 0, 0, 0, 42]);
        let entries: EntriesNew =
            serde_json::from_value(serde_json::json!({ "Committed": committed_bytes })).unwrap();
        let expected = CommittedEntry {
            nonce: [5; 32],
            entry: vec![42],
        };
        assert!(entries == EntriesNew::Committed(vec![expected]));
    }

    #[test]
    fn witness_debug_hides_entries_and_nonces() {
        let witness = witness_after(1, committed(&[b"secret-entry"]));
        let text = alloc::format!("{witness:?}");
        assert!(!text.contains("[115, 101"), "{text}"); // b"se" as decimal bytes
        assert!(!text.contains("64, 64"), "{text}"); // the 0x40 nonce bytes
        assert!(text.contains("entries_new_count: 1"), "{text}");
        let entry = CommittedEntry {
            nonce: [9; 32],
            entry: b"secret".to_vec(),
        };
        assert!(!alloc::format!("{entry:?}").contains("115"));
    }
}
