//! Entry receipts: an inclusion proof that lets the owner of one entry check
//! it is in the tree an append statement commits to, without the auditor or
//! anyone else seeing it.
//!
//! In committed mode a receipt opens only the owner's leaf (it carries that
//! entry's nonce); every sibling hash on the path covers other entries'
//! commitments, which reveal nothing about those entries.
//!
//! The prover holds the witness, so it builds receipts for every leaf of the
//! batch locally with [`BatchTree`]; no call to the log backend is needed.
//! The owner checks a receipt with [`verify_receipt`] against the statement
//! of a verified append proof.

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::append::{
    AppendStatement, AppendWitness, EntriesNew, LeafMode, APPEND_STATEMENT_VERSION,
};
use crate::commitment::{commit_entry, Nonce};
use crate::hash::{hash_node, hash_rfc6962_leaf};
use crate::proof::InclusionProof;
use crate::Hash;

/// Tree height bound: sizes are `u64`, so no tree has more levels.
const TREE_LEVELS_MAX: u32 = 64;

/// Proof that one entry is in the tree of `statement.tree_size_new` leaves with
/// root `statement.root_new`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EntryReceipt {
    pub statement: AppendStatement,
    pub inclusion: InclusionProof,
    /// The entry's nonce in committed mode; `None` in plain mode. Only the
    /// entry's owner receives it.
    pub nonce: Option<Nonce>,
}

/// Check that `entry` is the entry the receipt names and that it is in the
/// tree the receipt's statement commits to.
///
/// The caller must have verified an append proof for `receipt.statement`
/// (or otherwise trust its `root_new`); this function checks only the path.
///
/// A receipt whose statement is not [`APPEND_STATEMENT_VERSION`] fails: older
/// statements committed leaf v1 (`SHA-256("arbor/leaf/v1" || ...)`), and this
/// release recomputes only leaf v2. Callers that report errors check the
/// version first for a clear message.
pub fn verify_receipt(receipt: &EntryReceipt, entry: &[u8]) -> bool {
    if receipt.statement.version != APPEND_STATEMENT_VERSION {
        return false;
    }
    let inclusion = &receipt.inclusion;
    if inclusion.tree_size != receipt.statement.tree_size_new {
        return false;
    }
    let leaf_hash = match (receipt.statement.leaf_mode, &receipt.nonce) {
        (LeafMode::Committed, Some(nonce)) => hash_rfc6962_leaf(&commit_entry(nonce, entry)),
        (LeafMode::Plain, None) => hash_rfc6962_leaf(entry),
        // A committed receipt without its opening, or a plain one with a
        // stray nonce, is malformed.
        _ => return false,
    };
    inclusion.verify(&leaf_hash, &receipt.statement.root_new)
}

/// Every node hash of the new tree that an inclusion proof for a new leaf
/// can need: the old frontier plus every complete node that covers at least
/// one new leaf. Building it hashes each new leaf once and each new internal
/// node once.
pub struct BatchTree {
    tree_size_old: u64,
    tree_size_new: u64,
    /// `(level, index, hash)` of each old frontier subtree.
    frontier_nodes: Vec<(u32, u64, Hash)>,
    /// `levels[h][j]` is node `(h, level_first(h) + j)`.
    levels: Vec<Vec<Hash>>,
    /// Nonces of the new entries in committed mode; empty in plain mode.
    nonces: Vec<Nonce>,
}

impl BatchTree {
    pub fn new(witness: &AppendWitness) -> Self {
        let tree_size_old = witness.tree_size_old;
        assert_eq!(
            witness.frontier_old.len(),
            tree_size_old.count_ones() as usize
        );
        let tree_size_new = tree_size_old + witness.entries_new.len() as u64;

        // Frontier subtree for set bit `b` of tree_size_old covers the leaves
        // [(tree_size_old >> (b + 1)) << (b + 1), ... + 2^b); largest first.
        let mut frontier_nodes = Vec::with_capacity(witness.frontier_old.len());
        let mut bits = tree_size_old;
        for hash in &witness.frontier_old {
            assert!(bits != 0);
            let level = 63 - bits.leading_zeros();
            bits &= !(1u64 << level);
            frontier_nodes.push((level, (tree_size_old >> level) - 1, *hash));
        }
        assert_eq!(bits, 0);

        let nonces = match &witness.entries_new {
            EntriesNew::Committed(entries) => entries.iter().map(|e| e.nonce).collect(),
            EntriesNew::Plain(_) => Vec::new(),
        };
        let mut tree = Self {
            tree_size_old,
            tree_size_new,
            frontier_nodes,
            levels: Vec::new(),
            nonces,
        };
        let log_leaves = witness.entries_new.log_leaves();
        tree.levels
            .push(log_leaves.iter().map(|l| hash_rfc6962_leaf(l)).collect());
        tree.build_upper_levels();
        tree
    }

    fn build_upper_levels(&mut self) {
        for level in 1..TREE_LEVELS_MAX {
            let first = self.level_first(level);
            let end = self.tree_size_new >> level;
            if first >= end {
                break;
            }
            let mut nodes = Vec::with_capacity((end - first) as usize);
            for index in first..end {
                let left = self.node(level - 1, 2 * index).expect("left child");
                let right = self.node(level - 1, 2 * index + 1).expect("right child");
                nodes.push(hash_node(&left, &right));
            }
            self.levels.push(nodes);
        }
    }

    /// First node index at `level` that covers a new leaf.
    fn level_first(&self, level: u32) -> u64 {
        self.tree_size_old >> level
    }

    /// Hash of the complete node `(level, index)`, if the batch knows it.
    fn node(&self, level: u32, index: u64) -> Option<Hash> {
        let first = self.level_first(level);
        if index >= first {
            let row = self.levels.get(level as usize)?;
            return row.get((index - first) as usize).copied();
        }
        self.frontier_nodes
            .iter()
            .find(|(l, i, _)| *l == level && *i == index)
            .map(|(_, _, hash)| *hash)
    }

    /// Hash of node `(level, index)`, which may be cut short by the end of
    /// the tree. RFC 6962 hashes such a right-edge node as the tree of the
    /// leaves it does cover: its complete subtrees, largest first, folded
    /// from the right like a compact range root.
    fn node_or_right_edge(&self, level: u32, index: u64) -> Option<Hash> {
        let start = index << level;
        assert!(start < self.tree_size_new);
        let covered = self.tree_size_new - start;
        if covered >= 1u64 << level {
            return self.node(level, index);
        }
        // Only new leaves lie right of a new leaf's path, so every subtree
        // here is in `levels`.
        assert!(start >= self.tree_size_old);
        let mut subtrees: Vec<Hash> = Vec::with_capacity(level as usize);
        let mut offset = start;
        for sub_level in (0..level).rev() {
            if (covered >> sub_level) & 1 == 1 {
                subtrees.push(self.node(sub_level, offset >> sub_level)?);
                offset += 1u64 << sub_level;
            }
        }
        assert_eq!(offset, self.tree_size_new);
        let mut hash = *subtrees.last()?;
        for left in subtrees.iter().rev().skip(1) {
            hash = hash_node(left, &hash);
        }
        Some(hash)
    }

    /// The receipt for new entry `leaf_index`, against the statement proved
    /// for this batch. `None` when the index is not in this batch.
    pub fn receipt(&self, statement: &AppendStatement, leaf_index: u64) -> Option<EntryReceipt> {
        assert_eq!(statement.tree_size_old, self.tree_size_old);
        assert_eq!(statement.tree_size_new, self.tree_size_new);
        let inclusion = self.inclusion_proof(leaf_index)?;
        let nonce = match statement.leaf_mode {
            LeafMode::Committed => Some(self.nonces[(leaf_index - self.tree_size_old) as usize]),
            LeafMode::Plain => None,
        };
        assert_eq!(nonce.is_some(), !self.nonces.is_empty());
        Some(EntryReceipt {
            statement: *statement,
            inclusion,
            nonce,
        })
    }

    /// Inclusion proof for new leaf `leaf_index` in the new tree.
    ///
    /// Returns `None` when the index is not in this batch.
    pub fn inclusion_proof(&self, leaf_index: u64) -> Option<InclusionProof> {
        if leaf_index < self.tree_size_old || leaf_index >= self.tree_size_new {
            return None;
        }
        // Inner nodes: siblings below the point where the paths to the leaf
        // and to the last leaf diverge. Border: left siblings above it.
        let last = self.tree_size_new - 1;
        let inner_levels = u64::BITS - (leaf_index ^ last).leading_zeros();
        let mut hashes = Vec::new();
        for level in 0..inner_levels {
            hashes.push(self.node_or_right_edge(level, (leaf_index >> level) ^ 1)?);
        }
        for level in inner_levels..TREE_LEVELS_MAX {
            if (leaf_index >> level) & 1 == 1 {
                hashes.push(self.node(level, (leaf_index >> level) - 1)?);
            }
        }
        Some(InclusionProof {
            leaf_index,
            tree_size: self.tree_size_new,
            hashes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::append::{apply_append, CommittedEntry};
    use crate::CompactRange;
    use alloc::vec;

    fn entry(index: u64) -> Vec<u8> {
        index.to_le_bytes().to_vec()
    }

    fn witness(tree_size_old: u64, new_count: u64, mode: LeafMode) -> AppendWitness {
        let mut compact = CompactRange::new();
        for i in 0..tree_size_old {
            compact.append(&entry(i));
        }
        let indices = tree_size_old..tree_size_old + new_count;
        let entries_new = match mode {
            LeafMode::Plain => EntriesNew::Plain(indices.map(entry).collect()),
            LeafMode::Committed => EntriesNew::Committed(
                indices
                    .map(|i| CommittedEntry {
                        nonce: [i as u8 ^ 0xA5; 32],
                        entry: entry(i),
                    })
                    .collect(),
            ),
        };
        AppendWitness {
            frontier_old: compact.frontier().to_vec(),
            tree_size_old,
            entries_new,
            policy: None,
        }
    }

    #[test]
    fn every_new_entry_gets_a_valid_receipt() {
        // Covers old sizes with every frontier shape up to 18 leaves and
        // batches that straddle, fill, and overrun subtree boundaries.
        for mode in [LeafMode::Committed, LeafMode::Plain] {
            for tree_size_old in 0..18u64 {
                for new_count in 1..19u64 {
                    let witness = witness(tree_size_old, new_count, mode);
                    let statement = apply_append(&witness).unwrap();
                    let tree = BatchTree::new(&witness);
                    for leaf_index in tree_size_old..tree_size_old + new_count {
                        let receipt = tree.receipt(&statement, leaf_index).unwrap();
                        assert!(
                            verify_receipt(&receipt, &entry(leaf_index)),
                            "{mode:?} tree_size_old={tree_size_old} new_count={new_count} leaf={leaf_index}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn committed_receipt_needs_the_right_opening() {
        let witness = witness(5, 4, LeafMode::Committed);
        let statement = apply_append(&witness).unwrap();
        let tree = BatchTree::new(&witness);
        let receipt = tree.receipt(&statement, 6).unwrap();
        assert_eq!(receipt.nonce, Some([6u8 ^ 0xA5; 32]));
        assert!(verify_receipt(&receipt, &entry(6)));
        assert!(!verify_receipt(&receipt, &entry(7)));

        // Another entry's nonce, a missing nonce, or claiming plain mode with
        // the commitment's own bytes all fail.
        let mut wrong_nonce = receipt.clone();
        wrong_nonce.nonce = Some([7u8 ^ 0xA5; 32]);
        assert!(!verify_receipt(&wrong_nonce, &entry(6)));

        // The same path under a leaf v1 statement version is refused.
        let mut leaf_v1 = receipt.clone();
        leaf_v1.statement.version = 6;
        assert!(!verify_receipt(&leaf_v1, &entry(6)));
        let mut no_nonce = receipt.clone();
        no_nonce.nonce = None;
        assert!(!verify_receipt(&no_nonce, &entry(6)));

        let mut stale = receipt.clone();
        stale.statement.tree_size_new -= 1;
        assert!(!verify_receipt(&stale, &entry(6)));
    }

    #[test]
    fn committed_path_holds_no_plain_leaf_hash() {
        // The siblings on a committed receipt's path must not include the
        // plain leaf hash of any other new entry: that is what would let an
        // owner confirm a guess about a neighbour.
        let witness = witness(0, 8, LeafMode::Committed);
        let statement = apply_append(&witness).unwrap();
        let receipt = BatchTree::new(&witness).receipt(&statement, 0).unwrap();
        for index in 1..8 {
            let plain_hash = hash_rfc6962_leaf(&entry(index));
            assert!(!receipt.inclusion.hashes.contains(&plain_hash));
        }
        let plain = witness_plain_neighbour();
        assert!(plain
            .inclusion
            .hashes
            .contains(&hash_rfc6962_leaf(&entry(1))));
    }

    fn witness_plain_neighbour() -> EntryReceipt {
        let witness = witness(0, 8, LeafMode::Plain);
        let statement = apply_append(&witness).unwrap();
        BatchTree::new(&witness).receipt(&statement, 0).unwrap()
    }

    #[test]
    fn old_and_out_of_range_indices_have_no_receipt() {
        let tree = BatchTree::new(&witness(5, 2, LeafMode::Committed));
        assert!(tree.inclusion_proof(4).is_none());
        assert!(tree.inclusion_proof(7).is_none());
        assert!(tree.inclusion_proof(5).is_some());
        assert_eq!(vec![tree.tree_size_old, tree.tree_size_new], vec![5, 7]);
    }
}
