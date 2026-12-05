//! The sparse Merkle tree that commits to every account in a policy state.
//!
//! ```text
//! key   = SHA-256(account as u64 LE)                         256-bit path, MSB first
//! leaf  = SHA-256("arbor/state-leaf/v2" || account || balance || flags)
//! node  = compress(NODE_IV, left || right), NODE_IV = SHA-256("arbor/state-node/v2")
//! empty = 0^32
//! ```
//!
//! A subtree that holds one account is that account's leaf hash, wherever it
//! sits; a subtree with none is `empty`; any other subtree is a node. The
//! shape depends only on the set of keys, so each state has one root. Hashed
//! keys put each account about log2(n) + 1 levels deep whatever account IDs
//! the operator picks, so an opening costs about that many compressions.
//!
//! A node is one SHA-256 compression from a domain-specific chaining value,
//! so it cannot equal a leaf (a full, padded SHA-256 from the standard IV)
//! without a compression-function collision.

use alloc::vec::Vec;

use crate::hash::{compress, sha256, Hash};

const LEAF_DOMAIN: &[u8] = b"arbor/state-leaf/v2";
const NODE_DOMAIN: &[u8] = b"arbor/state-node/v2";
/// The root of a tree with no accounts.
pub const ACCOUNTS_ROOT_EMPTY: Hash = [0; 32];
const KEY_BITS: u32 = 256;

/// One account as the tree stores it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountLeaf {
    pub account: u64,
    pub balance: i64,
    pub flags: u8,
}

impl AccountLeaf {
    pub fn key(&self) -> Hash {
        key_of(self.account)
    }

    pub fn hash(&self) -> Hash {
        assert!(self.balance != 0 || self.flags != 0);
        sha256(&[
            LEAF_DOMAIN,
            &self.account.to_le_bytes(),
            &self.balance.to_le_bytes(),
            &[self.flags],
        ])
    }
}

pub fn key_of(account: u64) -> Hash {
    sha256(&[&account.to_le_bytes()])
}

pub fn node_iv() -> Hash {
    sha256(&[NODE_DOMAIN])
}

pub fn hash_node(iv: &Hash, left: &Hash, right: &Hash) -> Hash {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(left);
    block[32..].copy_from_slice(right);
    compress(iv, &block)
}

/// Bit `depth` of `key`, most significant bit of byte 0 first.
pub fn bit(key: &Hash, depth: u32) -> bool {
    assert!(depth < KEY_BITS);
    (key[(depth / 8) as usize] >> (7 - depth % 8)) & 1 == 1
}

/// A subtree's hash, with what it holds: collapsing a parent needs to know
/// whether a child is one leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subtree {
    Empty,
    /// Exactly one account; the hash is its leaf hash.
    Leaf(Hash),
    /// Two or more accounts.
    Node(Hash),
}

impl Subtree {
    pub fn hash(&self) -> Hash {
        match self {
            Subtree::Empty => ACCOUNTS_ROOT_EMPTY,
            Subtree::Leaf(hash) | Subtree::Node(hash) => *hash,
        }
    }
}

/// The parent of two sibling subtrees. A parent holding one account
/// collapses to that account's leaf, and one holding none is empty.
pub fn combine(iv: &Hash, left: Subtree, right: Subtree) -> Subtree {
    match (left, right) {
        (Subtree::Empty, Subtree::Empty) => Subtree::Empty,
        (Subtree::Empty, Subtree::Leaf(hash)) | (Subtree::Leaf(hash), Subtree::Empty) => {
            Subtree::Leaf(hash)
        }
        _ => Subtree::Node(hash_node(iv, &left.hash(), &right.hash())),
    }
}

/// Whether `key` starts with the first `depth` bits of `prefix`.
pub fn shares_prefix(key: &Hash, prefix: &Hash, depth: u32) -> bool {
    assert!(depth <= KEY_BITS);
    let bytes = (depth / 8) as usize;
    if key[..bytes] != prefix[..bytes] {
        return false;
    }
    let bits = depth % 8;
    bits == 0 || (key[bytes] ^ prefix[bytes]) >> (8 - bits) == 0
}

enum Task {
    /// Hash the subtree of `keyed[lo..hi]`, whose keys share `depth` bits.
    Enter { lo: usize, hi: usize, depth: u32 },
    /// Pop right then left, push their parent.
    Combine,
}

/// The subtree at `depth` over `keyed` (key, leaf hash) pairs, sorted by key
/// and distinct, which all share their first `depth` bits. Iterative: an
/// explicit task stack replaces the recursive definition in the module docs.
pub fn subtree(iv: &Hash, keyed: &[(Hash, Hash)], depth: u32) -> Subtree {
    assert!(
        keyed.windows(2).all(|w| w[0].0 < w[1].0),
        "sorted, distinct"
    );
    let mut tasks = Vec::with_capacity(2 * KEY_BITS as usize + 2);
    let mut results: Vec<Subtree> = Vec::with_capacity(KEY_BITS as usize + 2);
    tasks.push(Task::Enter {
        lo: 0,
        hi: keyed.len(),
        depth,
    });
    // Each account's path has at most 256 nodes; each node is one Enter and
    // one Combine, and each empty child one Enter.
    let iterations_max = keyed.len() * (3 * KEY_BITS as usize + 1) + 1;
    for _ in 0..iterations_max {
        let Some(task) = tasks.pop() else {
            break;
        };
        match task {
            Task::Enter { lo, hi, depth } => match hi - lo {
                0 => results.push(Subtree::Empty),
                1 => results.push(Subtree::Leaf(keyed[lo].1)),
                _ => {
                    let split = lo + keyed[lo..hi].partition_point(|(k, _)| !bit(k, depth));
                    tasks.push(Task::Combine);
                    tasks.push(Task::Enter {
                        lo: split,
                        hi,
                        depth: depth + 1,
                    });
                    tasks.push(Task::Enter {
                        lo,
                        hi: split,
                        depth: depth + 1,
                    });
                }
            },
            Task::Combine => {
                let right = results.pop().expect("right child");
                let left = results.pop().expect("left child");
                results.push(combine(iv, left, right));
            }
        }
    }
    assert!(tasks.is_empty());
    assert_eq!(results.len(), 1);
    results[0]
}

/// The root over `leaves`, in any order.
pub fn root(leaves: &[AccountLeaf]) -> Hash {
    let mut keyed: Vec<(Hash, Hash)> = leaves.iter().map(|l| (l.key(), l.hash())).collect();
    keyed.sort_unstable_by_key(|k| k.0);
    subtree(&node_iv(), &keyed, 0).hash()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(account: u64, balance: i64) -> AccountLeaf {
        AccountLeaf {
            account,
            balance,
            flags: 0,
        }
    }

    /// The definition by brute force, independent of the task stack: hash
    /// every depth bottom-up over prefixes. Only for keys that differ within
    /// `depth_max` bits, which the small test sets below do.
    fn reference(leaves: &[AccountLeaf], depth_max: u32) -> Hash {
        let iv = node_iv();
        // Subtree hash for each (prefix of length d) that holds any key.
        let keys: Vec<(Hash, Hash)> = leaves.iter().map(|l| (l.key(), l.hash())).collect();
        let prefix = |k: &Hash, d: u32| -> Vec<bool> { (0..d).map(|i| bit(k, i)).collect() };
        let subtree = |p: &[bool]| -> Vec<&(Hash, Hash)> {
            keys.iter()
                .filter(|(k, _)| prefix(k, p.len() as u32) == p)
                .collect()
        };
        let mut level: Vec<(Vec<bool>, Hash)> = Vec::new();
        for d in (0..=depth_max).rev() {
            let mut next = Vec::new();
            let mut prefixes: Vec<Vec<bool>> = keys.iter().map(|(k, _)| prefix(k, d)).collect();
            prefixes.sort();
            prefixes.dedup();
            for p in prefixes {
                let members = subtree(&p);
                let hash = if members.len() == 1 {
                    members[0].1
                } else {
                    assert!(d < depth_max, "keys collide within depth_max bits");
                    let child = |b: bool| {
                        let mut c = p.clone();
                        c.push(b);
                        level
                            .iter()
                            .find(|(q, _)| *q == c)
                            .map_or(ACCOUNTS_ROOT_EMPTY, |(_, h)| *h)
                    };
                    hash_node(&iv, &child(false), &child(true))
                };
                next.push((p, hash));
            }
            level = next;
        }
        level[0].1
    }

    #[test]
    fn matches_the_brute_force_definition() {
        for n in [1u64, 2, 3, 5, 17, 40] {
            let leaves: Vec<AccountLeaf> = (0..n)
                .map(|a| leaf(a * 7 + 1, (a as i64 - 3) | 1))
                .collect();
            assert_eq!(root(&leaves), reference(&leaves, 40), "n = {n}");
        }
    }

    #[test]
    fn root_depends_on_every_leaf_and_not_on_order() {
        let leaves: Vec<AccountLeaf> = (1..=9).map(|a| leaf(a, 10)).collect();
        let mut reversed = leaves.clone();
        reversed.reverse();
        assert_eq!(root(&leaves), root(&reversed));
        assert_eq!(root(&[]), ACCOUNTS_ROOT_EMPTY);
        assert_eq!(root(&leaves[..1]), leaves[0].hash());
        for i in 0..leaves.len() {
            let mut changed = leaves.clone();
            changed[i].balance = 11;
            assert_ne!(root(&changed), root(&leaves));
            let mut flagged = leaves.clone();
            flagged[i].flags = 1;
            assert_ne!(root(&flagged), root(&leaves));
            let mut fewer = leaves.clone();
            fewer.remove(i);
            assert_ne!(root(&fewer), root(&leaves));
        }
    }
}
