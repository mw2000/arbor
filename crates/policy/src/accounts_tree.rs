//! The sparse Merkle tree that commits to every account and every signer
//! record in a policy state (state v4).
//!
//! ```text
//! account key  = keyed64(KEY_KEY,         account LE || 0^56)      256-bit path, MSB first
//! account leaf = keyed64(LEAF_KEY,        account LE || balance LE || flags || 0^47)
//! signer key   = keyed64(SIGNER_KEY_KEY,  signer || 0^32)
//! signer leaf  = keyed64(SIGNER_LEAF_KEY, signer || seq LE || approval_seq LE
//!                                         || period LE || spent LE)
//! node  = keyed64(NODE_KEY, left || right)
//! empty = 0^32
//! keyed64(k, m) = BLAKE3 keyed_hash(k, m) for a 64-byte m: one compression
//! KEY_KEY, LEAF_KEY, NODE_KEY = BLAKE3("arbor/state-key/v3"), BLAKE3("arbor/state-leaf/v3"),
//!                               BLAKE3("arbor/state-node/v3")
//! SIGNER_KEY_KEY, SIGNER_LEAF_KEY = BLAKE3("arbor/state-signer-key/v4"),
//!                                   BLAKE3("arbor/state-signer-leaf/v4")
//! ```
//!
//! A subtree that holds one leaf is that leaf's hash, wherever it sits; a
//! subtree with none is `empty`; any other subtree is a node. The shape
//! depends only on the set of keys, so each state has one root. Hashed keys
//! put each leaf about log2(n) + 1 levels deep whatever account IDs or
//! signer keys the operator picks, so an opening costs about that many
//! hashes. Signer records live in the tree, not in the meta, so a batch
//! hashes only the signers it touches (state v3 hashed every signer's record
//! into both commitments on every batch: 10.6M cycles at 1,024 signers).
//!
//! Why BLAKE3: inside the Jolt guest one BLAKE3 keyed64 call is 675 cycles,
//! against 2,105 for one SHA-256 compression and 3,058 for Keccak-f
//! (`docs/benchmarks.md`), and every hash here is exactly one call.
//!
//! Security. Each hash is BLAKE3 in its standard keyed mode over one fixed
//! 64-byte block, with a public key per domain. Keyed BLAKE3 is a PRF and,
//! with a public key, a collision-resistant hash as strong as BLAKE3 itself;
//! different keys make the three domains independent functions, so a leaf
//! cannot collide with a node or a key without a BLAKE3 collision across
//! keys, which is as hard as one under a single key (the key is the
//! compression's chaining value, like an IV). Accounts and signers use
//! separate key and leaf domains, so neither kind can stand for the other.
//! Every input has a fixed
//! length and an injective layout, so equal hashes of different trees imply
//! a collision in one call. `empty` = 0^32 would need a BLAKE3 preimage of
//! zero. 128-bit collision security, the same as SHA-256's.

use alloc::vec::Vec;

use crate::hash::{keyed64, keyed64_digests, keyed64_pair, Digest, Hash};
use crate::state::{Spend, ACCOUNT_FLAGS_ALL};

/// BLAKE3("arbor/state-key/v3"): the key that derives account keys.
pub const KEY_KEY: Hash = [
    0xc3, 0xf8, 0xb0, 0xd0, 0x43, 0xbc, 0x6d, 0xd2, 0xaa, 0x08, 0xce, 0x57, 0xea, 0xa1, 0x88, 0x78,
    0x92, 0x44, 0x69, 0x90, 0x8c, 0x45, 0xad, 0x80, 0xda, 0xdd, 0x4d, 0x70, 0x55, 0xb8, 0xf0, 0x67,
];
/// BLAKE3("arbor/state-leaf/v3"): the key for leaf hashes.
pub const LEAF_KEY: Hash = [
    0x52, 0x57, 0x52, 0xcd, 0x83, 0x76, 0x6c, 0xb1, 0x5e, 0xa3, 0x37, 0x4b, 0xc5, 0x0a, 0xbc, 0x22,
    0x7e, 0x40, 0x6a, 0x2c, 0xd4, 0x82, 0x78, 0x63, 0xe2, 0xbd, 0xcc, 0xc6, 0x9c, 0x6a, 0x7c, 0xb1,
];
/// BLAKE3("arbor/state-node/v3"): the key for node hashes.
pub const NODE_KEY: Hash = [
    0xd1, 0xad, 0xfb, 0x66, 0xfa, 0xfd, 0x4c, 0x40, 0x87, 0x05, 0x67, 0x82, 0xef, 0xc1, 0xf6, 0xd5,
    0x0a, 0xfb, 0xa4, 0x23, 0x8f, 0x78, 0x55, 0x8e, 0x42, 0x50, 0x65, 0x3e, 0x5a, 0xcc, 0xc8, 0x18,
];
/// BLAKE3("arbor/state-signer-key/v4"): the key that derives signer keys.
pub const SIGNER_KEY_KEY: Hash = [
    0x6a, 0x03, 0xf3, 0x12, 0xed, 0x09, 0xe2, 0xc7, 0x94, 0x68, 0x1a, 0x59, 0x15, 0xfc, 0xb8, 0x67,
    0xeb, 0x6a, 0x24, 0xd2, 0x02, 0x41, 0xb1, 0xfe, 0xc3, 0x4a, 0x08, 0x4c, 0xb5, 0xd1, 0x83, 0x7d,
];
/// BLAKE3("arbor/state-signer-leaf/v4"): the key for signer leaf hashes.
pub const SIGNER_LEAF_KEY: Hash = [
    0x89, 0x4d, 0x4b, 0x90, 0x07, 0xb6, 0x18, 0x95, 0x23, 0xa6, 0x4f, 0x86, 0x12, 0x7f, 0x82, 0x6a,
    0xa4, 0xc4, 0x4f, 0xfa, 0xce, 0x5b, 0x38, 0xf0, 0x7d, 0xfa, 0xd3, 0xdf, 0x7c, 0x95, 0x22, 0x94,
];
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
        assert!(self.present());
        let mut block = [0u8; 64];
        block[..8].copy_from_slice(&self.account.to_le_bytes());
        block[8..16].copy_from_slice(&self.balance.to_le_bytes());
        block[16] = self.flags;
        keyed64(&LEAF_KEY, &block)
    }

    /// Whether the account is in the tree: it has a balance or a flag.
    pub fn present(&self) -> bool {
        self.balance != 0 || self.flags != 0
    }
}

/// One signer's record: its last sequence number and its spending. A signer
/// with neither is absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignerLeaf {
    pub signer: [u8; 32],
    /// The last sequence number it used, on a manifest or a signed entry.
    pub seq: u64,
    pub spend: Spend,
}

impl SignerLeaf {
    /// The absent record of `signer`.
    pub fn absent(signer: [u8; 32]) -> SignerLeaf {
        SignerLeaf {
            signer,
            seq: 0,
            spend: Spend::default(),
        }
    }

    pub fn key(&self) -> Hash {
        signer_key_of(&self.signer)
    }

    pub fn hash(&self) -> Hash {
        assert!(self.present() && self.canonical());
        let mut block = [0u8; 64];
        block[..32].copy_from_slice(&self.signer);
        block[32..40].copy_from_slice(&self.seq.to_le_bytes());
        // Bytes 40..48: approval_seq, reserved as 0 until approval manifests ship.
        block[48..56].copy_from_slice(&self.spend.period.to_le_bytes());
        block[56..64].copy_from_slice(&self.spend.spent.to_le_bytes());
        keyed64(&SIGNER_LEAF_KEY, &block)
    }

    pub fn present(&self) -> bool {
        self.seq != 0 || self.spend.spent != 0
    }

    /// No spending means no period, so each record has one encoding.
    pub fn canonical(&self) -> bool {
        self.spend.spent != 0 || self.spend.period == 0
    }
}

pub fn signer_key_of(signer: &[u8; 32]) -> Hash {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(signer);
    keyed64(&SIGNER_KEY_KEY, &block)
}

/// A leaf of the state tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeLeaf {
    Account(AccountLeaf),
    Signer(SignerLeaf),
}

impl TreeLeaf {
    pub fn key(&self) -> Hash {
        match self {
            TreeLeaf::Account(leaf) => leaf.key(),
            TreeLeaf::Signer(leaf) => leaf.key(),
        }
    }

    pub fn hash(&self) -> Hash {
        match self {
            TreeLeaf::Account(leaf) => leaf.hash(),
            TreeLeaf::Signer(leaf) => leaf.hash(),
        }
    }

    pub fn present(&self) -> bool {
        match self {
            TreeLeaf::Account(leaf) => leaf.present(),
            TreeLeaf::Signer(leaf) => leaf.present(),
        }
    }

    /// Whether the record has its one encoding: known flags only, and no
    /// period without spending.
    pub fn canonical(&self) -> bool {
        match self {
            TreeLeaf::Account(leaf) => leaf.flags & !ACCOUNT_FLAGS_ALL == 0,
            TreeLeaf::Signer(leaf) => leaf.canonical(),
        }
    }
}

pub fn key_of(account: u64) -> Hash {
    let mut block = [0u8; 64];
    block[..8].copy_from_slice(&account.to_le_bytes());
    keyed64(&KEY_KEY, &block)
}

pub fn hash_node(left: &Hash, right: &Hash) -> Hash {
    keyed64_pair(&NODE_KEY, left, right)
}

const NODE_KEY_DIGEST: Digest = Digest(NODE_KEY);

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
    Leaf(Digest),
    /// Two or more accounts.
    Node(Digest),
}

impl Subtree {
    pub fn hash(&self) -> Hash {
        self.digest().0
    }

    fn digest(&self) -> Digest {
        match self {
            Subtree::Empty => Digest(ACCOUNTS_ROOT_EMPTY),
            Subtree::Leaf(digest) | Subtree::Node(digest) => *digest,
        }
    }
}

/// The parent of two sibling subtrees. A parent holding one account
/// collapses to that account's leaf, and one holding none is empty.
pub fn combine(left: Subtree, right: Subtree) -> Subtree {
    match (left, right) {
        (Subtree::Empty, Subtree::Empty) => Subtree::Empty,
        (Subtree::Empty, Subtree::Leaf(digest)) | (Subtree::Leaf(digest), Subtree::Empty) => {
            Subtree::Leaf(digest)
        }
        _ => Subtree::Node(keyed64_digests(
            &NODE_KEY_DIGEST,
            &left.digest(),
            &right.digest(),
        )),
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
pub fn subtree(keyed: &[(Hash, Hash)], depth: u32) -> Subtree {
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
                1 => results.push(Subtree::Leaf(Digest(keyed[lo].1))),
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
                results.push(combine(left, right));
            }
        }
    }
    assert!(tasks.is_empty());
    assert_eq!(results.len(), 1);
    results[0]
}

/// The root over `leaves`, in any order.
pub fn root(leaves: &[TreeLeaf]) -> Hash {
    let mut keyed: Vec<(Hash, Hash)> = leaves.iter().map(|l| (l.key(), l.hash())).collect();
    keyed.sort_unstable_by_key(|k| k.0);
    subtree(&keyed, 0).hash()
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

    fn root(leaves: &[AccountLeaf]) -> Hash {
        let leaves: Vec<TreeLeaf> = leaves.iter().copied().map(TreeLeaf::Account).collect();
        super::root(&leaves)
    }

    /// The definition by brute force, independent of the task stack: hash
    /// every depth bottom-up over prefixes. Only for keys that differ within
    /// `depth_max` bits, which the small test sets below do.
    fn reference(leaves: &[AccountLeaf], depth_max: u32) -> Hash {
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
                    hash_node(&child(false), &child(true))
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

    fn hex(hash: &Hash) -> std::string::String {
        hash.iter().map(|b| std::format!("{b:02x}")).collect()
    }

    #[test]
    fn known_answers_match_an_independent_implementation() {
        // Vectors from .amp/in/orb-backup/kat_state_v3.py, a Python model of
        // the module docs using the `blake3` package.
        for (key, context) in [
            (KEY_KEY, "arbor/state-key/v3"),
            (LEAF_KEY, "arbor/state-leaf/v3"),
            (NODE_KEY, "arbor/state-node/v3"),
            (SIGNER_KEY_KEY, "arbor/state-signer-key/v4"),
            (SIGNER_LEAF_KEY, "arbor/state-signer-leaf/v4"),
        ] {
            assert_eq!(
                &key,
                blake3::hash(context.as_bytes()).as_bytes(),
                "{context}"
            );
        }
        assert_eq!(
            hex(&key_of(0)),
            "cda765839d3b4a0a68a36d3eba875e8bc1a62d36a83cce47064b05f14214d179"
        );
        assert_eq!(
            hex(&leaf(1, 10).hash()),
            "2cbea075dcd384c84a72c5d819aa143c08b05580bf8c1408cb443a9933a0ead0"
        );
        let four = [
            leaf(1, 10),
            AccountLeaf {
                account: 2,
                balance: -5,
                flags: 1,
            },
            leaf(3, 7),
            AccountLeaf {
                account: 1000,
                balance: 0,
                flags: 1,
            },
        ];
        assert_eq!(
            hex(&root(&four)),
            "9e92ff09f86e1d0fd62fff948406d6435855c22977284a4df8e5c72c576c0baf"
        );
        let forty: Vec<AccountLeaf> = (0..40u64)
            .map(|a| AccountLeaf {
                account: a,
                balance: a as i64 + 1,
                flags: (a % 2) as u8,
            })
            .collect();
        assert_eq!(
            hex(&root(&forty)),
            "b60c4d79ede5b6920493b0977157127436b5ed2b1674eec1cb1864b87e30d3a3"
        );
    }

    #[test]
    fn native_keyed64_matches_the_jolt_inline() {
        // The guest runs Jolt's BLAKE3_KEYED64 inline; natively we use the
        // blake3 crate. The inline's host model must agree on every input.
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..64 {
            let mut bytes = [0u8; 96];
            for b in bytes.iter_mut() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = x as u8;
            }
            let key: Hash = bytes[..32].try_into().unwrap();
            let block: [u8; 64] = bytes[32..].try_into().unwrap();
            let left = jolt_inlines_blake3::AlignedHash32(block[..32].try_into().unwrap());
            let right = jolt_inlines_blake3::AlignedHash32(block[32..].try_into().unwrap());
            let mut inline = jolt_inlines_blake3::AlignedHash32(key);
            jolt_inlines_blake3::blake3_keyed64(&left, &right, &mut inline);
            assert_eq!(crate::hash::keyed64(&key, &block), inline.0);
        }
    }
}
