//! Append proof format v2: a public statement, a private witness, and the
//! proof bundle a verifier receives.
//!
//! The guest program reads an [`AppendWitness`] as a Jolt private input and
//! commits only to an [`AppendStatement`]. An auditor verifies that the log
//! grew from `(root_old, tree_size_old)` to `(root_new, tree_size_new)`
//! without seeing the old frontier or any new leaf.

use alloc::vec::Vec;
use core::fmt;
use serde::{Deserialize, Serialize};

use crate::compact_merkle::CompactRange;
use crate::Hash;

/// Version of the public statement and proof format. Version 1 shipped the
/// frontier and every new leaf in plain text; version 2 hides both.
pub const APPEND_STATEMENT_VERSION: u32 = 2;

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
    pub policy_bytes: Vec<u8>,
    /// Policy state before the batch (`arbor_policy::State::encode`).
    pub state_before: Vec<u8>,
    pub salt_before: Hash,
    pub salt_after: Hash,
    pub window_not_before: u64,
    pub window_not_after: u64,
}

/// The prover's private input: the old frontier, the new leaves, and the
/// optional policy inputs.
///
/// Never send this to a verifier. Its `Debug` output omits leaf contents,
/// state, and salts so they do not leak into logs.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppendWitness {
    /// Compact range of the old tree: subtree roots, largest first.
    pub frontier_old: Vec<Hash>,
    /// Leaf count of the old tree.
    pub tree_size_old: u64,
    /// Leaf data to append, in log order. Encoded as byte strings, which
    /// the guest decodes with one copy per leaf instead of one call per byte.
    #[serde(with = "leaves_as_bytes")]
    pub leaves_new: Vec<Vec<u8>>,
    /// Policy inputs; `None` appends without a policy check.
    pub policy: Option<PolicyWitness>,
}

impl fmt::Debug for AppendWitness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppendWitness")
            .field("frontier_old_len", &self.frontier_old.len())
            .field("tree_size_old", &self.tree_size_old)
            .field("leaves_new_count", &self.leaves_new.len())
            .field("policy", &self.policy.is_some())
            .finish()
    }
}

/// Serde for `Vec<Vec<u8>>` that encodes each leaf as a byte string.
///
/// Postcard writes a byte string and a `u8` sequence identically (length,
/// then the bytes), and serde_json writes both as a number array, so this
/// changes decoding speed, not the encoding.
mod leaves_as_bytes {
    use alloc::vec::Vec;
    use serde::{Deserialize, Deserializer, Serializer};
    use serde_bytes::{ByteBuf, Bytes};

    pub fn serialize<S: Serializer>(leaves: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(leaves.iter().map(|leaf| Bytes::new(leaf)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Vec<u8>>, D::Error> {
        let leaves: Vec<ByteBuf> = Vec::deserialize(deserializer)?;
        Ok(leaves.into_iter().map(ByteBuf::into_vec).collect())
    }
}

/// Why a witness cannot produce a statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppendError {
    /// The frontier length is not the popcount of `tree_size_old`.
    FrontierShape,
    /// The batch exceeds [`APPEND_BATCH_LEAVES_MAX`] or overflows `u64`.
    BatchTooLarge,
}

/// Append the witness's leaves to the tree its frontier describes and return
/// the statement, with `policy` left `None`; the guest fills it in after its
/// policy check.
///
/// The old root is computed from the private frontier, so the statement
/// binds the frontier to `root_old`: a prover who invents a different
/// history gets a different `root_old` (barring a SHA-256 collision), and
/// a verifier who expects the real one rejects the proof.
pub fn apply_append(witness: &AppendWitness) -> Result<AppendStatement, AppendError> {
    let tree_size_old = witness.tree_size_old;
    if witness.frontier_old.len() != tree_size_old.count_ones() as usize {
        return Err(AppendError::FrontierShape);
    }
    let leaves_appended_count = witness.leaves_new.len() as u64;
    if leaves_appended_count > APPEND_BATCH_LEAVES_MAX {
        return Err(AppendError::BatchTooLarge);
    }
    let tree_size_new = tree_size_old
        .checked_add(leaves_appended_count)
        .ok_or(AppendError::BatchTooLarge)?;

    let mut compact = CompactRange::from_parts(witness.frontier_old.clone(), tree_size_old);
    let root_old = compact.root();
    for leaf in &witness.leaves_new {
        compact.append(leaf);
    }
    assert_eq!(compact.size(), tree_size_new);
    assert!(tree_size_new >= tree_size_old);

    Ok(AppendStatement {
        version: APPEND_STATEMENT_VERSION,
        root_old,
        root_new: compact.root(),
        tree_size_old,
        tree_size_new,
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

    fn witness_after(prefix_count: u8, leaves_new: Vec<Vec<u8>>) -> AppendWitness {
        let mut compact = CompactRange::new();
        for i in 0..prefix_count {
            compact.append(&[i]);
        }
        AppendWitness {
            frontier_old: compact.frontier().to_vec(),
            tree_size_old: compact.size(),
            leaves_new,
            policy: None,
        }
    }

    #[test]
    fn statement_matches_tree_built_from_scratch() {
        // Three old leaves, two new: roots computed by hand per RFC 6962.
        let witness = witness_after(3, vec![vec![3], vec![4]]);
        let statement = apply_append(&witness).unwrap();

        let h = |b: u8| hash_rfc6962_leaf(&[b]);
        let root_old = hash_node(&hash_node(&h(0), &h(1)), &h(2));
        let left = hash_node(&hash_node(&h(0), &h(1)), &hash_node(&h(2), &h(3)));
        let root_new = hash_node(&left, &h(4));
        assert_eq!(statement.version, APPEND_STATEMENT_VERSION);
        assert_eq!(statement.root_old, root_old);
        assert_eq!(statement.root_new, root_new);
        assert_eq!((statement.tree_size_old, statement.tree_size_new), (3, 5));
        assert_eq!(statement.policy, None);
    }

    #[test]
    fn empty_batch_keeps_root() {
        let witness = witness_after(0, vec![]);
        let statement = apply_append(&witness).unwrap();
        assert_eq!(statement.root_old, empty_tree_root());
        assert_eq!(statement.root_new, empty_tree_root());
        assert_eq!(statement.leaves_appended_count(), 0);
    }

    #[test]
    fn forged_frontier_changes_old_root() {
        let honest = witness_after(5, vec![b"x".to_vec()]);
        let mut forged = honest.clone();
        forged.frontier_old[1][0] ^= 1;
        let honest_statement = apply_append(&honest).unwrap();
        let forged_statement = apply_append(&forged).unwrap();
        assert_ne!(honest_statement.root_old, forged_statement.root_old);
        assert_ne!(honest_statement.root_new, forged_statement.root_new);
    }

    #[test]
    fn frontier_shape_is_checked() {
        let mut witness = witness_after(5, vec![]);
        witness.frontier_old.pop();
        assert_eq!(apply_append(&witness), Err(AppendError::FrontierShape));
    }

    #[test]
    fn statement_holds_only_public_fields() {
        // Exhaustive destructuring: adding a field to the public statement
        // fails to compile here, so it cannot happen without review.
        let witness = witness_after(2, vec![b"private".to_vec()]);
        let statement = apply_append(&witness).unwrap();
        let AppendStatement {
            version: _,
            root_old: _,
            root_new: _,
            tree_size_old: _,
            tree_size_new: _,
            policy: _,
        } = statement;
        let PolicyStatement {
            policy_id: _,
            state_before: _,
            state_after: _,
            window_not_before: _,
            window_not_after: _,
            entry_count: _,
        } = PolicyStatement {
            policy_id: [0; 32],
            state_before: [0; 32],
            state_after: [0; 32],
            window_not_before: 0,
            window_not_after: 0,
            entry_count: 0,
        };

        let proof = AppendProof::new(statement, vec![0xAA; 8]);
        let json = serde_json::to_string(&proof).unwrap();
        assert!(!json.contains("leaves"), "{json}");
        assert!(!json.contains("frontier"), "{json}");
        // b"private" as JSON bytes would be [112,114,105,...].
        assert!(!json.contains("112,114,105"), "{json}");
    }

    #[test]
    fn version_1_bundle_with_plaintext_leaves_is_rejected() {
        let v1 = r#"{"input":{"frontier":[],"tree_size":0,"new_leaves":[[1]]},
            "output":{"old_root":[],"new_root":[],"old_size":0,"new_size":1},
            "proof_bytes":[]}"#;
        assert!(serde_json::from_str::<AppendProof>(v1).is_err());

        // Extra fields cannot ride along with a v2 bundle either.
        let statement = apply_append(&witness_after(0, vec![])).unwrap();
        let mut value = serde_json::to_value(AppendProof::new(statement, vec![])).unwrap();
        value["leaves_new"] = serde_json::json!([[1, 2, 3]]);
        assert!(serde_json::from_value::<AppendProof>(value).is_err());
    }

    #[test]
    fn leaves_encode_like_plain_byte_vectors() {
        #[derive(Serialize)]
        struct Plain<'a> {
            frontier_old: &'a [Hash],
            tree_size_old: u64,
            leaves_new: &'a [Vec<u8>],
            policy: Option<PolicyWitness>,
        }
        let witness = witness_after(3, vec![vec![], vec![7; 200], b"abc".to_vec()]);
        let plain = Plain {
            frontier_old: &witness.frontier_old,
            tree_size_old: witness.tree_size_old,
            leaves_new: &witness.leaves_new,
            policy: None,
        };
        assert_eq!(
            serde_json::to_string(&witness).unwrap(),
            serde_json::to_string(&plain).unwrap()
        );
        let json = serde_json::to_vec(&witness).unwrap();
        assert_eq!(
            serde_json::from_slice::<AppendWitness>(&json).unwrap(),
            witness
        );
    }

    #[test]
    fn witness_debug_hides_leaves() {
        let witness = witness_after(1, vec![b"secret-entry".to_vec()]);
        let text = alloc::format!("{witness:?}");
        assert!(!text.contains("[115, 101"), "{text}"); // b"se" as decimal bytes
        assert!(text.contains("leaves_new_count: 1"), "{text}");
    }
}
