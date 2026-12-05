use crate::{Hash, HASH_BYTES};

/// SHA-256 over the concatenation of `parts`. Uses the Jolt inline on RISC-V
/// targets (guest) and the `sha2` crate on all other targets (host).
pub(crate) fn sha256_parts(parts: &[&[u8]]) -> Hash {
    #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
    {
        let mut hasher = jolt_inlines_sha2::Sha256::new();
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize()
    }
    #[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
    {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        for part in parts {
            hasher.update(part);
        }
        let mut out = [0u8; HASH_BYTES];
        out.copy_from_slice(&hasher.finalize());
        out
    }
}

/// RFC 6962 internal node hash: SHA256(0x01 || left || right).
pub fn hash_node(left: &Hash, right: &Hash) -> Hash {
    let mut preimage = [0u8; 1 + 2 * HASH_BYTES];
    preimage[0] = 0x01;
    preimage[1..1 + HASH_BYTES].copy_from_slice(left);
    preimage[1 + HASH_BYTES..].copy_from_slice(right);
    sha256_parts(&[&preimage])
}

/// RFC 6962 leaf hash: SHA256(0x00 || data). Streams `data` so the guest
/// does not copy each leaf into a new buffer.
pub fn hash_rfc6962_leaf(data: &[u8]) -> Hash {
    sha256_parts(&[&[0x00], data])
}

/// Domain separator for entry commitments. Fixed length, as is the nonce, so
/// `domain || nonce || entry` parses one way.
pub const LEAF_COMMITMENT_DOMAIN: &[u8; 13] = b"arbor/leaf/v1";

/// Random bytes that hide an entry inside its commitment.
pub type Nonce = [u8; 32];

/// The leaf a committed-mode log stores for `entry`:
/// SHA-256(`LEAF_COMMITMENT_DOMAIN` || nonce || entry).
///
/// Hiding: with a uniformly random nonce the leaf reveals nothing about the
/// entry, even a guessable one. Binding: opening one leaf to two entries
/// needs a SHA-256 collision.
pub fn commit_entry(nonce: &Nonce, entry: &[u8]) -> Hash {
    sha256_parts(&[LEAF_COMMITMENT_DOMAIN, nonce, entry])
}

/// Root of an empty tree (0 leaves): SHA-256("") per RFC 6962 section 2.1.
pub fn empty_tree_root() -> Hash {
    sha256_parts(&[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commitment_is_domain_separated_sha256() {
        use sha2::{Digest, Sha256};
        let nonce = [7u8; 32];
        let mut preimage = b"arbor/leaf/v1".to_vec();
        preimage.extend_from_slice(&nonce);
        preimage.extend_from_slice(b"entry");
        let expected: Hash = Sha256::digest(&preimage).into();
        assert_eq!(commit_entry(&nonce, b"entry"), expected);
        // Different nonce, different leaf; and never the plain leaf hash.
        assert_ne!(commit_entry(&[8u8; 32], b"entry"), expected);
        assert_ne!(commit_entry(&nonce, b"entry"), hash_rfc6962_leaf(b"entry"));
    }

    #[test]
    fn known_answers() {
        // SHA-256("") and SHA-256(0x00), the RFC 6962 empty-tree root and
        // the hash of an empty leaf.
        let hex = |h: Hash| {
            h.iter()
                .map(|b| alloc::format!("{b:02x}"))
                .collect::<alloc::string::String>()
        };
        assert_eq!(
            hex(empty_tree_root()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(hash_rfc6962_leaf(b"")),
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
        );
    }
}
