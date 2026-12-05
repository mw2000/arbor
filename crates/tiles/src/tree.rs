//! Sans-IO Merkle tree arithmetic over tiles.
//!
//! Every hash an RFC 6962 proof needs is the Merkle Tree Hash of a range
//! `[lo, hi)` of leaves. [`plan_tiles`] lists the tiles that cover a set of
//! ranges, and [`hash_ranges`] computes the range hashes once those tiles are
//! fetched. The caller does the fetching, so this module has no I/O, clock,
//! or randomness and runs the same in tests, the simulator, and production.

use std::collections::{BTreeMap, BTreeSet};

use arbor_core::{hash_node, Hash};

use crate::tile::{TileId, TILE_HEIGHT, TILE_LEVEL_MAX, TILE_WIDTH};

/// Most leaf ranges one plan may cover (a proof plus its checks).
pub const RANGES_PER_PLAN_MAX: usize = 4 * 64 + 2;
/// Most distinct tiles one plan may need. Each range touches at most two
/// tiles per level, and neighbouring ranges share most of them.
pub const TILES_PER_PLAN_MAX: usize = 2 * RANGES_PER_PLAN_MAX;

/// A range of leaves `[lo, hi)`.
pub type LeafRange = (u64, u64);

/// A complete subtree: `2^height` leaves starting at `index * 2^height`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct NodeId {
    pub height: u8,
    pub index: u64,
}

/// Where a complete subtree's hash comes from: `count` consecutive hashes
/// starting at `offset` in a tile, combined as a perfect tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TileSlice {
    level: u8,
    tile_index: u64,
    offset: usize,
    count: usize,
}

impl NodeId {
    fn tile_slice(&self) -> TileSlice {
        assert!(self.height <= 63);
        let level = self.height / TILE_HEIGHT as u8;
        let height_in_tile = u32::from(self.height % TILE_HEIGHT as u8);
        assert!(level <= TILE_LEVEL_MAX);
        let first = self.index << height_in_tile;
        assert_eq!(first >> height_in_tile, self.index, "node index overflows");
        let count = 1usize << height_in_tile;
        let offset = (first % TILE_WIDTH) as usize;
        assert!(offset + count <= TILE_WIDTH as usize);
        TileSlice {
            level,
            tile_index: first / TILE_WIDTH,
            offset,
            count,
        }
    }
}

/// Split the range `[lo, hi)` into complete subtrees, left to right.
///
/// `lo` must be a multiple of a power of two at least `hi - lo`, which holds
/// for every RFC 6962 subtree and for every prefix `[0, n)`.
pub fn range_nodes(lo: u64, hi: u64) -> Vec<NodeId> {
    assert!(lo < hi);
    let mut nodes = Vec::with_capacity(64);
    let mut cursor = lo;
    for _ in 0..64 {
        if cursor == hi {
            break;
        }
        let remaining = hi - cursor;
        let height = 63 - remaining.leading_zeros();
        let size = 1u64 << height;
        assert_eq!(cursor % size, 0, "range [{lo}, {hi}) is not a subtree");
        nodes.push(NodeId {
            height: height as u8,
            index: cursor / size,
        });
        cursor += size;
    }
    assert_eq!(cursor, hi);
    assert!(!nodes.is_empty());
    nodes
}

/// The ranges whose hashes form the RFC 6962 inclusion proof (PATH) for
/// `leaf_index` in a tree of `tree_size`, bottom-up.
pub fn inclusion_ranges(leaf_index: u64, tree_size: u64) -> Vec<LeafRange> {
    assert!(leaf_index < tree_size);
    let mut ranges = Vec::with_capacity(64);
    let (mut lo, mut hi) = (0u64, tree_size);
    for _ in 0..64 {
        let size = hi - lo;
        if size == 1 {
            break;
        }
        let split = lo + largest_power_of_two_below(size);
        if leaf_index < split {
            ranges.push((split, hi));
            hi = split;
        } else {
            ranges.push((lo, split));
            lo = split;
        }
    }
    assert_eq!(hi - lo, 1);
    assert_eq!(lo, leaf_index);
    ranges.reverse();
    ranges
}

/// The ranges whose hashes form the RFC 6962 consistency proof (PROOF) from
/// `size_old` to `size_new`, in proof order. Empty when either tree is empty
/// or the sizes are equal.
pub fn consistency_ranges(size_old: u64, size_new: u64) -> Vec<LeafRange> {
    assert!(size_old <= size_new);
    let mut ranges = Vec::with_capacity(64);
    if size_old == 0 || size_old == size_new {
        return ranges;
    }
    let (mut lo, mut hi) = (0u64, size_new);
    let mut complete = true; // RFC 6962 SUBPROOF's `b` flag.
    for _ in 0..=64 {
        let size = hi - lo;
        let old = size_old - lo;
        if old == size {
            if !complete {
                ranges.push((lo, hi));
            }
            break;
        }
        let split = lo + largest_power_of_two_below(size);
        if size_old <= split {
            ranges.push((split, hi));
            hi = split;
        } else {
            ranges.push((lo, split));
            lo = split;
            complete = false;
        }
    }
    assert!(!ranges.is_empty());
    ranges.reverse();
    ranges
}

fn largest_power_of_two_below(n: u64) -> u64 {
    assert!(n >= 2);
    1u64 << (63 - (n - 1).leading_zeros())
}

/// The tiles, as they exist in a tree of `tree_size`, holding every hash
/// needed for `ranges`. Every range must lie within `[0, tree_size)`.
pub fn plan_tiles(ranges: &[LeafRange], tree_size: u64) -> BTreeSet<TileId> {
    assert!(ranges.len() <= RANGES_PER_PLAN_MAX);
    let mut tiles = BTreeSet::new();
    for &(lo, hi) in ranges {
        assert!(hi <= tree_size);
        for node in range_nodes(lo, hi) {
            let slice = node.tile_slice();
            let tile = TileId::for_tree_size(slice.level, slice.tile_index, tree_size)
                .expect("a complete subtree lies in an existing tile");
            assert!(slice.offset + slice.count <= usize::from(tile.width));
            tiles.insert(tile);
        }
    }
    assert!(tiles.len() <= TILES_PER_PLAN_MAX);
    tiles
}

/// Compute the hash of each range from fetched tiles, keyed by the tile IDs
/// [`plan_tiles`] returned. A tile may hold more hashes than its ID's width
/// (a full tile fetched in place of a partial one).
pub fn hash_ranges(ranges: &[LeafRange], tiles: &BTreeMap<TileId, Vec<Hash>>) -> Vec<Hash> {
    let mut hashes = Vec::with_capacity(ranges.len());
    for &(lo, hi) in ranges {
        let nodes = range_nodes(lo, hi);
        let mut node_hashes = Vec::with_capacity(nodes.len());
        for node in nodes {
            node_hashes.push(node_hash(node, tiles));
        }
        hashes.push(fold_right(&node_hashes));
    }
    assert_eq!(hashes.len(), ranges.len());
    hashes
}

fn node_hash(node: NodeId, tiles: &BTreeMap<TileId, Vec<Hash>>) -> Hash {
    let slice = node.tile_slice();
    let (_, tile) = tiles
        .range(
            TileId {
                level: slice.level,
                index: slice.tile_index,
                width: 0,
            }..,
        )
        .next()
        .filter(|(id, _)| id.level == slice.level && id.index == slice.tile_index)
        .expect("tile was planned and fetched");
    assert!(slice.offset + slice.count <= tile.len());
    perfect_root(&tile[slice.offset..slice.offset + slice.count])
}

/// Root of a perfect tree over `hashes` (a power of two of them, at most 128).
fn perfect_root(hashes: &[Hash]) -> Hash {
    assert!(hashes.len().is_power_of_two());
    assert!(hashes.len() <= TILE_WIDTH as usize / 2);
    let mut layer = hashes.to_vec();
    for _ in 0..TILE_HEIGHT {
        if layer.len() == 1 {
            break;
        }
        let (pairs, rest) = layer.as_chunks::<2>();
        assert!(rest.is_empty());
        layer = pairs
            .iter()
            .map(|[left, right]| hash_node(left, right))
            .collect();
    }
    assert_eq!(layer.len(), 1);
    layer[0]
}

/// Combine complete subtrees, left to right, the way RFC 6962 does: the
/// right-most pair first.
fn fold_right(node_hashes: &[Hash]) -> Hash {
    let (last, rest) = node_hashes.split_last().expect("at least one node");
    rest.iter()
        .rev()
        .fold(*last, |right, left| hash_node(left, &right))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arbor_core::{hash_rfc6962_leaf, verify_consistency, verify_inclusion, CompactRange};

    /// Hashes of every level-0..=1 tile for a tree of `n` leaves `[i as u8, i >> 8 as u8]`.
    fn tiles_for(n: u64) -> (Vec<Hash>, BTreeMap<TileId, Vec<Hash>>) {
        let leaves: Vec<Hash> = (0..n)
            .map(|i| hash_rfc6962_leaf(&i.to_be_bytes()))
            .collect();
        let mut tiles = BTreeMap::new();
        let mut level_hashes = leaves.clone();
        for level in 0..=TILE_LEVEL_MAX {
            if level_hashes.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for (index, chunk) in level_hashes.chunks(TILE_WIDTH as usize).enumerate() {
                let id = TileId {
                    level,
                    index: index as u64,
                    width: chunk.len() as u16,
                };
                tiles.insert(id, chunk.to_vec());
                if chunk.len() == TILE_WIDTH as usize {
                    next.push(fold_right(&[
                        perfect_root(&chunk[..128]),
                        perfect_root(&chunk[128..]),
                    ]));
                }
            }
            level_hashes = next;
        }
        (leaves, tiles)
    }

    fn root_of(n: u64) -> Hash {
        let mut range = CompactRange::new();
        for i in 0..n {
            range.append(&i.to_be_bytes());
        }
        range.root()
    }

    #[test]
    fn range_hashes_match_compact_range_roots() {
        let size = 70_000;
        let (_, tiles) = tiles_for(size);
        for n in [
            1, 2, 3, 255, 256, 257, 511, 65_535, 65_536, 65_537, 69_999, 70_000,
        ] {
            let ranges = [(0, n)];
            let planned = plan_tiles(&ranges, size);
            let fetched: BTreeMap<_, _> =
                planned.iter().map(|id| (*id, tiles[id].clone())).collect();
            assert_eq!(hash_ranges(&ranges, &fetched), vec![root_of(n)], "size {n}");
        }
    }

    #[test]
    fn inclusion_proofs_verify_for_every_leaf_of_small_trees() {
        for size in 1..=40u64 {
            let (leaves, tiles) = tiles_for(size);
            let root = root_of(size);
            for index in 0..size {
                let proof = hash_ranges(&inclusion_ranges(index, size), &tiles);
                assert!(verify_inclusion(
                    index,
                    size,
                    &leaves[index as usize],
                    &proof,
                    &root
                ));
                // A neighbouring leaf must not verify at this index.
                let other = leaves[((index + 1) % size) as usize];
                if size > 1 {
                    assert!(!verify_inclusion(index, size, &other, &proof, &root));
                }
            }
        }
    }

    #[test]
    fn consistency_proofs_verify_for_every_pair_of_small_trees() {
        let (_, tiles) = tiles_for(40);
        for size_new in 1..=40u64 {
            let root_new = root_of(size_new);
            for size_old in 1..=size_new {
                let proof = hash_ranges(&consistency_ranges(size_old, size_new), &tiles);
                let root_old = root_of(size_old);
                assert!(verify_consistency(
                    size_old, size_new, &root_old, &root_new, &proof
                ));
                if size_old < size_new {
                    assert!(!verify_consistency(
                        size_old, size_new, &root_new, &root_new, &proof
                    ));
                }
            }
        }
    }

    #[test]
    fn proofs_across_tile_levels_verify() {
        let size = 70_000;
        let (leaves, tiles) = tiles_for(size);
        let root = root_of(size);
        for index in [0, 255, 256, 65_535, 65_536, 69_999] {
            let ranges = inclusion_ranges(index, size);
            let planned = plan_tiles(&ranges, size);
            assert!(
                planned.len() <= 8,
                "{} tiles for leaf {index}",
                planned.len()
            );
            let proof = hash_ranges(&ranges, &tiles);
            assert!(verify_inclusion(
                index,
                size,
                &leaves[index as usize],
                &proof,
                &root
            ));
        }
        for size_old in [1, 256, 257, 65_536, 65_537, 69_999] {
            let proof = hash_ranges(&consistency_ranges(size_old, size), &tiles);
            assert!(verify_consistency(
                size_old,
                size,
                &root_of(size_old),
                &root,
                &proof
            ));
        }
    }

    #[test]
    fn range_nodes_rejects_unaligned_ranges() {
        assert_eq!(
            range_nodes(0, 5),
            vec![
                NodeId {
                    height: 2,
                    index: 0
                },
                NodeId {
                    height: 0,
                    index: 4
                }
            ]
        );
        assert!(std::panic::catch_unwind(|| range_nodes(1, 3)).is_err());
    }
}
