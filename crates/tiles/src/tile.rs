//! Tile and entry bundle addressing and parsing (<https://c2sp.org/tlog-tiles>,
//! <https://c2sp.org/static-ct-api>).
//!
//! A tile at level `L` holds up to 256 consecutive hashes of complete
//! subtrees of height `8 * L`. Entry bundles hold the entries behind the
//! level 0 tile with the same index.

use arbor_core::{Hash, HASH_BYTES};

/// Tile height in tree levels: each tile is a subtree of height 8.
pub const TILE_HEIGHT: u32 = 8;
/// Hashes in a full tile, and entries in a full bundle.
pub const TILE_WIDTH: u64 = 1 << TILE_HEIGHT;
/// Highest tile level a tree of up to `2^64 - 1` leaves can have.
pub const TILE_LEVEL_MAX: u8 = 7;
/// Bytes in a full hash tile.
pub const HASH_TILE_BYTES_MAX: usize = TILE_WIDTH as usize * HASH_BYTES;
/// Largest entry bundle accepted. A tlog-tiles bundle of 256 maximal entries
/// is 256 * (2 + 65535) bytes, about 16.8 MB; Static CT bundles are bounded
/// by the same limit.
pub const ENTRY_BUNDLE_BYTES_MAX: usize = 32 * 1024 * 1024;
/// Largest checkpoint fetched.
pub const CHECKPOINT_BYTES_MAX: usize = crate::note::NOTE_BYTES_MAX;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TileError {
    #[error("hash tile is {size} bytes; expected {expected}")]
    HashTileSize { size: usize, expected: usize },
    #[error("entry bundle is larger than {max} bytes")]
    BundleTooLarge { max: usize },
    #[error("entry bundle is truncated")]
    BundleTruncated,
    #[error("entry bundle has {found} entries; expected {expected}")]
    BundleWidth { found: usize, expected: usize },
    #[error("malformed Static CT data tile entry: {0}")]
    StaticCt(&'static str),
}

/// How a log encodes entry bundles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryFormat {
    /// tlog-tiles: big-endian uint16 length-prefixed entries at `tile/entries/<N>`.
    /// The leaf data is the entry.
    TlogTiles,
    /// Static CT API: `TileLeaf` structures at `tile/data/<N>`. The leaf data
    /// is the RFC 6962 `MerkleTreeLeaf` rebuilt from each `TileLeaf`.
    StaticCt,
}

/// A hash tile: level, index within the level, and width (1 to 256).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TileId {
    pub level: u8,
    pub index: u64,
    pub width: u16,
}

impl TileId {
    /// The tile at `level` and `index` as it exists in a tree of `tree_size`,
    /// or `None` if the tree has no hashes in it.
    pub fn for_tree_size(level: u8, index: u64, tree_size: u64) -> Option<TileId> {
        assert!(level <= TILE_LEVEL_MAX);
        let hashes_at_level = tree_size >> (TILE_HEIGHT * u32::from(level));
        let width = width_at(index, hashes_at_level)?;
        Some(TileId {
            level,
            index,
            width,
        })
    }

    pub fn is_full(&self) -> bool {
        u64::from(self.width) == TILE_WIDTH
    }

    /// This tile with full width.
    pub fn full(&self) -> TileId {
        TileId {
            width: TILE_WIDTH as u16,
            ..*self
        }
    }

    /// The path below the log prefix, such as `tile/1/x001/234.p/17`.
    pub fn path(&self) -> String {
        assert!(self.level <= TILE_LEVEL_MAX);
        assert!(self.width >= 1 && u64::from(self.width) <= TILE_WIDTH);
        format!("tile/{}/{}", self.level, index_path(self.index, self.width))
    }

    /// Parse a tile path produced by [`TileId::path`]. Strict: rejects leading
    /// zeros, bad digit groups, and widths outside 1 to 255 for partial tiles.
    pub fn parse_path(path: &str) -> Option<TileId> {
        let rest = path.strip_prefix("tile/")?;
        let (level, rest) = rest.split_once('/')?;
        let level_valid = matches!(level.len(), 1) && level.as_bytes()[0].is_ascii_digit();
        if !level_valid {
            return None;
        }
        let level: u8 = level.parse().ok()?;
        if level > TILE_LEVEL_MAX {
            return None;
        }
        let (index, width) = parse_index_path(rest)?;
        Some(TileId {
            level,
            index,
            width,
        })
    }
}

/// An entry bundle: index and width (1 to 256).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BundleId {
    pub index: u64,
    pub width: u16,
}

impl BundleId {
    /// The bundle at `index` as it exists in a tree of `tree_size`.
    pub fn for_tree_size(index: u64, tree_size: u64) -> Option<BundleId> {
        let width = width_at(index, tree_size)?;
        Some(BundleId { index, width })
    }

    pub fn is_full(&self) -> bool {
        u64::from(self.width) == TILE_WIDTH
    }

    pub fn full(&self) -> BundleId {
        BundleId {
            width: TILE_WIDTH as u16,
            ..*self
        }
    }

    pub fn path(&self, format: EntryFormat) -> String {
        assert!(self.width >= 1 && u64::from(self.width) <= TILE_WIDTH);
        let directory = match format {
            EntryFormat::TlogTiles => "entries",
            EntryFormat::StaticCt => "data",
        };
        format!("tile/{directory}/{}", index_path(self.index, self.width))
    }

    pub fn parse_path(path: &str, format: EntryFormat) -> Option<BundleId> {
        let prefix = match format {
            EntryFormat::TlogTiles => "tile/entries/",
            EntryFormat::StaticCt => "tile/data/",
        };
        let (index, width) = parse_index_path(path.strip_prefix(prefix)?)?;
        Some(BundleId { index, width })
    }
}

/// Width of tile `index` when its level has `count` hashes, or `None` if empty.
fn width_at(index: u64, count: u64) -> Option<u16> {
    let start = index.checked_mul(TILE_WIDTH)?;
    if start >= count {
        return None;
    }
    let width = (count - start).min(TILE_WIDTH);
    assert!(width >= 1);
    Some(width as u16)
}

/// `1234067` with width 17 becomes `x001/x234/067.p/17`.
fn index_path(index: u64, width: u16) -> String {
    let mut groups = [0u16; 7];
    let mut count = 0;
    let mut n = index;
    loop {
        groups[count] = (n % 1000) as u16;
        count += 1;
        n /= 1000;
        if n == 0 {
            break;
        }
    }
    let mut path = String::with_capacity(count * 5 + 6);
    for i in (0..count).rev() {
        if i > 0 {
            path.push_str(&format!("x{:03}/", groups[i]));
        } else {
            path.push_str(&format!("{:03}", groups[i]));
        }
    }
    if u64::from(width) < TILE_WIDTH {
        path.push_str(&format!(".p/{width}"));
    }
    path
}

fn parse_index_path(path: &str) -> Option<(u64, u16)> {
    let (index_part, width) = match path.split_once(".p/") {
        Some((index_part, width)) => {
            let canonical = !width.is_empty()
                && width.len() <= 3
                && width.bytes().all(|b| b.is_ascii_digit())
                && !width.starts_with('0');
            if !canonical {
                return None;
            }
            let width: u16 = width.parse().ok()?;
            if u64::from(width) >= TILE_WIDTH {
                return None;
            }
            (index_part, width)
        }
        None => (path, TILE_WIDTH as u16),
    };
    let groups: Vec<&str> = index_part.split('/').take(8).collect();
    if groups.len() > 7 {
        return None;
    }
    let mut index: u64 = 0;
    for (i, group) in groups.iter().enumerate() {
        let last = i == groups.len() - 1;
        let digits = if last {
            *group
        } else {
            group.strip_prefix('x')?
        };
        if digits.len() != 3 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        // Only the first group may be zero-free padding; a leading zero group
        // would make the encoding non-unique.
        if i == 0 && !last && digits == "000" {
            return None;
        }
        let value: u64 = digits.parse().ok()?;
        index = index.checked_mul(1000)?.checked_add(value)?;
    }
    Some((index, width))
}

/// Parse a hash tile of `width` hashes.
pub fn parse_hash_tile(bytes: &[u8], width: u16) -> Result<Vec<Hash>, TileError> {
    let expected = usize::from(width) * HASH_BYTES;
    assert!(expected <= HASH_TILE_BYTES_MAX);
    if bytes.len() != expected {
        return Err(TileError::HashTileSize {
            size: bytes.len(),
            expected,
        });
    }
    let (hashes, rest) = bytes.as_chunks::<HASH_BYTES>();
    assert!(rest.is_empty());
    Ok(hashes.to_vec())
}

/// Parse an entry bundle of exactly `width` entries, returning each entry's
/// leaf data (the bytes hashed into the Merkle tree).
pub fn parse_entry_bundle(
    bytes: &[u8],
    width: u16,
    format: EntryFormat,
) -> Result<Vec<Vec<u8>>, TileError> {
    if bytes.len() > ENTRY_BUNDLE_BYTES_MAX {
        return Err(TileError::BundleTooLarge {
            max: ENTRY_BUNDLE_BYTES_MAX,
        });
    }
    let expected = usize::from(width);
    assert!(expected >= 1 && expected as u64 <= TILE_WIDTH);
    let mut reader = Reader { bytes, offset: 0 };
    let mut entries = Vec::with_capacity(expected);
    while !reader.is_empty() {
        if entries.len() == expected {
            return Err(TileError::BundleWidth {
                found: expected + 1,
                expected,
            });
        }
        let entry = match format {
            EntryFormat::TlogTiles => reader.vector(2).ok_or(TileError::BundleTruncated)?.to_vec(),
            EntryFormat::StaticCt => read_tile_leaf(&mut reader)?,
        };
        entries.push(entry);
    }
    if entries.len() != expected {
        return Err(TileError::BundleWidth {
            found: entries.len(),
            expected,
        });
    }
    Ok(entries)
}

/// Read one Static CT `TileLeaf` and rebuild its RFC 6962 `MerkleTreeLeaf`:
/// version v1 (0), leaf type timestamped_entry (0), then the `TimestampedEntry`.
fn read_tile_leaf(reader: &mut Reader<'_>) -> Result<Vec<u8>, TileError> {
    let start = reader.offset;
    reader.take(8).ok_or(TileError::StaticCt("timestamp"))?;
    let entry_type = reader.take(2).ok_or(TileError::StaticCt("entry type"))?;
    let precert = match entry_type {
        [0, 0] => {
            nonempty(reader.vector(3)).ok_or(TileError::StaticCt("certificate"))?;
            false
        }
        [0, 1] => {
            reader
                .take(32)
                .ok_or(TileError::StaticCt("issuer key hash"))?;
            nonempty(reader.vector(3)).ok_or(TileError::StaticCt("tbs certificate"))?;
            true
        }
        _ => return Err(TileError::StaticCt("unknown entry type")),
    };
    reader.vector(2).ok_or(TileError::StaticCt("extensions"))?;
    let timestamped_entry = &reader.bytes[start..reader.offset];

    if precert {
        nonempty(reader.vector(3)).ok_or(TileError::StaticCt("pre-certificate"))?;
    }
    let chain = reader
        .vector(2)
        .ok_or(TileError::StaticCt("certificate chain"))?;
    if chain.len() % 32 != 0 {
        return Err(TileError::StaticCt("chain is not a list of fingerprints"));
    }
    let mut leaf = Vec::with_capacity(2 + timestamped_entry.len());
    leaf.extend_from_slice(&[0, 0]);
    leaf.extend_from_slice(timestamped_entry);
    Ok(leaf)
}

fn nonempty(slice: Option<&[u8]>) -> Option<&[u8]> {
    slice.filter(|s| !s.is_empty())
}

/// Bounds-checked big-endian reader over untrusted bytes.
struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn is_empty(&self) -> bool {
        self.offset == self.bytes.len()
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(n)?;
        let slice = self.bytes.get(self.offset..end)?;
        self.offset = end;
        Some(slice)
    }

    /// A vector with a `length_bytes`-byte big-endian length prefix.
    fn vector(&mut self, length_bytes: usize) -> Option<&'a [u8]> {
        assert!(length_bytes >= 1);
        assert!(length_bytes <= 4);
        let prefix = self.take(length_bytes)?;
        let length = prefix
            .iter()
            .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
        self.take(length)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_paths_match_the_spec() {
        let cases = [
            (0, 256, "000"),
            (7, 256, "007"),
            (999, 256, "999"),
            (1000, 256, "x001/000"),
            (1234067, 256, "x001/x234/067"),
            (1234067, 17, "x001/x234/067.p/17"),
            (u64::MAX, 1, "x018/x446/x744/x073/x709/x551/615.p/1"),
        ];
        for (index, width, expected) in cases {
            assert_eq!(index_path(index, width), expected);
            assert_eq!(
                parse_index_path(expected),
                Some((index, width)),
                "{expected}"
            );
        }
    }

    #[test]
    fn tile_paths_round_trip_and_reject_non_canonical_forms() {
        let tile = TileId {
            level: 1,
            index: 1234067,
            width: 17,
        };
        assert_eq!(tile.path(), "tile/1/x001/x234/067.p/17");
        assert_eq!(TileId::parse_path(&tile.path()), Some(tile));
        let bundle = BundleId {
            index: 3,
            width: 256,
        };
        assert_eq!(bundle.path(EntryFormat::TlogTiles), "tile/entries/003");
        assert_eq!(bundle.path(EntryFormat::StaticCt), "tile/data/003");
        assert_eq!(
            BundleId::parse_path("tile/entries/003", EntryFormat::TlogTiles),
            Some(bundle)
        );
        for bad in [
            "tile/01/000",
            "tile/8/000",
            "tile/0/00",
            "tile/0/0000",
            "tile/0/x000/001",
            "tile/0/001/001",
            "tile/0/x01/001",
            "tile/0/000.p/0",
            "tile/0/000.p/256",
            "tile/0/000.p/017",
            "tile/0/000.p/",
            "tile/0/x018/x446/x744/x073/x709/x551/616",
            "tile/0/x001/x001/x001/x001/x001/x001/x001/001",
        ] {
            assert_eq!(TileId::parse_path(bad), None, "{bad}");
        }
    }

    #[test]
    fn spec_example_tree_of_70000() {
        // "a tree of size 70,000 will be represented by 273 full level 0 tiles,
        // one partial level 0 tile of width 112, one full level 1 tile, one
        // partial level 1 tile of width 17, and one partial level 2 tile of width 1."
        let size = 70_000;
        assert!(TileId::for_tree_size(0, 272, size).unwrap().is_full());
        assert_eq!(TileId::for_tree_size(0, 273, size).unwrap().width, 112);
        assert_eq!(TileId::for_tree_size(0, 274, size), None);
        assert!(TileId::for_tree_size(1, 0, size).unwrap().is_full());
        assert_eq!(TileId::for_tree_size(1, 1, size).unwrap().width, 17);
        assert_eq!(TileId::for_tree_size(2, 0, size).unwrap().width, 1);
        assert_eq!(TileId::for_tree_size(3, 0, size), None);
        // "a tree of size 256 will be represented by a full level 0 tile and a
        // partial level 1 tile of width 1."
        assert!(TileId::for_tree_size(0, 0, 256).unwrap().is_full());
        assert_eq!(TileId::for_tree_size(1, 0, 256).unwrap().width, 1);
    }

    #[test]
    fn hash_tiles_must_have_exact_size() {
        let bytes = vec![9u8; 3 * 32];
        assert_eq!(parse_hash_tile(&bytes, 3).unwrap(), vec![[9u8; 32]; 3]);
        assert!(parse_hash_tile(&bytes, 2).is_err());
        assert!(parse_hash_tile(&bytes[..95], 3).is_err());
    }

    #[test]
    fn tlog_entry_bundles_are_strict() {
        let bundle = [0, 2, b'h', b'i', 0, 0, 0, 1, b'!'];
        let entries = parse_entry_bundle(&bundle, 3, EntryFormat::TlogTiles).unwrap();
        assert_eq!(entries, vec![b"hi".to_vec(), vec![], b"!".to_vec()]);
        assert_eq!(
            parse_entry_bundle(&bundle, 2, EntryFormat::TlogTiles),
            Err(TileError::BundleWidth {
                found: 3,
                expected: 2
            })
        );
        assert_eq!(
            parse_entry_bundle(&bundle, 4, EntryFormat::TlogTiles),
            Err(TileError::BundleWidth {
                found: 3,
                expected: 4
            })
        );
        assert_eq!(
            parse_entry_bundle(&bundle[..8], 3, EntryFormat::TlogTiles),
            Err(TileError::BundleTruncated)
        );
        assert_eq!(
            parse_entry_bundle(&[0], 1, EntryFormat::TlogTiles),
            Err(TileError::BundleTruncated)
        );
    }

    fn tile_leaf(precert: bool, chain: usize) -> (Vec<u8>, Vec<u8>) {
        let mut entry = 1_700_000_000_000u64.to_be_bytes().to_vec();
        if precert {
            entry.extend_from_slice(&[0, 1]);
            entry.extend_from_slice(&[0xaa; 32]);
            entry.extend_from_slice(&[0, 0, 3, 1, 2, 3]);
        } else {
            entry.extend_from_slice(&[0, 0, 0, 0, 2, 0x30, 0x00]);
        }
        entry.extend_from_slice(&[0, 8, 0, 0, 5, 0, 0, 0, 0, 7]);
        let mut leaf = entry.clone();
        if precert {
            leaf.extend_from_slice(&[0, 0, 1, 0x30]);
        }
        leaf.extend_from_slice(&((chain * 32) as u16).to_be_bytes());
        leaf.extend(std::iter::repeat_n(0xbb, chain * 32));
        let mut merkle_leaf = vec![0, 0];
        merkle_leaf.extend_from_slice(&entry);
        (leaf, merkle_leaf)
    }

    #[test]
    fn static_ct_tile_leaves_rebuild_merkle_tree_leaves() {
        let (x509, x509_leaf) = tile_leaf(false, 2);
        let (precert, precert_leaf) = tile_leaf(true, 1);
        let bundle = [x509.clone(), precert.clone()].concat();
        let entries = parse_entry_bundle(&bundle, 2, EntryFormat::StaticCt).unwrap();
        assert_eq!(entries, vec![x509_leaf, precert_leaf]);

        let mut bad_type = x509.clone();
        bad_type[9] = 2;
        assert!(parse_entry_bundle(&bad_type, 1, EntryFormat::StaticCt).is_err());
        let mut bad_chain = x509.clone();
        let n = bad_chain.len();
        bad_chain[n - 65] = 63; // chain length 63 is not a multiple of 32
        assert!(parse_entry_bundle(&bad_chain, 1, EntryFormat::StaticCt).is_err());
        assert!(parse_entry_bundle(&x509[..x509.len() - 1], 1, EntryFormat::StaticCt).is_err());
    }
}
