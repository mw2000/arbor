//! `arbor sign --manifest`: one signature that vouches for a run of entries.
//!
//! A signer that writes many entries (an HSM behind a payments system, an
//! audit gateway) signs one `arbor/m3` manifest per run instead of one
//! signature per entry. Entries are first added with `arbor sign --pending`:
//! the signer's ID and an all-zero signature. `--manifest` then covers every
//! pending entry of that key at the end of the batch file. It draws the
//! nonces that will hide each leaf in the log (the `.nonces` file `arbor
//! prove` reuses), chains the covered leaf commitments, signs, and inserts
//! the manifest leaf before them.
//!
//! The sequence number is the signer's last one plus 1, shared with its
//! signed entries. The last one is the larger of the operator state's (which
//! `arbor prove` saves after every batch) and any earlier manifest or signed
//! entry by this key in the same batch file, so a batch may hold several and
//! a manifest may follow any number of proven batches. See [`last_seq`]. The
//! key's own counter ([`crate::seq`]) also counts batches signed but not yet
//! proven.

use std::path::Path;

use arbor_core::{CommittedEntry, Hash};
use arbor_policy::{build_manifest, Entry, Manifest, Policy, PolicyId, State};
use arbor_proof_file::hex;

use crate::keys::EntrySigner;
use crate::prove;

pub struct Signed {
    pub seq: u64,
    pub count: usize,
    pub time: u64,
    pub index: usize,
}

/// Sign a manifest over the pending entries at the end of `entries_path`
/// and rewrite the batch file and its nonces with the manifest inserted.
pub fn sign(
    signer: &EntrySigner,
    key_path: &Path,
    entries_path: &Path,
    policy_path: &Path,
    state_path: Option<&Path>,
    time: u64,
) -> Result<Signed, String> {
    let policy_bytes =
        std::fs::read(policy_path).map_err(|e| format!("{}: {e}", policy_path.display()))?;
    let policy = Policy::decode(&policy_bytes).map_err(|e| format!("policy: {e:?}"))?;
    let policy_id = PolicyId::of_bytes(&policy_bytes);
    let signer_id = signer.public_key().id();
    let mut leaves = prove::read_entries(entries_path)?;
    if leaves.len() >= prove::BATCH_ENTRIES_MAX {
        return Err(format!("{} is full", entries_path.display()));
    }
    let start = pending_start(&leaves, &signer_id);
    let count = leaves.len() - start;
    if count == 0 {
        return Err(format!(
            "{} ends with no pending entries for this key; add them with arbor sign --pending",
            entries_path.display()
        ));
    }
    let Some(rule) = policy.manifest else {
        return Err(
            "the policy has no manifest rule (arbor policy create --manifest-entries-max)".into(),
        );
    };
    if count > usize::from(rule.entries_max) {
        return Err(format!(
            "{count} pending entries, but the policy lets one manifest cover at most {}",
            rule.entries_max
        ));
    }
    let latest = leaves[start..]
        .iter()
        .map(|leaf| Entry::parse(leaf).expect("pending entries parse").timestamp)
        .max()
        .expect("count > 0");
    if time < latest {
        return Err(format!(
            "the manifest time {time} is before a covered entry's timestamp {latest}"
        ));
    }
    let proven = last_seq(&leaves[..start], &signer_id, state_path)?;
    let seq = crate::seq::reserve(key_path, proven)?;

    let mut nonces = prove::extend_nonces(entries_path, leaves.len())?;
    let commitments: Vec<Hash> = (start..leaves.len())
        .map(|index| {
            CommittedEntry {
                nonce: nonces[index],
                entry: leaves[index].clone(),
            }
            .leaf()
        })
        .collect();
    let manifest = build_manifest(
        &policy.origin_id(),
        &policy_id,
        &signer_id,
        seq,
        time,
        &commitments,
        |message| signer.sign_bytes(message),
    );
    leaves.insert(start, manifest);
    nonces.insert(start, prove::fresh_salt()?);
    assert_eq!(leaves.len(), nonces.len());
    assert!(Manifest::parse(&leaves[start]).is_ok());

    // Nonces first: a crash between the writes leaves one more nonce than
    // leaves, which `arbor prove` reports instead of silently re-drawing.
    prove::write_nonces(entries_path, &nonces)?;
    let mut text = String::with_capacity(leaves.iter().map(|l| l.len() * 2 + 1).sum());
    for leaf in &leaves {
        text.push_str(&hex(leaf));
        text.push('\n');
    }
    prove::write_private(entries_path, text.as_bytes())?;
    Ok(Signed {
        seq,
        count,
        time,
        index: start,
    })
}

/// Where the trailing run of `signer`'s pending entries starts: entries with
/// its ID and an all-zero signature that no earlier manifest covers.
pub fn pending_start(leaves: &[Vec<u8>], signer_id: &[u8; 32]) -> usize {
    let mut start = 0;
    // Leaves before this index belong to a manifest already.
    let mut covered_until = 0;
    for (index, leaf) in leaves.iter().enumerate() {
        if let Ok(manifest) = Manifest::parse(leaf) {
            covered_until = index + 1 + usize::from(manifest.count);
            start = index + 1;
            continue;
        }
        let pending = index >= covered_until
            && !Manifest::is_manifest(leaf)
            && Entry::parse(leaf).is_ok_and(|e| e.signer == *signer_id && e.signature == [0; 64]);
        if !pending {
            start = index + 1;
        }
    }
    assert!(start <= leaves.len());
    assert!(start >= covered_until.min(leaves.len()));
    start
}

/// The signer's last sequence number: in the operator state, or on an
/// earlier manifest or signed entry of this batch file, whichever is later.
/// 0 if none. The next signed message must carry exactly this plus 1, and
/// deriving it here is what keeps `arbor sign` from reusing a number.
pub fn last_seq(
    earlier: &[Vec<u8>],
    signer_id: &[u8; 32],
    state_path: Option<&Path>,
) -> Result<u64, String> {
    let from_state = match state_path {
        Some(path) if path.exists() => {
            let (bytes, _) = prove::read_policy_state(path)?;
            State::decode(&bytes)
                .map_err(|e| format!("policy state: {e:?}"))?
                .seq(signer_id)
        }
        _ => 0,
    };
    let from_batch = earlier
        .iter()
        .filter_map(|leaf| match Manifest::parse(leaf) {
            Ok(manifest) => (manifest.signer == *signer_id).then_some(manifest.seq),
            // Covered entries carry 0, so pending ones never count.
            Err(_) => Entry::parse(leaf)
                .ok()
                .filter(|entry| entry.signer == *signer_id)
                .map(|entry| entry.seq),
        })
        .max()
        .unwrap_or(0);
    Ok(from_state.max(from_batch))
}

#[cfg(test)]
mod tests {
    use arbor_policy::{check_batch, EntryBuilder, ManifestRule, OriginId, SignerRule, Window};

    use super::*;
    use crate::keys::Scheme;

    const WINDOW_ALL: Window = Window {
        not_before: 0,
        not_after: u64::MAX,
    };

    fn policy_file(dir: &Path, signer: &EntrySigner, manifest: bool) -> std::path::PathBuf {
        let policy = Policy {
            signer: Some(SignerRule::new(vec![signer.public_key()])),
            manifest: manifest.then_some(ManifestRule { entries_max: 2 }),
            ..Policy::new("example.com/cli")
        };
        let path = dir.join(if manifest { "m.policy" } else { "plain.policy" });
        std::fs::write(&path, policy.encode()).unwrap();
        path
    }

    fn add(path: &Path, leaf: &[u8]) {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        writeln!(file, "{}", hex(leaf)).unwrap();
    }

    fn committed(batch: &Path) -> Vec<CommittedEntry> {
        let leaves = prove::read_entries(batch).unwrap();
        let nonces = prove::read_nonces(batch, leaves.len()).unwrap().unwrap();
        nonces
            .into_iter()
            .zip(leaves)
            .map(|(nonce, entry)| CommittedEntry { nonce, entry })
            .collect()
    }

    #[test]
    fn a_manifest_vouches_for_pending_entries_and_the_policy_accepts_it() {
        let dir = tempfile::tempdir().unwrap();
        let signer = EntrySigner::generate(Scheme::P256).unwrap();
        let other = EntrySigner::generate(Scheme::Ed25519).unwrap();
        let policy = policy_file(dir.path(), &signer, true);
        let batch = dir.path().join("b.entries");
        let key = dir.path().join("signer.key");

        // A signed entry, then two pending ones: only the trailing run is covered.
        let origin = OriginId::of("example.com/cli");
        add(&batch, &signer.sign(&EntryBuilder::new(origin, 1, 10)));
        add(&batch, &signer.pending(&EntryBuilder::new(origin, 0, 11)));
        add(&batch, &signer.pending(&EntryBuilder::new(origin, 0, 12)));
        let error = sign(&other, &key, &batch, &policy, None, 20).err().unwrap();
        assert!(error.contains("no pending entries"), "{error}");
        let error = sign(&signer, &key, &batch, &policy, None, 11)
            .err()
            .unwrap();
        assert!(error.contains("before a covered entry"), "{error}");
        let plain = policy_file(dir.path(), &signer, false);
        let error = sign(&signer, &key, &batch, &plain, None, 20).err().unwrap();
        assert!(error.contains("no manifest rule"), "{error}");

        // The signed entry used number 1, so the manifest takes 2.
        let first = sign(&signer, &key, &batch, &policy, None, 20).unwrap();
        assert_eq!((first.seq, first.count, first.index), (2, 2, 1));
        let leaves = committed(&batch);
        assert_eq!(leaves.len(), 4);
        assert!(Manifest::is_manifest(&leaves[1].entry));

        // A second run in the same batch continues the sequence.
        add(&batch, &signer.pending(&EntryBuilder::new(origin, 0, 21)));
        let error = sign(&signer, &key, &batch, &policy, None, 21).err();
        assert!(error.is_none(), "{error:?}");
        let leaves = committed(&batch);
        assert_eq!(leaves.len(), 6);
        let second = Manifest::parse(&leaves[4].entry).unwrap();
        assert_eq!((second.seq, second.count), (3, 1));

        // The policy engine (what the guest runs) accepts the batch, and the
        // state records the signer's last sequence number.
        let policy_bytes = std::fs::read(&policy).unwrap();
        let (_, state) = check_batch(
            &policy_bytes,
            State::default(),
            &[0; 32],
            &[1; 32],
            WINDOW_ALL,
            &leaves,
        )
        .unwrap();
        assert_eq!(state.seq(&signer.public_key().id()), 3);

        // A covered entry changed after signing breaks the manifest.
        let mut forged = leaves.clone();
        forged[5].nonce[0] ^= 1;
        assert!(check_batch(
            &policy_bytes,
            State::default(),
            &[0; 32],
            &[1; 32],
            WINDOW_ALL,
            &forged,
        )
        .is_err());
    }
}
