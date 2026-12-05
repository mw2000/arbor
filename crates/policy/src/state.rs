//! Private state that rules carry from one batch to the next.
//!
//! Layout, all integers little-endian:
//!
//! ```text
//! magic           8 bytes  "arbor/s1", or "arbor/s2" when either manifest section is non-empty
//! has_timestamp   bool
//! last_timestamp  u64      0 when has_timestamp is false
//! account_count   u32      at most STATE_ACCOUNTS_MAX
//! balances        account_count x { account u64, balance i64 }, accounts strictly increasing, balance != 0
//!
//! "arbor/s2" only:
//! seq_count       u16      at most STATE_SIGNERS_MAX
//! seqs            seq_count x { signer 32 bytes, seq u64 }, signers strictly increasing, seq != 0
//! has_open        bool
//! open            when has_open: { policy_id 32, signer 32, time u64, count u16,
//!                 covered u16, digest 32, link 32 }, 1 <= count <= MANIFEST_ENTRIES_MAX, covered < count
//! ```
//!
//! A state without manifest data encodes as "arbor/s1", byte for byte as
//! before manifests existed, so earlier commitments stay valid. "arbor/s2" is
//! rejected when both manifest sections are empty, so each state still has
//! exactly one encoding.
//!
//! Proofs never reveal the state. They expose a commitment,
//! `SHA-256("arbor/state/v1" || salt || encoding)`, with a fresh random salt per
//! batch so equal states do not produce equal commitments. A verifier chains
//! commitments: batch k's `state_after` must equal batch k+1's `state_before`.
//! The chain starts at [`State::genesis_commitment`], the empty state under the
//! all-zero salt, which anyone can recompute.

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::codec::{
    put_i64, put_u16, put_u32, put_u64, put_u8, strictly_increasing, DecodeError, Reader,
};
use crate::hash::{sha256, Hash};
use crate::{MANIFEST_ENTRIES_MAX, STATE_ACCOUNTS_MAX, STATE_SIGNERS_MAX};

/// First bytes of a state encoding without manifest data.
pub const STATE_MAGIC: [u8; 8] = *b"arbor/s1";
/// First bytes of a state encoding with manifest sequence numbers or an open manifest.
pub const STATE_MAGIC_MANIFESTS: [u8; 8] = *b"arbor/s2";
const STATE_COMMITMENT_DOMAIN: &[u8] = b"arbor/state/v1";

/// Random bytes that hide a state inside its commitment.
pub type Salt = [u8; 32];

/// A hiding commitment to a [`State`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StateCommitment(pub Hash);

impl StateCommitment {
    /// The commitment to the state whose canonical encoding is `encoding`,
    /// without decoding it. Equals `State::decode(encoding)?.commit(salt)`
    /// for every canonical encoding; callers that need the state as well
    /// decode it themselves.
    pub fn of_encoding(encoding: &[u8], salt: &Salt) -> StateCommitment {
        StateCommitment(sha256(&[STATE_COMMITMENT_DOMAIN, salt, encoding]))
    }
}

/// A manifest whose entries are still arriving.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenManifest {
    /// The policy the manifest was signed for.
    pub policy_id: Hash,
    pub signer: [u8; 32],
    pub time: u64,
    /// Entries the manifest covers.
    pub count: u16,
    /// Entries seen so far, always below `count`.
    pub covered: u16,
    /// The digest the manifest signed.
    pub digest: Hash,
    /// The digest chain over the `covered` entries seen so far.
    pub link: Hash,
}

/// The last accepted timestamp, every non-zero ledger balance, each signer's
/// last manifest sequence number, and the open manifest, if any.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub last_timestamp: Option<u64>,
    /// Sorted by account, no zero balances, so each state has one encoding.
    balances: Vec<(u64, i64)>,
    /// Sorted by signer, no zero sequence numbers.
    seqs: Vec<([u8; 32], u64)>,
    /// The manifest whose entries are still arriving.
    pub open: Option<OpenManifest>,
}

impl State {
    /// The commitment every verifier starts a chain from.
    pub fn genesis_commitment() -> StateCommitment {
        State::default().commit(&[0; 32])
    }

    pub fn balance(&self, account: u64) -> i64 {
        match self.balances.binary_search_by_key(&account, |(a, _)| *a) {
            Ok(index) => self.balances[index].1,
            Err(_) => 0,
        }
    }

    /// Non-zero balances in account order.
    pub fn balances(&self) -> &[(u64, i64)] {
        &self.balances
    }

    /// Sets a balance, keeping the list sorted and free of zeros.
    /// Fails when a new account would exceed `STATE_ACCOUNTS_MAX`.
    pub fn set_balance(&mut self, account: u64, balance: i64) -> Result<(), DecodeError> {
        match self.balances.binary_search_by_key(&account, |(a, _)| *a) {
            Ok(index) if balance == 0 => {
                self.balances.remove(index);
            }
            Ok(index) => self.balances[index].1 = balance,
            Err(_) if balance == 0 => {}
            Err(index) => {
                if self.balances.len() >= STATE_ACCOUNTS_MAX as usize {
                    return Err(DecodeError::TooLarge);
                }
                self.balances.insert(index, (account, balance));
            }
        }
        assert!(self.balances.len() <= STATE_ACCOUNTS_MAX as usize);
        Ok(())
    }

    /// The last manifest sequence number `signer` used, 0 if none.
    pub fn seq(&self, signer: &[u8; 32]) -> u64 {
        match self.seqs.binary_search_by_key(signer, |(s, _)| *s) {
            Ok(index) => self.seqs[index].1,
            Err(_) => 0,
        }
    }

    /// Records `signer`'s latest manifest sequence number, which must be non-zero.
    /// Fails when a new signer would exceed `STATE_SIGNERS_MAX`.
    pub fn set_seq(&mut self, signer: &[u8; 32], seq: u64) -> Result<(), DecodeError> {
        assert!(seq != 0);
        match self.seqs.binary_search_by_key(signer, |(s, _)| *s) {
            Ok(index) => self.seqs[index].1 = seq,
            Err(index) => {
                if self.seqs.len() >= STATE_SIGNERS_MAX as usize {
                    return Err(DecodeError::TooLarge);
                }
                self.seqs.insert(index, (*signer, seq));
            }
        }
        assert!(self.seqs.len() <= STATE_SIGNERS_MAX as usize);
        Ok(())
    }

    /// Signers with a recorded manifest sequence number.
    pub(crate) fn signers_count(&self) -> usize {
        self.seqs.len()
    }

    /// Restores a sequence number saved before a change; 0 removes the signer.
    pub(crate) fn remove_or_set_seq(&mut self, signer: &[u8; 32], seq: u64) {
        if seq != 0 {
            self.set_seq(signer, seq)
                .expect("restores a state that fit");
            return;
        }
        if let Ok(index) = self.seqs.binary_search_by_key(signer, |(s, _)| *s) {
            self.seqs.remove(index);
        }
        assert_eq!(self.seq(signer), 0);
    }

    /// Entries already accepted under the open manifest, whose digest is not
    /// yet checked. Public, because those entries are not yet proven signed.
    pub fn entries_pending(&self) -> u32 {
        self.open.map_or(0, |open| u32::from(open.covered))
    }

    pub fn encode(&self) -> Vec<u8> {
        let manifests = !self.seqs.is_empty() || self.open.is_some();
        let mut out = Vec::with_capacity(8 + 1 + 8 + 4 + self.balances.len() * 16);
        out.extend_from_slice(if manifests {
            &STATE_MAGIC_MANIFESTS
        } else {
            &STATE_MAGIC
        });
        put_u8(&mut out, u8::from(self.last_timestamp.is_some()));
        put_u64(&mut out, self.last_timestamp.unwrap_or(0));
        put_u32(
            &mut out,
            u32::try_from(self.balances.len()).expect("bounded"),
        );
        for (account, balance) in &self.balances {
            put_u64(&mut out, *account);
            put_i64(&mut out, *balance);
        }
        if manifests {
            put_u16(&mut out, u16::try_from(self.seqs.len()).expect("bounded"));
            for (signer, seq) in &self.seqs {
                out.extend_from_slice(signer);
                put_u64(&mut out, *seq);
            }
            put_u8(&mut out, u8::from(self.open.is_some()));
            if let Some(open) = &self.open {
                assert!(open.covered < open.count);
                out.extend_from_slice(&open.policy_id);
                out.extend_from_slice(&open.signer);
                put_u64(&mut out, open.time);
                put_u16(&mut out, open.count);
                put_u16(&mut out, open.covered);
                out.extend_from_slice(&open.digest);
                out.extend_from_slice(&open.link);
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut reader = Reader::new(bytes);
        let manifests = match reader.array::<8>()? {
            STATE_MAGIC => false,
            STATE_MAGIC_MANIFESTS => true,
            _ => return Err(DecodeError::BadHeader),
        };
        let has_timestamp = reader.bool()?;
        let timestamp = reader.u64()?;
        if !has_timestamp && timestamp != 0 {
            return Err(DecodeError::NotCanonical);
        }
        let count = reader.u32()?;
        if count > STATE_ACCOUNTS_MAX {
            return Err(DecodeError::TooLarge);
        }
        let mut balances = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let account = reader.u64()?;
            let balance = reader.i64()?;
            if balance == 0 {
                return Err(DecodeError::NotCanonical);
            }
            balances.push((account, balance));
        }
        if !strictly_increasing(&balances, |(account, _)| *account) {
            return Err(DecodeError::NotCanonical);
        }
        let (seqs, open) = if manifests {
            decode_manifests(&mut reader)?
        } else {
            (Vec::new(), None)
        };
        reader.finish()?;
        Ok(Self {
            last_timestamp: has_timestamp.then_some(timestamp),
            balances,
            seqs,
            open,
        })
    }

    pub fn commit(&self, salt: &Salt) -> StateCommitment {
        StateCommitment::of_encoding(&self.encode(), salt)
    }
}

type Manifests = (Vec<([u8; 32], u64)>, Option<OpenManifest>);

/// The "arbor/s2" sections. Rejects them both empty: that state is "arbor/s1".
fn decode_manifests(reader: &mut Reader<'_>) -> Result<Manifests, DecodeError> {
    let count = u32::from(reader.u16()?);
    if count > STATE_SIGNERS_MAX {
        return Err(DecodeError::TooLarge);
    }
    let mut seqs = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let signer = reader.array::<32>()?;
        let seq = reader.u64()?;
        if seq == 0 {
            return Err(DecodeError::NotCanonical);
        }
        seqs.push((signer, seq));
    }
    if !strictly_increasing(&seqs, |(signer, _)| *signer) {
        return Err(DecodeError::NotCanonical);
    }
    let open = if reader.bool()? {
        let open = OpenManifest {
            policy_id: reader.array()?,
            signer: reader.array()?,
            time: reader.u64()?,
            count: reader.u16()?,
            covered: reader.u16()?,
            digest: reader.array()?,
            link: reader.array()?,
        };
        if open.count == 0 || u32::from(open.count) > MANIFEST_ENTRIES_MAX {
            return Err(DecodeError::Invalid);
        }
        if open.covered >= open.count {
            return Err(DecodeError::Invalid);
        }
        Some(open)
    } else {
        None
    };
    if seqs.is_empty() && open.is_none() {
        return Err(DecodeError::NotCanonical);
    }
    Ok((seqs, open))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_balance_keeps_canonical_form() {
        let mut state = State::default();
        state.set_balance(9, 5).unwrap();
        state.set_balance(3, -2).unwrap();
        state.set_balance(7, 0).unwrap();
        assert_eq!(state.balances(), &[(3, -2), (9, 5)]);
        state.set_balance(9, 0).unwrap();
        assert_eq!(state.balances(), &[(3, -2)]);
        assert_eq!(state.balance(9), 0);
        assert_eq!(state.balance(3), -2);
    }

    #[test]
    fn round_trips_and_rejects_non_canonical_bytes() {
        let mut state = State {
            last_timestamp: Some(42),
            ..State::default()
        };
        state.set_balance(1, 10).unwrap();
        state.set_balance(2, -10).unwrap();
        let bytes = state.encode();
        assert_eq!(State::decode(&bytes).unwrap(), state);
        for len in 0..bytes.len() {
            assert!(State::decode(&bytes[..len]).is_err());
        }

        // A zero balance stored explicitly.
        let mut zero = bytes.clone();
        zero[bytes.len() - 8..].copy_from_slice(&0i64.to_le_bytes());
        assert_eq!(State::decode(&zero), Err(DecodeError::NotCanonical));

        // Accounts out of order: swap the two (account, balance) records.
        let mut swapped = bytes.clone();
        let start = bytes.len() - 32;
        swapped[start..start + 16].copy_from_slice(&bytes[start + 16..]);
        swapped[start + 16..].copy_from_slice(&bytes[start..start + 16]);
        assert_eq!(State::decode(&swapped), Err(DecodeError::NotCanonical));

        // A timestamp hidden behind has_timestamp = false.
        let mut hidden = State::default().encode();
        hidden[9] = 1;
        assert_eq!(State::decode(&hidden), Err(DecodeError::NotCanonical));
    }

    fn with_manifests() -> State {
        let mut state = State {
            last_timestamp: Some(42),
            ..State::default()
        };
        state.set_balance(1, 10).unwrap();
        state.set_seq(&[9; 32], 4).unwrap();
        state.set_seq(&[3; 32], 1).unwrap();
        state.open = Some(OpenManifest {
            policy_id: [1; 32],
            signer: [9; 32],
            time: 77,
            count: 10,
            covered: 3,
            digest: [5; 32],
            link: [6; 32],
        });
        state
    }

    #[test]
    fn manifest_free_states_keep_the_s1_encoding() {
        // Catches: always writing "arbor/s2", which would change every
        // existing commitment, including genesis.
        let mut state = State::default();
        state.set_balance(1, 10).unwrap();
        let bytes = state.encode();
        assert_eq!(&bytes[..8], b"arbor/s1");
        assert_eq!(bytes.len(), 8 + 1 + 8 + 4 + 16);
        assert_eq!(&with_manifests().encode()[..8], b"arbor/s2");
    }

    #[test]
    fn s2_round_trips_and_rejects_non_canonical_bytes() {
        let state = with_manifests();
        let bytes = state.encode();
        assert_eq!(State::decode(&bytes).unwrap(), state);
        assert_eq!(state.seq(&[3; 32]), 1);
        assert_eq!(state.seq(&[4; 32]), 0);
        assert_eq!(state.entries_pending(), 3);
        for len in 0..bytes.len() {
            assert!(State::decode(&bytes[..len]).is_err());
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(State::decode(&longer), Err(DecodeError::TrailingBytes));

        // An s1 state relabelled s2 with empty manifest sections: a second
        // encoding of the same state.
        let mut relabelled = State::default().encode();
        relabelled[..8].copy_from_slice(b"arbor/s2");
        relabelled.extend_from_slice(&[0, 0, 0]);
        assert_eq!(State::decode(&relabelled), Err(DecodeError::NotCanonical));
        // An s2 state relabelled s1: the manifest sections become trailing bytes.
        let mut hidden = bytes.clone();
        hidden[..8].copy_from_slice(b"arbor/s1");
        assert_eq!(State::decode(&hidden), Err(DecodeError::TrailingBytes));

        // Offsets: header 21, one balance 16, seq_count 2.
        let seqs = 21 + 16 + 2;
        // Signers out of order.
        let mut swapped = bytes.clone();
        swapped[seqs..seqs + 40].copy_from_slice(&bytes[seqs + 40..seqs + 80]);
        swapped[seqs + 40..seqs + 80].copy_from_slice(&bytes[seqs..seqs + 40]);
        assert_eq!(State::decode(&swapped), Err(DecodeError::NotCanonical));
        // A zero sequence number.
        let mut zero = bytes.clone();
        zero[seqs + 32..seqs + 40].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(State::decode(&zero), Err(DecodeError::NotCanonical));

        // covered == count is a closed manifest, not an open one.
        let open = seqs + 80 + 1;
        let covered = open + 32 + 32 + 8 + 2;
        let mut closed = bytes.clone();
        closed[covered..covered + 2].copy_from_slice(&10u16.to_le_bytes());
        assert_eq!(State::decode(&closed), Err(DecodeError::Invalid));
        let mut last = bytes.clone();
        last[covered..covered + 2].copy_from_slice(&9u16.to_le_bytes());
        assert!(State::decode(&last).is_ok());
        // count above the limit.
        let mut big = bytes.clone();
        big[covered - 2..covered].copy_from_slice(&(MANIFEST_ENTRIES_MAX as u16 + 1).to_le_bytes());
        assert_eq!(State::decode(&big), Err(DecodeError::Invalid));
    }

    #[test]
    fn commitment_depends_on_salt_and_every_field() {
        let empty = State::default();
        assert_eq!(State::genesis_commitment(), empty.commit(&[0; 32]));
        assert_ne!(empty.commit(&[0; 32]), empty.commit(&[1; 32]));

        let with_time = State {
            last_timestamp: Some(0),
            ..State::default()
        };
        // Timestamp 0 is distinct from no timestamp.
        assert_ne!(with_time.commit(&[0; 32]), empty.commit(&[0; 32]));

        let mut a = State::default();
        a.set_balance(1, 1).unwrap();
        let mut b = State::default();
        b.set_balance(1, 2).unwrap();
        assert_ne!(a.commit(&[0; 32]), b.commit(&[0; 32]));

        let base = with_manifests();
        let mut seq = base.clone();
        seq.set_seq(&[9; 32], 5).unwrap();
        let mut link = base.clone();
        link.open.as_mut().unwrap().link[0] ^= 1;
        let mut closed = base.clone();
        closed.open = None;
        for other in [seq, link, closed] {
            assert_ne!(other.commit(&[0; 32]), base.commit(&[0; 32]));
        }
    }
}
