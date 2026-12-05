//! Private state that rules carry from one batch to the next.
//!
//! Layout, all integers little-endian:
//!
//! ```text
//! magic           8 bytes  "arbor/s1"
//! has_timestamp   bool
//! last_timestamp  u64      0 when has_timestamp is false
//! account_count   u32      at most STATE_ACCOUNTS_MAX
//! balances        account_count x { account u64, balance i64 }, accounts strictly increasing, balance != 0
//! ```
//!
//! Proofs never reveal the state. They expose a commitment,
//! `SHA-256("arbor/state/v1" || salt || encoding)`, with a fresh random salt per
//! batch so equal states do not produce equal commitments. A verifier chains
//! commitments: batch k's `state_after` must equal batch k+1's `state_before`.
//! The chain starts at [`State::genesis_commitment`], the empty state under the
//! all-zero salt, which anyone can recompute.

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::codec::{put_i64, put_u32, put_u64, put_u8, strictly_increasing, DecodeError, Reader};
use crate::hash::{sha256, Hash};
use crate::STATE_ACCOUNTS_MAX;

/// First bytes of every state encoding.
pub const STATE_MAGIC: [u8; 8] = *b"arbor/s1";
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

/// The last accepted timestamp and every non-zero ledger balance.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub last_timestamp: Option<u64>,
    /// Sorted by account, no zero balances, so each state has one encoding.
    balances: Vec<(u64, i64)>,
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

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 1 + 8 + 4 + self.balances.len() * 16);
        out.extend_from_slice(&STATE_MAGIC);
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
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut reader = Reader::new(bytes);
        if reader.array::<8>()? != STATE_MAGIC {
            return Err(DecodeError::BadHeader);
        }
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
        reader.finish()?;
        if !strictly_increasing(&balances, |(account, _)| *account) {
            return Err(DecodeError::NotCanonical);
        }
        Ok(Self {
            last_timestamp: has_timestamp.then_some(timestamp),
            balances,
        })
    }

    pub fn commit(&self, salt: &Salt) -> StateCommitment {
        StateCommitment::of_encoding(&self.encode(), salt)
    }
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
    }
}
