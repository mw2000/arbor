//! Private state that rules carry from one batch to the next (state v3).
//!
//! The state has two parts. The **meta** holds everything but per-account
//! data; the **accounts** are committed in a sparse Merkle tree
//! ([`crate::accounts_tree`]), so a guest can open a few accounts with a
//! logarithmic proof instead of hashing the whole state.
//!
//! Layout, all integers little-endian:
//!
//! ```text
//! meta:
//!   magic               8 bytes  "arbor/v3"
//!   has_timestamp       bool
//!   last_timestamp      u64      0 when has_timestamp is false
//!   account_count       u32      at most STATE_ACCOUNTS_MAX
//!   counterparty_count  u32      accounts with the onboarded flag
//!   signer_count        u16      at most STATE_SIGNERS_MAX
//!   signers             signer_count x { signer 32, seq u64, approval_seq u64,
//!                       period u64, spent u64 }, signers strictly increasing,
//!                       seq != 0 || approval_seq != 0 || spent != 0,
//!                       period == 0 when spent == 0
//!   open_count          u8       at most OPEN_MANIFESTS_MAX
//!   opens               open_count x { role u8, policy_id 32, signer 32, time u64,
//!                       count u16, covered u16, digest 32, link 32 }, roles strictly
//!                       increasing, 1 <= count <= MANIFEST_ENTRIES_MAX, covered < count
//!   has_pending         bool
//!   pending             { policy_id 32, effective_time u64 }, all zeros when
//!                       has_pending is false: a policy transition the
//!                       governance admins announced, not yet in force
//! accounts (full encoding only, after the meta):
//!   account_count x { account u64, balance i64, flags u8 }, accounts strictly
//!   increasing, balance != 0 || flags != 0, flags only bit 0 (onboarded)
//! ```
//!
//! Two fields are reserved for approval manifests, so adding them later needs
//! no new format: `approval_seq` must be 0 and an open record must have role
//! [`OPEN_ROLE_SIGNER`]; a record with role [`OPEN_ROLE_APPROVER`] or any
//! other role is rejected until the approval rule ships.
//!
//! Every count in the meta must match the data, so each state has exactly one
//! encoding. Proofs never reveal the state. They expose
//!
//! ```text
//! SHA-256("arbor/state/v3" || salt || SHA-256(meta) || accounts_root)
//! ```
//!
//! with a fresh random salt per batch, so equal states do not produce equal
//! commitments. A verifier chains commitments: batch k's `state_after` must
//! equal batch k+1's `state_before`. The chain starts at
//! [`State::genesis_commitment`], the empty state under the all-zero salt,
//! which anyone can recompute.
//!
//! Earlier states no longer decode, and chains started under them restart
//! from genesis: state v1 (magics "arbor/s1" and "arbor/s2", a hash over the
//! whole encoding) and state v2 ("arbor/v2", a SHA-256 account tree and no
//! pending policy).

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::accounts_tree::{self, AccountLeaf};
use crate::codec::{
    put_i64, put_u16, put_u32, put_u64, put_u8, strictly_increasing, DecodeError, Reader,
};
use crate::hash::{sha256, Hash};
use crate::{MANIFEST_ENTRIES_MAX, OPEN_MANIFESTS_MAX, STATE_ACCOUNTS_MAX, STATE_SIGNERS_MAX};

/// First bytes of every state encoding.
pub const STATE_MAGIC: [u8; 8] = *b"arbor/v3";
const STATE_COMMITMENT_DOMAIN: &[u8] = b"arbor/state/v3";
/// The account flag an onboarding entry sets: the account may be a
/// counterparty to ledger postings.
pub const ACCOUNT_FLAG_ONBOARDED: u8 = 1;
pub(crate) const ACCOUNT_FLAGS_ALL: u8 = ACCOUNT_FLAG_ONBOARDED;
/// Bytes of one account record in the full encoding.
pub const ACCOUNT_RECORD_BYTES: usize = 8 + 8 + 1;
const SIGNER_RECORD_BYTES: usize = 32 + 8 + 8 + 8 + 8;
/// Bytes of one open-manifest record, including its role.
const OPEN_RECORD_BYTES: usize = 1 + 32 + 32 + 8 + 2 + 2 + 32 + 32;
/// Role of the open manifest a signer signed (manifest entries, kind 5):
/// [`State::open`].
pub const OPEN_ROLE_SIGNER: u8 = 0;
/// Role reserved for an open approval manifest. Rejected until the approval
/// rule ships.
pub const OPEN_ROLE_APPROVER: u8 = 1;

/// Random bytes that hide a state inside its commitment.
pub type Salt = [u8; 32];

/// A hiding commitment to a [`State`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StateCommitment(pub Hash);

impl StateCommitment {
    /// The commitment to a state whose meta encoding hashes to `meta_hash`
    /// and whose account tree has root `accounts_root`. A partial state that
    /// opened some accounts against `accounts_root` commits the same way.
    pub fn of_parts(meta_hash: &Hash, accounts_root: &Hash, salt: &Salt) -> StateCommitment {
        StateCommitment(sha256(&[
            STATE_COMMITMENT_DOMAIN,
            salt,
            meta_hash,
            accounts_root,
        ]))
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

/// A policy transition the governance admins signed with a delay: it takes
/// effect at a transition leaf timestamped at or after `effective_time`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPolicy {
    pub policy_id: Hash,
    pub effective_time: u64,
}

/// A signer's spending in its current limit window. The default means none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Spend {
    pub period: u64,
    pub spent: u64,
}

/// The last accepted timestamp, every account's balance and onboarded flag,
/// each signer's manifest sequence number and spending, and the open
/// manifest, if any.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub last_timestamp: Option<u64>,
    /// Sorted by account, no zero balances.
    balances: Vec<(u64, i64)>,
    /// Onboarded accounts, sorted.
    counterparties: Vec<u64>,
    /// Sorted by signer, no zero sequence numbers.
    seqs: Vec<([u8; 32], u64)>,
    /// Sorted by signer, no zero `spent`.
    spends: Vec<([u8; 32], Spend)>,
    /// The signer manifest whose entries are still arriving: the
    /// [`OPEN_ROLE_SIGNER`] slot.
    pub open: Option<OpenManifest>,
    /// The announced policy transition, if any.
    pub pending: Option<PendingPolicy>,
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

    /// Sets a balance; 0 removes it, but an onboarded account stays present.
    /// Fails when a new account would exceed `STATE_ACCOUNTS_MAX`.
    pub fn set_balance(&mut self, account: u64, balance: i64) -> Result<(), DecodeError> {
        let index = self.balances.binary_search_by_key(&account, |(a, _)| *a);
        match index {
            Ok(index) if balance == 0 => {
                self.balances.remove(index);
            }
            Ok(index) => self.balances[index].1 = balance,
            Err(_) if balance == 0 => {}
            Err(index) => {
                if !self.counterparty(account)
                    && self.account_count() >= STATE_ACCOUNTS_MAX as usize
                {
                    return Err(DecodeError::TooLarge);
                }
                self.balances.insert(index, (account, balance));
            }
        }
        assert_eq!(self.balance(account), balance);
        assert!(self.account_count() <= STATE_ACCOUNTS_MAX as usize);
        Ok(())
    }

    /// Whether `account` is onboarded as a counterparty.
    pub fn counterparty(&self, account: u64) -> bool {
        self.counterparties.binary_search(&account).is_ok()
    }

    /// Sets or clears the onboarded flag. Fails when a new account would
    /// exceed `STATE_ACCOUNTS_MAX`.
    pub fn set_counterparty(&mut self, account: u64, onboarded: bool) -> Result<(), DecodeError> {
        match self.counterparties.binary_search(&account) {
            Ok(index) if !onboarded => {
                self.counterparties.remove(index);
            }
            Ok(_) => {}
            Err(_) if !onboarded => {}
            Err(index) => {
                if self.balance(account) == 0 && self.account_count() >= STATE_ACCOUNTS_MAX as usize
                {
                    return Err(DecodeError::TooLarge);
                }
                self.counterparties.insert(index, account);
            }
        }
        assert_eq!(self.counterparty(account), onboarded);
        assert!(self.account_count() <= STATE_ACCOUNTS_MAX as usize);
        Ok(())
    }

    /// Onboarded accounts.
    pub fn counterparty_count(&self) -> usize {
        self.counterparties.len()
    }

    /// Accounts with a balance or a flag: the leaves of the account tree.
    pub fn account_count(&self) -> usize {
        let both = self
            .counterparties
            .iter()
            .filter(|a| self.balances.binary_search_by_key(*a, |(b, _)| *b).is_ok())
            .count();
        self.balances.len() + self.counterparties.len() - both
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
                if self.spend(signer) == Spend::default()
                    && self.signers_count() >= STATE_SIGNERS_MAX as usize
                {
                    return Err(DecodeError::TooLarge);
                }
                self.seqs.insert(index, (*signer, seq));
            }
        }
        assert!(self.signers_count() <= STATE_SIGNERS_MAX as usize);
        Ok(())
    }

    /// `signer`'s spending in its current window; the default if none.
    pub fn spend(&self, signer: &[u8; 32]) -> Spend {
        match self.spends.binary_search_by_key(signer, |(s, _)| *s) {
            Ok(index) => self.spends[index].1,
            Err(_) => Spend::default(),
        }
    }

    /// Records `signer`'s spending. A zero `spent` removes the record, so
    /// its `period` is not kept. Fails when a new signer would exceed
    /// `STATE_SIGNERS_MAX`.
    pub fn set_spend(&mut self, signer: &[u8; 32], spend: Spend) -> Result<(), DecodeError> {
        match self.spends.binary_search_by_key(signer, |(s, _)| *s) {
            Ok(index) if spend.spent == 0 => {
                self.spends.remove(index);
            }
            Ok(index) => self.spends[index].1 = spend,
            Err(_) if spend.spent == 0 => {}
            Err(index) => {
                if self.seq(signer) == 0 && self.signers_count() >= STATE_SIGNERS_MAX as usize {
                    return Err(DecodeError::TooLarge);
                }
                self.spends.insert(index, (*signer, spend));
            }
        }
        assert!(self.spend(signer).spent == spend.spent);
        assert!(self.signers_count() <= STATE_SIGNERS_MAX as usize);
        Ok(())
    }

    /// Signers with a sequence number or spending.
    pub(crate) fn signers_count(&self) -> usize {
        let both = self
            .spends
            .iter()
            .filter(|(s, _)| self.seqs.binary_search_by_key(s, |(t, _)| *t).is_ok())
            .count();
        self.seqs.len() + self.spends.len() - both
    }

    /// Restores a sequence number saved before a change; 0 removes it.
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

    /// Every account with a balance or a flag, in account order.
    pub fn account_leaves(&self) -> Vec<AccountLeaf> {
        let mut leaves = Vec::with_capacity(self.account_count());
        let (mut b, mut c) = (0usize, 0usize);
        // Merge two sorted lists; each step consumes at least one item.
        for _ in 0..self.balances.len() + self.counterparties.len() {
            let next_balance = self.balances.get(b).map(|(a, _)| *a);
            let next_counterparty = self.counterparties.get(c).copied();
            let account = match (next_balance, next_counterparty) {
                (None, None) => break,
                (Some(x), None) | (None, Some(x)) => x,
                (Some(x), Some(y)) => x.min(y),
            };
            let balance = if next_balance == Some(account) {
                b += 1;
                self.balances[b - 1].1
            } else {
                0
            };
            let flags = if next_counterparty == Some(account) {
                c += 1;
                ACCOUNT_FLAG_ONBOARDED
            } else {
                0
            };
            leaves.push(AccountLeaf {
                account,
                balance,
                flags,
            });
        }
        assert_eq!(leaves.len(), self.account_count());
        leaves
    }

    /// Root of the account tree.
    pub fn accounts_root(&self) -> Hash {
        accounts_tree::root(&self.account_leaves())
    }

    /// This state without its accounts: the meta a partial state carries.
    pub(crate) fn without_accounts(&self) -> State {
        State {
            last_timestamp: self.last_timestamp,
            balances: Vec::new(),
            counterparties: Vec::new(),
            seqs: self.seqs.clone(),
            spends: self.spends.clone(),
            open: self.open,
            pending: self.pending,
        }
    }

    /// The meta encoding: everything but the account records.
    pub fn encode_meta(&self) -> Vec<u8> {
        self.encode_meta_with(self.account_count(), self.counterparty_count())
    }

    /// The meta encoding with counts given by the caller: a partial state
    /// holds only some accounts but knows the totals.
    pub(crate) fn encode_meta_with(
        &self,
        account_count: usize,
        counterparty_count: usize,
    ) -> Vec<u8> {
        assert!(counterparty_count <= account_count);
        assert!(account_count <= STATE_ACCOUNTS_MAX as usize);
        let signers = self.signer_records();
        let mut out = Vec::with_capacity(
            8 + 9 + 8 + 2 + signers.len() * SIGNER_RECORD_BYTES + 1 + OPEN_RECORD_BYTES + 41,
        );
        out.extend_from_slice(&STATE_MAGIC);
        put_u8(&mut out, u8::from(self.last_timestamp.is_some()));
        put_u64(&mut out, self.last_timestamp.unwrap_or(0));
        put_u32(&mut out, u32::try_from(account_count).expect("bounded"));
        put_u32(
            &mut out,
            u32::try_from(counterparty_count).expect("bounded"),
        );
        put_u16(&mut out, u16::try_from(signers.len()).expect("bounded"));
        for (signer, seq, spend) in &signers {
            out.extend_from_slice(signer);
            put_u64(&mut out, *seq);
            put_u64(&mut out, 0); // approval_seq, reserved
            put_u64(&mut out, spend.period);
            put_u64(&mut out, spend.spent);
        }
        put_u8(&mut out, u8::from(self.open.is_some()));
        if let Some(open) = &self.open {
            assert!(open.covered < open.count);
            put_u8(&mut out, OPEN_ROLE_SIGNER);
            out.extend_from_slice(&open.policy_id);
            out.extend_from_slice(&open.signer);
            put_u64(&mut out, open.time);
            put_u16(&mut out, open.count);
            put_u16(&mut out, open.covered);
            out.extend_from_slice(&open.digest);
            out.extend_from_slice(&open.link);
        }
        put_u8(&mut out, u8::from(self.pending.is_some()));
        let pending = self.pending.unwrap_or(PendingPolicy {
            policy_id: [0; 32],
            effective_time: 0,
        });
        out.extend_from_slice(&pending.policy_id);
        put_u64(&mut out, pending.effective_time);
        out
    }

    /// The full encoding: the meta, then every account record.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.encode_meta();
        let leaves = self.account_leaves();
        out.reserve(leaves.len() * ACCOUNT_RECORD_BYTES);
        for leaf in &leaves {
            put_u64(&mut out, leaf.account);
            put_i64(&mut out, leaf.balance);
            put_u8(&mut out, leaf.flags);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut reader = Reader::new(bytes);
        let (mut state, account_count, counterparty_count) = decode_meta(&mut reader)?;
        decode_accounts(&mut reader, &mut state, account_count)?;
        reader.finish()?;
        if state.counterparty_count() != counterparty_count as usize {
            return Err(DecodeError::NotCanonical);
        }
        assert_eq!(state.account_count(), account_count as usize);
        Ok(state)
    }

    pub fn commit(&self, salt: &Salt) -> StateCommitment {
        let meta_hash = sha256(&[&self.encode_meta()]);
        StateCommitment::of_parts(&meta_hash, &self.accounts_root(), salt)
    }

    /// `(signer, seq, spend)` for every signer with either, in signer order.
    fn signer_records(&self) -> Vec<([u8; 32], u64, Spend)> {
        let mut signers: Vec<[u8; 32]> = self
            .seqs
            .iter()
            .map(|(s, _)| *s)
            .chain(self.spends.iter().map(|(s, _)| *s))
            .collect();
        signers.sort_unstable();
        signers.dedup();
        assert_eq!(signers.len(), self.signers_count());
        signers
            .into_iter()
            .map(|s| (s, self.seq(&s), self.spend(&s)))
            .collect()
    }
}

/// The meta, with the declared account and counterparty counts.
pub(crate) fn decode_meta(reader: &mut Reader<'_>) -> Result<(State, u32, u32), DecodeError> {
    if reader.array::<8>()? != STATE_MAGIC {
        return Err(DecodeError::BadHeader);
    }
    let has_timestamp = reader.bool()?;
    let timestamp = reader.u64()?;
    if !has_timestamp && timestamp != 0 {
        return Err(DecodeError::NotCanonical);
    }
    let account_count = reader.u32()?;
    let counterparty_count = reader.u32()?;
    if account_count > STATE_ACCOUNTS_MAX {
        return Err(DecodeError::TooLarge);
    }
    if counterparty_count > account_count {
        return Err(DecodeError::NotCanonical);
    }
    let mut state = State {
        last_timestamp: has_timestamp.then_some(timestamp),
        ..State::default()
    };
    decode_signers(reader, &mut state)?;
    state.open = decode_open(reader)?;
    let has_pending = reader.bool()?;
    let pending = PendingPolicy {
        policy_id: reader.array()?,
        effective_time: reader.u64()?,
    };
    let zero = pending.policy_id == [0; 32] && pending.effective_time == 0;
    if !has_pending && !zero {
        return Err(DecodeError::NotCanonical);
    }
    state.pending = has_pending.then_some(pending);
    Ok((state, account_count, counterparty_count))
}

fn decode_signers(reader: &mut Reader<'_>, state: &mut State) -> Result<(), DecodeError> {
    let count = u32::from(reader.u16()?);
    if count > STATE_SIGNERS_MAX {
        return Err(DecodeError::TooLarge);
    }
    let mut signers = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let signer = reader.array::<32>()?;
        let seq = reader.u64()?;
        if reader.u64()? != 0 {
            // approval_seq: reserved until the approval rule ships.
            return Err(DecodeError::Invalid);
        }
        let spend = Spend {
            period: reader.u64()?,
            spent: reader.u64()?,
        };
        if seq == 0 && spend.spent == 0 {
            return Err(DecodeError::NotCanonical);
        }
        if spend.spent == 0 && spend.period != 0 {
            return Err(DecodeError::NotCanonical);
        }
        signers.push(signer);
        if seq != 0 {
            state.seqs.push((signer, seq));
        }
        if spend.spent != 0 {
            state.spends.push((signer, spend));
        }
    }
    if !strictly_increasing(&signers, |signer| *signer) {
        return Err(DecodeError::NotCanonical);
    }
    assert_eq!(state.signers_count(), signers.len());
    Ok(())
}

/// The open-manifest list. Only the signer slot exists today.
fn decode_open(reader: &mut Reader<'_>) -> Result<Option<OpenManifest>, DecodeError> {
    let count = u32::from(reader.u8()?);
    if count > OPEN_MANIFESTS_MAX {
        return Err(DecodeError::TooLarge);
    }
    if count == 0 {
        return Ok(None);
    }
    // Roles strictly increase, so a second record has a role above
    // OPEN_ROLE_SIGNER; none is accepted yet.
    if count > 1 || reader.u8()? != OPEN_ROLE_SIGNER {
        return Err(DecodeError::Invalid);
    }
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
    Ok(Some(open))
}

fn decode_accounts(
    reader: &mut Reader<'_>,
    state: &mut State,
    count: u32,
) -> Result<(), DecodeError> {
    assert!(count <= STATE_ACCOUNTS_MAX);
    let mut accounts = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let account = reader.u64()?;
        let balance = reader.i64()?;
        let flags = reader.u8()?;
        if flags & !ACCOUNT_FLAGS_ALL != 0 {
            return Err(DecodeError::NotCanonical);
        }
        if balance == 0 && flags == 0 {
            return Err(DecodeError::NotCanonical);
        }
        accounts.push(account);
        if balance != 0 {
            state.balances.push((account, balance));
        }
        if flags & ACCOUNT_FLAG_ONBOARDED != 0 {
            state.counterparties.push(account);
        }
    }
    if !strictly_increasing(&accounts, |account| *account) {
        return Err(DecodeError::NotCanonical);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts_tree::ACCOUNTS_ROOT_EMPTY;

    // Offsets in the encoding of `sample()`, derived from the layout in the
    // module docs, not from the encoder.
    const ACCOUNT_COUNT_AT: usize = 8 + 1 + 8;
    const COUNTERPARTY_COUNT_AT: usize = ACCOUNT_COUNT_AT + 4;
    const SIGNERS_AT: usize = COUNTERPARTY_COUNT_AT + 4 + 2;
    const SIGNER_BYTES: usize = 32 + 8 + 8 + 8 + 8;
    const OPEN_COUNT_AT: usize = SIGNERS_AT + 2 * SIGNER_BYTES;
    const MANIFEST_COUNT_AT: usize = OPEN_COUNT_AT + 1 + 1 + 32 + 32 + 8;
    const PENDING_AT: usize = OPEN_COUNT_AT + 1 + 1 + 32 + 32 + 8 + 2 + 2 + 32 + 32;
    const ACCOUNTS_AT: usize = PENDING_AT + 1 + 32 + 8;

    /// Accounts 3 (balance -2, onboarded), 9 (balance 5), 12 (onboarded
    /// only); signers [3; 32] (spending only) and [9; 32] (seq only); an
    /// open signer manifest.
    fn sample() -> State {
        let mut state = State {
            last_timestamp: Some(42),
            ..State::default()
        };
        state.set_balance(9, 5).unwrap();
        state.set_balance(3, -2).unwrap();
        state.set_counterparty(3, true).unwrap();
        state.set_counterparty(12, true).unwrap();
        state.set_seq(&[9; 32], 4).unwrap();
        state
            .set_spend(
                &[3; 32],
                Spend {
                    period: 7,
                    spent: 100,
                },
            )
            .unwrap();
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

    fn mutated(at: usize, value: &[u8]) -> Result<State, DecodeError> {
        let mut bytes = sample().encode();
        bytes[at..at + value.len()].copy_from_slice(value);
        State::decode(&bytes)
    }

    #[test]
    fn round_trips_with_the_documented_layout() {
        let state = sample();
        let bytes = state.encode();
        assert_eq!(state.encode_meta().len(), ACCOUNTS_AT);
        assert_eq!(bytes.len(), ACCOUNTS_AT + 3 * ACCOUNT_RECORD_BYTES);
        assert_eq!(&bytes[..8], b"arbor/v3");
        assert_eq!(bytes[OPEN_COUNT_AT], 1);
        assert_eq!(bytes[OPEN_COUNT_AT + 1], OPEN_ROLE_SIGNER);
        assert_eq!(State::decode(&bytes).unwrap(), state);
        assert_eq!(state.account_count(), 3);
        assert_eq!(state.counterparty_count(), 2);
        assert_eq!(state.entries_pending(), 3);
        assert_eq!(
            state.account_leaves(),
            [
                AccountLeaf {
                    account: 3,
                    balance: -2,
                    flags: 1
                },
                AccountLeaf {
                    account: 9,
                    balance: 5,
                    flags: 0
                },
                AccountLeaf {
                    account: 12,
                    balance: 0,
                    flags: 1
                },
            ]
        );
        for len in 0..bytes.len() {
            assert!(State::decode(&bytes[..len]).is_err());
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(State::decode(&longer), Err(DecodeError::TrailingBytes));
    }

    #[test]
    fn rejects_every_second_encoding() {
        use DecodeError::*;
        // Magics from states v1 and v2.
        assert_eq!(mutated(0, b"arbor/s2"), Err(BadHeader));
        assert_eq!(mutated(0, b"arbor/v2"), Err(BadHeader));
        // A timestamp hidden behind has_timestamp = false.
        assert_eq!(mutated(8, &[0]), Err(NotCanonical));
        // Counts that disagree with the records.
        assert_eq!(mutated(COUNTERPARTY_COUNT_AT, &[1]), Err(NotCanonical));
        assert_eq!(mutated(COUNTERPARTY_COUNT_AT, &[4]), Err(NotCanonical));
        assert!(mutated(ACCOUNT_COUNT_AT, &[2]).is_err());
        assert_eq!(mutated(ACCOUNT_COUNT_AT, &[4]), Err(Truncated));
        // Signer [3; 32]: period kept with zero spending.
        assert_eq!(mutated(SIGNERS_AT + 56, &[0; 8]), Err(NotCanonical));
        // Signer [9; 32]: an empty record (seq 0, approval_seq 0, spent 0).
        assert_eq!(
            mutated(SIGNERS_AT + SIGNER_BYTES + 32, &[0]),
            Err(NotCanonical)
        );
        // Signers out of order.
        assert_eq!(mutated(SIGNERS_AT, &[10; 32]), Err(NotCanonical));
        // Accounts: unknown flag bit, an empty record, out of order.
        assert_eq!(mutated(ACCOUNTS_AT + 16, &[3]), Err(NotCanonical));
        assert_eq!(mutated(ACCOUNTS_AT + 2 * 17 + 16, &[0]), Err(NotCanonical));
        assert_eq!(mutated(ACCOUNTS_AT, &[10]), Err(NotCanonical));
        // A pending policy hidden behind has_pending = false, in either field.
        assert_eq!(mutated(PENDING_AT + 1, &[1]), Err(NotCanonical));
        assert_eq!(mutated(PENDING_AT + 1 + 32, &[1]), Err(NotCanonical));
        assert_eq!(mutated(PENDING_AT, &[2]), Err(BadTag));
    }

    #[test]
    fn pending_policy_round_trips_and_changes_the_commitment() {
        let mut state = sample();
        let before = state.commit(&[1; 32]);
        state.pending = Some(PendingPolicy {
            policy_id: [7; 32],
            effective_time: 1_000,
        });
        assert_eq!(State::decode(&state.encode()).unwrap(), state);
        assert_ne!(state.commit(&[1; 32]), before);
        let mut later = state.clone();
        later.pending.as_mut().unwrap().effective_time += 1;
        assert_ne!(later.commit(&[1; 32]), state.commit(&[1; 32]));
    }

    #[test]
    fn rejects_the_reserved_approval_fields() {
        // Catches: accepting approval data before the approval rule ships,
        // which would let a prover carry unchecked state forward.
        assert_eq!(mutated(SIGNERS_AT + 40, &[1]), Err(DecodeError::Invalid));
        assert_eq!(
            mutated(OPEN_COUNT_AT + 1, &[OPEN_ROLE_APPROVER]),
            Err(DecodeError::Invalid)
        );
        assert_eq!(mutated(OPEN_COUNT_AT + 1, &[2]), Err(DecodeError::Invalid));
        assert_eq!(mutated(OPEN_COUNT_AT, &[2]), Err(DecodeError::Invalid));
        assert_eq!(mutated(OPEN_COUNT_AT, &[3]), Err(DecodeError::TooLarge));
    }

    #[test]
    fn rejects_closed_or_oversized_open_manifests() {
        let covered_at = MANIFEST_COUNT_AT + 2;
        assert_eq!(
            mutated(covered_at, &10u16.to_le_bytes()),
            Err(DecodeError::Invalid)
        );
        assert!(mutated(covered_at, &9u16.to_le_bytes()).is_ok());
        let too_many = (MANIFEST_ENTRIES_MAX as u16 + 1).to_le_bytes();
        assert_eq!(
            mutated(MANIFEST_COUNT_AT, &too_many),
            Err(DecodeError::Invalid)
        );
        assert_eq!(
            mutated(MANIFEST_COUNT_AT, &[0, 0]),
            Err(DecodeError::Invalid)
        );
    }

    #[test]
    fn onboarded_accounts_stay_at_zero_balance() {
        let mut state = State::default();
        state.set_counterparty(5, true).unwrap();
        state.set_balance(5, 10).unwrap();
        state.set_balance(5, 0).unwrap();
        assert_eq!(state.account_count(), 1);
        assert_eq!(
            state.account_leaves(),
            [AccountLeaf {
                account: 5,
                balance: 0,
                flags: 1
            }]
        );
        assert_eq!(State::decode(&state.encode()).unwrap(), state);
        state.set_counterparty(5, false).unwrap();
        assert_eq!(state, State::default());
        assert_eq!(state.encode(), State::default().encode());
    }

    #[test]
    fn genesis_is_recomputable_from_the_layout() {
        let mut meta = b"arbor/v3".to_vec();
        meta.extend_from_slice(&[0; 1 + 8 + 4 + 4 + 2 + 1 + 1 + 32 + 8]);
        assert_eq!(State::default().encode_meta(), meta);
        assert_eq!(State::default().accounts_root(), ACCOUNTS_ROOT_EMPTY);
        let expected = sha256(&[b"arbor/state/v3", &[0; 32], &sha256(&[&meta]), &[0; 32]]);
        assert_eq!(State::genesis_commitment(), StateCommitment(expected));
    }

    #[test]
    fn commitment_depends_on_salt_and_every_field() {
        let base = sample();
        let commit = |state: &State| state.commit(&[0; 32]);
        assert_ne!(base.commit(&[1; 32]), commit(&base));
        let mut others = Vec::new();
        let mut edit = |change: &dyn Fn(&mut State)| {
            let mut other = base.clone();
            change(&mut other);
            others.push(other);
        };
        edit(&|s| s.last_timestamp = Some(43));
        edit(&|s| s.last_timestamp = None);
        edit(&|s| s.set_balance(9, 6).unwrap());
        edit(&|s| s.set_counterparty(9, true).unwrap());
        edit(&|s| s.set_counterparty(12, false).unwrap());
        edit(&|s| s.set_seq(&[9; 32], 5).unwrap());
        edit(&|s| {
            s.set_spend(
                &[3; 32],
                Spend {
                    period: 8,
                    spent: 100,
                },
            )
            .unwrap()
        });
        edit(&|s| {
            s.set_spend(
                &[3; 32],
                Spend {
                    period: 7,
                    spent: 101,
                },
            )
            .unwrap()
        });
        edit(&|s| s.open.as_mut().unwrap().link[0] ^= 1);
        edit(&|s| s.open = None);
        for other in &others {
            assert_ne!(commit(other), commit(&base));
        }
    }
}
