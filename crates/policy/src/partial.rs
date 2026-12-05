//! A partial policy state: the meta plus the few accounts and signers a
//! batch touches, opened against the state tree with one multiproof.
//!
//! The guest checks a batch against a [`PartialState`] instead of the full
//! [`State`], so its cost grows with the leaves the batch touches times the
//! tree depth (about log2(n)), not with every account or signer in the state.
//!
//! The multiproof is the state tree pruned to the paths of the opened
//! leaves, written in pre-order:
//!
//! ```text
//! Node        a node on an opened path; its two children follow
//! Hash(h)     a subtree that no opened path enters, with two or more leaves
//! Leaf(rec)   a subtree holding exactly one leaf that is not opened
//! Opened      a subtree holding exactly the opened leaves whose paths end here
//! ```
//!
//! [`PartialState::commit`] rebuilds the root from the proof and the opened
//! accounts' current values. At the start of a batch that is the old root, so
//! the commitment equals `state_before` only if every opened value (present
//! or absent) is the one in the committed tree. At the end it is the new
//! root: leaves that appear or vanish split or collapse their subtree, the
//! same way [`State::tree_root`] builds it. Each path is followed bit by bit
//! from the root, so a leaf can only be opened where its key leads, and its
//! answer is unique for a given root.
//!
//! One caveat, which costs a prover nothing it could use: a `Hash(h)` claims
//! two or more leaves. A prover that passes one leaf as `Hash` keeps that
//! leaf one level deeper than the canonical tree when its sibling empties.
//! Every leaf still sits on its own key path, so every later
//! opening is still unique and correct; only `State::commit` over the full
//! state would then disagree with the chain, which hurts that prover alone.
//!
//! Encoding, all integers little-endian:
//!
//! ```text
//! magic                 8 bytes  "arbor/p4"
//! meta                  the State meta encoding (with the whole state's counts)
//! opened_account_count  u32      at most STATE_ACCOUNTS_MAX
//! opened_accounts       opened_account_count x { account u64, balance i64,
//!                       flags u8 }, strictly increasing; balance 0 and flags 0
//!                       means absent
//! opened_signer_count   u32      at most STATE_SIGNERS_MAX
//! opened_signers        opened_signer_count x the state's signer record,
//!                       strictly increasing; seq 0 and spent 0 means absent
//! item_count            u32      at most 2 * 256 * max(opened, 1) + 1
//! items                 tag u8: 0 Node, 1 Hash { h 32 }, 2 Leaf { account
//!                       record }, 3 Opened, 4 SignerLeaf { signer record }
//! ```

use alloc::vec::Vec;
use core::cell::RefCell;

use crate::accounts_tree::{self, bit, shares_prefix, AccountLeaf, SignerLeaf, Subtree, TreeLeaf};
use crate::balances::{PolicyState, StateError};
use crate::batch::{check_batch, Leaf, Rejection, Window};
use crate::codec::{put_u32, put_u8, strictly_increasing, DecodeError, Reader};
use crate::hash::{sha256, Digest, Hash};
use crate::state::{
    decode_meta, put_account, put_signer, read_signer_any, Counts, Salt, State, StateCommitment,
    ACCOUNT_FLAGS_ALL,
};
use crate::{ACCOUNT_FLAG_ONBOARDED, STATE_ACCOUNTS_MAX, STATE_SIGNERS_MAX};

/// First bytes of a partial state encoding.
pub const PARTIAL_MAGIC: [u8; 8] = *b"arbor/p4";
const KEY_BITS: u32 = 256;

const TAG_NODE: u8 = 0;
const TAG_HASH: u8 = 1;
const TAG_LEAF: u8 = 2;
const TAG_OPENED: u8 = 3;
const TAG_SIGNER_LEAF: u8 = 4;

/// One element of the pruned state tree, in pre-order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeItem {
    Node,
    Hash(Digest),
    Leaf(TreeLeaf),
    Opened,
}

/// The meta and some accounts and signers of a [`State`], with a multiproof
/// that ties them to its state tree. See the module docs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialState {
    /// The meta fields. Its own account and signer lists stay empty.
    meta: State,
    /// Leaves in the whole state, opened or not.
    counts: Counts,
    /// The opened accounts sorted by account, then the opened signers sorted
    /// by signer. Absent ones are included.
    opened: Vec<TreeLeaf>,
    /// How many of `opened` are accounts.
    accounts_opened: usize,
    /// `keys[i]` is the key of `opened[i]`.
    keys: Vec<Hash>,
    /// Indices into `opened`, ordered by key.
    by_key: Vec<usize>,
    items: Vec<TreeItem>,
    /// `(key, leaf hash)` of each `TreeItem::Leaf`, in item order: neighbors
    /// never change, so they are hashed once, not on every walk.
    neighbors: Vec<(Digest, Digest)>,
    /// The root while no opened account has changed since decoding or
    /// opening, so committing to the state before a batch walks the tree once.
    root_unchanged: Option<Hash>,
}

impl PartialState {
    /// Opens `accounts` (any order, duplicates allowed) of `state`.
    pub fn open(state: &State, accounts: &[u64]) -> PartialState {
        PartialState::open_with(state, accounts, &[])
    }

    /// Opens `accounts` and `signers` (any order, duplicates allowed) of `state`.
    pub fn open_with(state: &State, accounts: &[u64], signers: &[[u8; 32]]) -> PartialState {
        let mut accounts = accounts.to_vec();
        accounts.sort_unstable();
        accounts.dedup();
        let mut signers = signers.to_vec();
        signers.sort_unstable();
        signers.dedup();
        assert!(accounts.len() <= STATE_ACCOUNTS_MAX as usize);
        assert!(signers.len() <= STATE_SIGNERS_MAX as usize);
        let opened_accounts = accounts.iter().map(|&account| {
            TreeLeaf::Account(AccountLeaf {
                account,
                balance: state.balance(account),
                flags: if state.counterparty(account) {
                    ACCOUNT_FLAG_ONBOARDED
                } else {
                    0
                },
            })
        });
        let opened_signers = signers.iter().map(|s| TreeLeaf::Signer(state.signer(s)));
        let opened: Vec<TreeLeaf> = opened_accounts.chain(opened_signers).collect();
        let mut leaves: Vec<(Hash, TreeLeaf)> = state
            .tree_leaves()
            .into_iter()
            .map(|leaf| (leaf.key(), leaf))
            .collect();
        leaves.sort_unstable_by_key(|(key, _)| *key);
        let opened_keys: Vec<Hash> = {
            let mut keys: Vec<Hash> = opened.iter().map(TreeLeaf::key).collect();
            keys.sort_unstable();
            keys
        };
        let items = prune(&leaves, &opened_keys);
        let mut partial = PartialState::assemble(state, opened, accounts.len(), items);
        let root = partial.root();
        assert_eq!(root, Ok(state.tree_root()));
        partial.root_unchanged = root.ok();
        partial
    }

    fn assemble(
        meta: &State,
        opened: Vec<TreeLeaf>,
        accounts_opened: usize,
        items: Vec<TreeItem>,
    ) -> PartialState {
        let (accounts, signers) = opened.split_at(accounts_opened);
        let account_of = |leaf: &TreeLeaf| match leaf {
            TreeLeaf::Account(leaf) => leaf.account,
            TreeLeaf::Signer(_) => unreachable!("accounts come first"),
        };
        let signer_of = |leaf: &TreeLeaf| match leaf {
            TreeLeaf::Signer(leaf) => leaf.signer,
            TreeLeaf::Account(_) => unreachable!("signers come last"),
        };
        assert!(strictly_increasing(accounts, account_of));
        assert!(strictly_increasing(signers, signer_of));
        let keys: Vec<Hash> = opened.iter().map(TreeLeaf::key).collect();
        let mut by_key: Vec<usize> = (0..opened.len()).collect();
        by_key.sort_unstable_by_key(|&i| keys[i]);
        // A neighbor with an empty or non-canonical record has no leaf hash;
        // the walk rejects it.
        let neighbors = items
            .iter()
            .filter_map(|item| match item {
                TreeItem::Leaf(leaf) if leaf.present() && leaf.canonical() => {
                    Some((Digest(leaf.key()), Digest(leaf.hash())))
                }
                TreeItem::Leaf(_) => Some((Digest([0; 32]), Digest([0; 32]))),
                _ => None,
            })
            .collect();
        PartialState {
            meta: meta.without_tree(),
            counts: meta.counts(),
            opened,
            accounts_opened,
            keys,
            by_key,
            items,
            neighbors,
            root_unchanged: None,
        }
    }

    /// The opened leaves: accounts in account order, then signers in signer
    /// order, absent ones included.
    pub fn opened(&self) -> &[TreeLeaf] {
        &self.opened
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = PARTIAL_MAGIC.to_vec();
        out.extend(self.meta.encode_meta_with(self.counts));
        let (accounts, signers) = self.opened.split_at(self.accounts_opened);
        for part in [accounts, signers] {
            put_u32(&mut out, u32::try_from(part.len()).expect("bounded"));
            for leaf in part {
                put_leaf(&mut out, leaf);
            }
        }
        put_u32(&mut out, u32::try_from(self.items.len()).expect("bounded"));
        for item in &self.items {
            match item {
                TreeItem::Node => put_u8(&mut out, TAG_NODE),
                TreeItem::Hash(hash) => {
                    put_u8(&mut out, TAG_HASH);
                    out.extend_from_slice(&hash.0);
                }
                TreeItem::Leaf(leaf @ TreeLeaf::Account(_)) => {
                    put_u8(&mut out, TAG_LEAF);
                    put_leaf(&mut out, leaf);
                }
                TreeItem::Leaf(leaf @ TreeLeaf::Signer(_)) => {
                    put_u8(&mut out, TAG_SIGNER_LEAF);
                    put_leaf(&mut out, leaf);
                }
                TreeItem::Opened => put_u8(&mut out, TAG_OPENED),
            }
        }
        out
    }

    /// Decodes and checks the multiproof's shape. Whether it matches a
    /// committed root is decided by comparing [`PartialState::commit`] with
    /// the commitment the state must have.
    pub fn decode(bytes: &[u8]) -> Result<PartialState, DecodeError> {
        let mut reader = Reader::new(bytes);
        if reader.array::<8>()? != PARTIAL_MAGIC {
            return Err(DecodeError::BadHeader);
        }
        let (meta, counts) = decode_meta(&mut reader)?;
        let accounts_opened = reader.u32()?;
        if accounts_opened > STATE_ACCOUNTS_MAX {
            return Err(DecodeError::TooLarge);
        }
        let mut accounts = Vec::with_capacity(accounts_opened as usize);
        for _ in 0..accounts_opened {
            accounts.push(read_account(&mut reader)?);
        }
        if !strictly_increasing(&accounts, |leaf| leaf.account) {
            return Err(DecodeError::NotCanonical);
        }
        let signers_opened = reader.u32()?;
        if signers_opened > STATE_SIGNERS_MAX {
            return Err(DecodeError::TooLarge);
        }
        let mut signers = Vec::with_capacity(signers_opened as usize);
        for _ in 0..signers_opened {
            signers.push(read_signer_any(&mut reader)?);
        }
        if !strictly_increasing(&signers, |leaf| leaf.signer) {
            return Err(DecodeError::NotCanonical);
        }
        let items = read_items(&mut reader, accounts_opened + signers_opened)?;
        reader.finish()?;
        // The unopened accounts must be able to hold the unopened onboarded
        // ones (every onboarded account is present). Otherwise a later,
        // legitimate update would break `counterparty_count <= account_count`.
        let present = accounts.iter().filter(|l| l.present()).count();
        let onboarded = accounts.iter().filter(|l| l.flags != 0).count();
        if present > counts.accounts as usize || onboarded > counts.counterparties as usize {
            return Err(DecodeError::Invalid);
        }
        let unopened = counts.accounts as usize - present;
        if counts.counterparties as usize - onboarded > unopened {
            return Err(DecodeError::Invalid);
        }
        assert!(onboarded <= present);
        if signers.iter().filter(|l| l.present()).count() > counts.signers as usize {
            return Err(DecodeError::Invalid);
        }
        let opened: Vec<TreeLeaf> = accounts
            .into_iter()
            .map(TreeLeaf::Account)
            .chain(signers.into_iter().map(TreeLeaf::Signer))
            .collect();
        let mut partial = PartialState::assemble(&meta, opened, accounts_opened as usize, items);
        partial.counts = counts;
        partial.root_unchanged = Some(partial.root()?);
        Ok(partial)
    }

    fn account(&self, account: u64) -> Result<(usize, AccountLeaf), StateError> {
        let index = self.opened[..self.accounts_opened]
            .binary_search_by_key(&account, |leaf| match leaf {
                TreeLeaf::Account(leaf) => leaf.account,
                TreeLeaf::Signer(_) => unreachable!("accounts come first"),
            })
            .map_err(|_| StateError::NotOpened { account })?;
        match self.opened[index] {
            TreeLeaf::Account(leaf) => Ok((index, leaf)),
            TreeLeaf::Signer(_) => unreachable!("accounts come first"),
        }
    }

    fn signer_index(&self, signer: &[u8; 32]) -> Result<(usize, SignerLeaf), StateError> {
        let offset = self.accounts_opened;
        let index = self.opened[offset..]
            .binary_search_by_key(signer, |leaf| match leaf {
                TreeLeaf::Signer(leaf) => leaf.signer,
                TreeLeaf::Account(_) => unreachable!("signers come last"),
            })
            .map_err(|_| StateError::SignerNotOpened { signer: *signer })?;
        match self.opened[offset + index] {
            TreeLeaf::Signer(leaf) => Ok((offset + index, leaf)),
            TreeLeaf::Account(_) => unreachable!("signers come last"),
        }
    }

    /// Replaces an opened leaf and keeps the whole-state counts.
    fn update(&mut self, index: usize, leaf: TreeLeaf) {
        let before = self.opened[index];
        let counts = &mut self.counts;
        match (before, leaf) {
            (TreeLeaf::Account(before), TreeLeaf::Account(after)) => {
                assert_eq!(before.account, after.account);
                let accounts = counts.accounts + u32::from(after.present());
                counts.accounts = accounts - u32::from(before.present());
                let counterparties = counts.counterparties + u32::from(after.flags != 0);
                counts.counterparties = counterparties - u32::from(before.flags != 0);
                assert!(counts.accounts <= STATE_ACCOUNTS_MAX);
                assert!(counts.counterparties <= counts.accounts);
            }
            (TreeLeaf::Signer(before), TreeLeaf::Signer(after)) => {
                assert_eq!(before.signer, after.signer);
                assert!(after.canonical());
                let signers = counts.signers + u32::from(after.present());
                counts.signers = signers - u32::from(before.present());
                assert!(counts.signers <= STATE_SIGNERS_MAX);
            }
            _ => unreachable!("an opened leaf keeps its kind"),
        }
        self.opened[index] = leaf;
        self.root_unchanged = None;
    }

    /// The account tree root from the proof and the current opened values.
    /// Fails only on a malformed proof, whatever the values.
    pub fn root(&self) -> Result<Hash, DecodeError> {
        let mut tasks: Vec<Task> = Vec::with_capacity(2 * KEY_BITS as usize + 2);
        let mut results: Vec<Subtree> = Vec::with_capacity(KEY_BITS as usize + 2);
        let mut items = self.items.iter();
        let mut neighbors = self.neighbors.iter();
        // The path to the current position. Pre-order entry sets bit
        // `depth - 1`; deeper bits are stale but never read at `depth`.
        let mut path: Hash = [0; 32];
        tasks.push(Task::Enter {
            lo: 0,
            hi: self.by_key.len(),
            depth: 0,
            right: false,
        });
        // Each item is entered once, and each Node adds one Combine.
        for _ in 0..2 * self.items.len() + 1 {
            let Some(task) = tasks.pop() else {
                break;
            };
            let (lo, hi, depth, right) = match task {
                Task::Combine => {
                    let right = results.pop().expect("right child");
                    let left = results.pop().expect("left child");
                    results.push(accounts_tree::combine(left, right));
                    continue;
                }
                Task::Enter {
                    lo,
                    hi,
                    depth,
                    right,
                } => (lo, hi, depth, right),
            };
            if depth > 0 {
                let (byte, mask) = (((depth - 1) / 8) as usize, 0x80u8 >> ((depth - 1) % 8));
                path[byte] = if right {
                    path[byte] | mask
                } else {
                    path[byte] & !mask
                };
            }
            match items.next().ok_or(DecodeError::Truncated)? {
                TreeItem::Node => {
                    if depth >= KEY_BITS - 1 {
                        return Err(DecodeError::Invalid);
                    }
                    let split =
                        lo + self.by_key[lo..hi].partition_point(|&i| !bit(&self.keys[i], depth));
                    tasks.push(Task::Combine);
                    tasks.push(Task::Enter {
                        lo: split,
                        hi,
                        depth: depth + 1,
                        right: true,
                    });
                    tasks.push(Task::Enter {
                        lo,
                        hi: split,
                        depth: depth + 1,
                        right: false,
                    });
                }
                TreeItem::Hash(digest) => {
                    if lo != hi || digest.0 == accounts_tree::ACCOUNTS_ROOT_EMPTY {
                        return Err(DecodeError::Invalid);
                    }
                    results.push(Subtree::Node(*digest));
                }
                TreeItem::Leaf(leaf) => {
                    let neighbor = *neighbors.next().expect("one per leaf item");
                    self.check_neighbor(leaf, &neighbor.0 .0, &path, lo, hi, depth)?;
                    results.push(self.terminal(lo, hi, depth, Some(neighbor)));
                }
                TreeItem::Opened => results.push(self.terminal(lo, hi, depth, None)),
            }
        }
        if !tasks.is_empty() {
            return Err(DecodeError::Truncated);
        }
        if items.next().is_some() {
            return Err(DecodeError::TrailingBytes);
        }
        assert_eq!(results.len(), 1);
        Ok(results[0].hash())
    }

    /// Checks an unopened leaf, with key `key`, at the position `path` (its
    /// first `depth` bits) that `by_key[lo..hi]` lead into. Its key must
    /// start with that path, and it must not be one of the opened accounts.
    fn check_neighbor(
        &self,
        leaf: &TreeLeaf,
        key: &Hash,
        path: &Hash,
        lo: usize,
        hi: usize,
        depth: u32,
    ) -> Result<(), DecodeError> {
        if !leaf.present() || !leaf.canonical() {
            return Err(DecodeError::Invalid);
        }
        // An opened leaf on this path would be in `by_key[lo..hi]`.
        let opened = self.by_key[lo..hi].iter().any(|&i| self.keys[i] == *key);
        if !shares_prefix(key, path, depth) || opened {
            return Err(DecodeError::Invalid);
        }
        Ok(())
    }

    /// The subtree at `depth` holding the present accounts of
    /// `by_key[lo..hi]` and `neighbor`, if any.
    fn terminal(
        &self,
        lo: usize,
        hi: usize,
        depth: u32,
        neighbor: Option<(Digest, Digest)>,
    ) -> Subtree {
        let opened = &self.by_key[lo..hi];
        let present_count = opened.iter().filter(|&&i| self.opened[i].present()).count();
        // Almost every terminal holds at most one leaf: no tree to build.
        match (present_count, neighbor) {
            (0, None) => return Subtree::Empty,
            (0, Some((_, digest))) => return Subtree::Leaf(digest),
            (1, None) => {
                let i = *opened
                    .iter()
                    .find(|&&i| self.opened[i].present())
                    .expect("one");
                return Subtree::Leaf(Digest(self.opened[i].hash()));
            }
            _ => {}
        }
        let mut keyed: Vec<(Hash, Hash)> = opened
            .iter()
            .filter(|&&i| self.opened[i].present())
            .map(|&i| (self.keys[i], self.opened[i].hash()))
            .chain(neighbor.map(|(key, hash)| (key.0, hash.0)))
            .collect();
        keyed.sort_unstable_by_key(|(key, _)| *key);
        accounts_tree::subtree(&keyed, depth)
    }
}

impl PolicyState for PartialState {
    fn meta(&self) -> &State {
        &self.meta
    }

    fn meta_mut(&mut self) -> &mut State {
        &mut self.meta
    }

    fn balance(&self, account: u64) -> Result<i64, StateError> {
        Ok(self.account(account)?.1.balance)
    }

    fn set_balance(&mut self, account: u64, balance: i64) -> Result<(), StateError> {
        let (index, leaf) = self.account(account)?;
        self.update(index, TreeLeaf::Account(AccountLeaf { balance, ..leaf }));
        Ok(())
    }

    fn counterparty(&self, account: u64) -> Result<bool, StateError> {
        Ok(self.account(account)?.1.flags & ACCOUNT_FLAG_ONBOARDED != 0)
    }

    fn set_counterparty(&mut self, account: u64, onboarded: bool) -> Result<(), StateError> {
        let (index, leaf) = self.account(account)?;
        let flags = if onboarded { ACCOUNT_FLAG_ONBOARDED } else { 0 };
        self.update(index, TreeLeaf::Account(AccountLeaf { flags, ..leaf }));
        Ok(())
    }

    fn account_count(&self) -> usize {
        self.counts.accounts as usize
    }

    fn counterparty_count(&self) -> usize {
        self.counts.counterparties as usize
    }

    fn signer(&self, signer: &[u8; 32]) -> Result<SignerLeaf, StateError> {
        Ok(self.signer_index(signer)?.1)
    }

    fn set_signer(&mut self, leaf: SignerLeaf) -> Result<(), StateError> {
        let (index, _) = self.signer_index(&leaf.signer)?;
        self.update(index, TreeLeaf::Signer(leaf));
        Ok(())
    }

    fn signer_count(&self) -> usize {
        self.counts.signers as usize
    }

    fn commit(&self, salt: &Salt) -> StateCommitment {
        let meta = self.meta.encode_meta_with(self.counts);
        let root = self
            .root_unchanged
            .unwrap_or_else(|| self.root().expect("shape checked when decoded or built"));
        StateCommitment::of_parts(&sha256(&[&meta]), &root, salt)
    }
}

/// Opens exactly the accounts and signers that checking `entries` reads or
/// writes, by running the check natively over the full state and recording
/// them.
pub fn open_for_batch<E: Leaf>(
    policy_bytes: &[u8],
    state: &State,
    window: Window,
    entries: &[E],
) -> Result<PartialState, Rejection> {
    let recording = Recording {
        state: state.clone(),
        touched: RefCell::new(Vec::new()),
        signers: RefCell::new(Vec::new()),
    };
    let (_, recording) = check_batch(policy_bytes, recording, &[0; 32], &[0; 32], window, entries)?;
    Ok(PartialState::open_with(
        state,
        &recording.touched.into_inner(),
        &recording.signers.into_inner(),
    ))
}

/// The full state, noting every account and signer a rule touches.
struct Recording {
    state: State,
    touched: RefCell<Vec<u64>>,
    signers: RefCell<Vec<[u8; 32]>>,
}

impl Recording {
    fn touch(&self, account: u64) {
        self.touched.borrow_mut().push(account);
    }
}

impl PolicyState for Recording {
    fn meta(&self) -> &State {
        &self.state
    }

    fn meta_mut(&mut self) -> &mut State {
        &mut self.state
    }

    fn balance(&self, account: u64) -> Result<i64, StateError> {
        self.touch(account);
        Ok(self.state.balance(account))
    }

    fn set_balance(&mut self, account: u64, balance: i64) -> Result<(), StateError> {
        self.touch(account);
        PolicyState::set_balance(&mut self.state, account, balance)
    }

    fn counterparty(&self, account: u64) -> Result<bool, StateError> {
        self.touch(account);
        Ok(self.state.counterparty(account))
    }

    fn set_counterparty(&mut self, account: u64, onboarded: bool) -> Result<(), StateError> {
        self.touch(account);
        PolicyState::set_counterparty(&mut self.state, account, onboarded)
    }

    fn account_count(&self) -> usize {
        self.state.account_count()
    }

    fn counterparty_count(&self) -> usize {
        self.state.counterparty_count()
    }

    fn signer(&self, signer: &[u8; 32]) -> Result<SignerLeaf, StateError> {
        self.signers.borrow_mut().push(*signer);
        Ok(self.state.signer(signer))
    }

    fn set_signer(&mut self, leaf: SignerLeaf) -> Result<(), StateError> {
        self.signers.borrow_mut().push(leaf.signer);
        PolicyState::set_signer(&mut self.state, leaf)
    }

    fn signer_count(&self) -> usize {
        self.state.signer_count()
    }

    fn commit(&self, salt: &Salt) -> StateCommitment {
        self.state.commit(salt)
    }
}

enum Task {
    /// The next item covers the subtree at `depth`, the `right` or left
    /// child of its parent, that the opened accounts `by_key[lo..hi]` lead
    /// into.
    Enter {
        lo: usize,
        hi: usize,
        depth: u32,
        right: bool,
    },
    Combine,
}

fn put_leaf(out: &mut Vec<u8>, leaf: &TreeLeaf) {
    match leaf {
        TreeLeaf::Account(leaf) => put_account(out, leaf),
        TreeLeaf::Signer(leaf) => put_signer(out, leaf),
    }
}

fn read_account(reader: &mut Reader<'_>) -> Result<AccountLeaf, DecodeError> {
    let leaf = AccountLeaf {
        account: reader.u64()?,
        balance: reader.i64()?,
        flags: reader.u8()?,
    };
    if leaf.flags & !ACCOUNT_FLAGS_ALL != 0 {
        return Err(DecodeError::NotCanonical);
    }
    Ok(leaf)
}

/// `opened_count` counts opened accounts and signers.
fn read_items(reader: &mut Reader<'_>, opened_count: u32) -> Result<Vec<TreeItem>, DecodeError> {
    let count = reader.u32()?;
    let count_max = 2 * u64::from(KEY_BITS) * u64::from(opened_count.max(1)) + 1;
    if u64::from(count) > count_max {
        return Err(DecodeError::TooLarge);
    }
    let mut items = Vec::with_capacity(count as usize);
    for _ in 0..count {
        items.push(match reader.u8()? {
            TAG_NODE => TreeItem::Node,
            TAG_HASH => TreeItem::Hash(Digest(reader.array()?)),
            TAG_LEAF => TreeItem::Leaf(TreeLeaf::Account(read_account(reader)?)),
            TAG_OPENED => TreeItem::Opened,
            TAG_SIGNER_LEAF => TreeItem::Leaf(TreeLeaf::Signer(read_signer_any(reader)?)),
            _ => return Err(DecodeError::BadTag),
        });
    }
    Ok(items)
}

/// The pre-order proof for `opened_keys` (sorted) over every leaf of the
/// tree (sorted by key).
fn prune(leaves: &[(Hash, TreeLeaf)], opened_keys: &[Hash]) -> Vec<TreeItem> {
    struct Enter {
        lo: usize,
        hi: usize,
        opened_lo: usize,
        opened_hi: usize,
        depth: u32,
    }
    let mut items = Vec::new();
    let mut tasks = Vec::with_capacity(KEY_BITS as usize + 2);
    tasks.push(Enter {
        lo: 0,
        hi: leaves.len(),
        opened_lo: 0,
        opened_hi: opened_keys.len(),
        depth: 0,
    });
    let iterations_max = 2 * KEY_BITS as usize * opened_keys.len().max(1) + 1;
    for _ in 0..iterations_max {
        let Some(Enter {
            lo,
            hi,
            opened_lo,
            opened_hi,
            depth,
        }) = tasks.pop()
        else {
            break;
        };
        let real = &leaves[lo..hi];
        let opened = &opened_keys[opened_lo..opened_hi];
        let item = match (real.len(), opened.is_empty()) {
            (0, _) => TreeItem::Opened,
            (1, _) if opened.contains(&real[0].0) => TreeItem::Opened,
            (1, _) => TreeItem::Leaf(real[0].1),
            (_, true) => {
                let keyed: Vec<(Hash, Hash)> = real.iter().map(|(k, l)| (*k, l.hash())).collect();
                TreeItem::Hash(Digest(accounts_tree::subtree(&keyed, depth).hash()))
            }
            (_, false) => {
                let split = lo + real.partition_point(|(k, _)| !bit(k, depth));
                let opened_split = opened_lo + opened.partition_point(|k| !bit(k, depth));
                tasks.push(Enter {
                    lo: split,
                    hi,
                    opened_lo: opened_split,
                    opened_hi,
                    depth: depth + 1,
                });
                tasks.push(Enter {
                    lo,
                    hi: split,
                    opened_lo,
                    opened_hi: opened_split,
                    depth: depth + 1,
                });
                TreeItem::Node
            }
        };
        items.push(item);
    }
    assert!(tasks.is_empty());
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    /// `count` accounts drawn from 0..3 * count and as many signers from
    /// [0; 32]..[3 * count; 32], so openings hit both present and absent ones.
    fn random_state(rng: &mut Rng, count: u64) -> State {
        let mut state = State::default();
        state.last_timestamp = Some(9);
        for _ in 0..count {
            let account = rng.below(3 * count + 1);
            state.set_balance(account, rng.below(5) as i64 - 2).unwrap();
            state.set_counterparty(account, rng.below(3) == 0).unwrap();
            random_signer_change(rng, &mut state, count);
        }
        state
    }

    fn signer(rng: &mut Rng, count: u64) -> [u8; 32] {
        [rng.below(3 * count + 2) as u8; 32]
    }

    /// Sets a random signer's sequence number or spend, either possibly to
    /// zero, so records appear, change, and vanish.
    fn random_signer_change(rng: &mut Rng, state: &mut State, count: u64) {
        let signer = signer(rng, count);
        let after = changed(rng, state.signer(&signer));
        state.set_signer(after).unwrap();
    }

    fn changed(rng: &mut Rng, before: SignerLeaf) -> SignerLeaf {
        if rng.below(2) == 0 {
            SignerLeaf {
                seq: rng.below(3),
                ..before
            }
        } else {
            let spent = rng.below(3);
            let period = if spent == 0 { 0 } else { 1 + rng.below(2) };
            SignerLeaf {
                spend: crate::Spend { period, spent },
                ..before
            }
        }
    }

    #[test]
    fn openings_track_the_full_state_through_splits_and_collapses() {
        // Catches: a wrong split or collapse when an opened account appears
        // or vanishes next to another account, which would give a root no
        // full state has.
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        for count in [0u64, 1, 2, 3, 5, 17, 100, 400] {
            for _ in 0..8 {
                let mut full = random_state(&mut rng, count);
                let opened: Vec<u64> = (0..1 + rng.below(6))
                    .map(|_| rng.below(3 * count + 2))
                    .collect();
                let signers: Vec<[u8; 32]> =
                    (0..rng.below(4)).map(|_| signer(&mut rng, count)).collect();
                let open = PartialState::open_with(&full, &opened, &signers);
                let mut partial = PartialState::decode(&open.encode()).unwrap();
                assert_eq!(partial.root(), Ok(full.tree_root()));
                assert_eq!(
                    PolicyState::commit(&partial, &[7; 32]),
                    full.commit(&[7; 32])
                );
                for _ in 0..12 {
                    let account = opened[rng.below(opened.len() as u64) as usize];
                    if !signers.is_empty() && rng.below(3) == 0 {
                        let signer = signers[rng.below(signers.len() as u64) as usize];
                        let after = changed(&mut rng, full.signer(&signer));
                        full.set_signer(after).unwrap();
                        partial.set_signer(after).unwrap();
                        assert_eq!(PolicyState::signer_count(&partial), full.signer_count());
                    } else if rng.below(2) == 0 {
                        let balance = rng.below(3) as i64 - 1;
                        full.set_balance(account, balance).unwrap();
                        partial.set_balance(account, balance).unwrap();
                    } else {
                        let onboarded = rng.below(2) == 0;
                        full.set_counterparty(account, onboarded).unwrap();
                        partial.set_counterparty(account, onboarded).unwrap();
                    }
                    assert_eq!(
                        PolicyState::commit(&partial, &[7; 32]),
                        full.commit(&[7; 32]),
                        "count {count}"
                    );
                    assert_eq!(PolicyState::account_count(&partial), full.account_count());
                }
                let unopened = (0..).find(|a| !opened.contains(a)).unwrap();
                assert_eq!(
                    partial.balance(unopened),
                    Err(StateError::NotOpened { account: unopened })
                );
                let hidden = (0..=u8::MAX)
                    .map(|b| [b; 32])
                    .find(|s| !signers.contains(s))
                    .unwrap();
                assert_eq!(
                    PolicyState::signer(&partial, &hidden),
                    Err(StateError::SignerNotOpened { signer: hidden })
                );
            }
        }
    }

    /// Accounts 0..40 with balances 1..=40 and signers [0; 32]..[40; 32]
    /// with sequence numbers 1..=40; opens accounts 3 (present) and 1000
    /// (absent) and signers [5; 32] (present) and [99; 32] (absent).
    fn sample() -> (State, PartialState) {
        let mut state = State::default();
        for i in 0..40u8 {
            state.set_balance(u64::from(i), i64::from(i) + 1).unwrap();
            state.set_seq(&[i; 32], u64::from(i) + 1).unwrap();
        }
        let partial = PartialState::open_with(&state, &[3, 1000], &[[5; 32], [99; 32]]);
        (state, partial)
    }

    fn account_mut(leaf: &mut TreeLeaf) -> &mut AccountLeaf {
        match leaf {
            TreeLeaf::Account(leaf) => leaf,
            TreeLeaf::Signer(_) => panic!("an account"),
        }
    }

    fn signer_mut(leaf: &mut TreeLeaf) -> &mut SignerLeaf {
        match leaf {
            TreeLeaf::Signer(leaf) => leaf,
            TreeLeaf::Account(_) => panic!("a signer"),
        }
    }

    #[test]
    fn forged_openings_miss_the_commitment() {
        // Catches: a prover opening an account or signer with a value or
        // presence other than the committed one (a signer replaying an old
        // sequence number), or editing a neighbor.
        let (state, honest) = sample();
        let expected = state.commit(&[1; 32]);
        assert_eq!(PolicyState::commit(&honest, &[1; 32]), expected);
        let mut forgeries = Vec::new();
        let forge = |change: &dyn Fn(&mut PartialState)| {
            let mut forged = honest.clone();
            change(&mut forged);
            PartialState::decode(&forged.encode()).map(|p| PolicyState::commit(&p, &[1; 32]))
        };
        forgeries.push(forge(&|p| account_mut(&mut p.opened[0]).balance = 5));
        forgeries.push(forge(&|p| account_mut(&mut p.opened[0]).flags = 1));
        forgeries.push(forge(&|p| account_mut(&mut p.opened[0]).balance = 0));
        forgeries.push(forge(&|p| account_mut(&mut p.opened[1]).balance = 5));
        forgeries.push(forge(&|p| signer_mut(&mut p.opened[2]).seq = 1));
        forgeries.push(forge(&|p| signer_mut(&mut p.opened[2]).seq = 0));
        forgeries.push(forge(&|p| signer_mut(&mut p.opened[3]).seq = 1));
        forgeries.push(forge(&|p| {
            let leaf = p.items.iter_mut().find_map(|item| match item {
                TreeItem::Leaf(leaf @ TreeLeaf::Account(_)) => Some(leaf),
                _ => None,
            });
            account_mut(leaf.expect("a neighbor account")).balance += 1;
        }));
        forgeries.push(forge(&|p| {
            let leaf = p.items.iter_mut().find_map(|item| match item {
                TreeItem::Leaf(leaf @ TreeLeaf::Signer(_)) => Some(leaf),
                _ => None,
            });
            signer_mut(leaf.expect("a neighbor signer")).seq -= 1;
        }));
        forgeries.push(forge(&|p| p.counts.accounts += 1));
        forgeries.push(forge(&|p| p.counts.signers += 1));
        for (index, forged) in forgeries.iter().enumerate() {
            assert_ne!(forged.as_ref().ok(), Some(&expected), "forgery {index}");
        }
    }

    #[test]
    fn malformed_proofs_are_rejected() {
        let (state, honest) = sample();
        let root = |change: &dyn Fn(&mut Vec<TreeItem>)| {
            let mut forged = honest.clone();
            change(&mut forged.items);
            PartialState::decode(&forged.encode()).map(|p| p.root_unchanged.unwrap())
        };
        // The whole tree as one hash: an opened path must be walked.
        assert_eq!(
            root(&|items| *items = vec![TreeItem::Hash(Digest(state.tree_root()))]),
            Err(DecodeError::Invalid)
        );
        // An opened account passed as a neighbor leaf as well.
        let opened_leaf = honest.opened[0];
        assert_eq!(
            root(&|items| {
                let at = items.iter().position(|i| *i == TreeItem::Opened).unwrap();
                items[at] = TreeItem::Leaf(opened_leaf);
            }),
            Err(DecodeError::Invalid)
        );
        assert_eq!(
            root(&|items| {
                items.pop();
            }),
            Err(DecodeError::Truncated)
        );
        assert_eq!(
            root(&|items| items.push(TreeItem::Opened)),
            Err(DecodeError::TrailingBytes)
        );
        let mut bytes = honest.encode();
        bytes[..8].copy_from_slice(b"arbor/p3");
        assert_eq!(PartialState::decode(&bytes), Err(DecodeError::BadHeader));
    }

    #[test]
    fn counts_the_unopened_accounts_cannot_hold_are_rejected() {
        // Found by fuzz/policy_state: one account in the state, onboarded,
        // while the opened account is present but not onboarded. Decoding
        // accepted it, and onboarding the opened account then broke the
        // `counterparty_count <= account_count` invariant (a guest panic).
        let mut state = State::default();
        state.set_balance(5, 10).unwrap();
        let mut partial = PartialState::open(&state, &[5]);
        assert_eq!(
            (partial.counts.accounts, partial.counts.counterparties),
            (1, 0)
        );
        assert!(PartialState::decode(&partial.encode()).is_ok());
        partial.counts.counterparties = 1;
        assert_eq!(
            PartialState::decode(&partial.encode()),
            Err(DecodeError::Invalid)
        );
        // With room for an unopened onboarded account, the counts decode.
        partial.counts.accounts = 2;
        assert!(PartialState::decode(&partial.encode()).is_ok());
        // More present signers opened than the state holds.
        let mut state = State::default();
        state.set_seq(&[1; 32], 1).unwrap();
        let mut partial = PartialState::open_with(&state, &[], &[[1; 32]]);
        assert!(PartialState::decode(&partial.encode()).is_ok());
        partial.counts.signers = 0;
        assert_eq!(
            PartialState::decode(&partial.encode()),
            Err(DecodeError::Invalid)
        );
    }
}
