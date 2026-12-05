//! Signed policy transitions: how a log changes its rules without a new chain.
//!
//! A transition is a log leaf of its own. Layout, all integers little-endian:
//!
//! ```text
//! magic           8 bytes   "arbor/t2"
//! origin_id       32 bytes  OriginId of the log; the new policy must name the same origin
//! time            u64       strictly after every earlier leaf's timestamp
//! policy_id_old   32 bytes  the policy in force when the leaf is checked
//! policy_id_new   32 bytes  PolicyId of the bytes below
//! effective_time  u64       when the new policy may take effect
//! policy_len      u32       1 through POLICY_BYTES_MAX
//! policy          policy_len bytes, the canonical new policy
//! sig_count       u8        0 through GOVERNANCE_ADMINS_MAX
//! signatures      sig_count x { admin key ID 32, signature 64 }, IDs strictly increasing
//! ```
//!
//! Every signature covers every byte before `sig_count`, magic included. The
//! policy in force must have a [`GovernanceRule`]; its admins sign.
//!
//! - **Immediate**: `sig_count >= quorum` and `effective_time <= time`. Allowed
//!   when the rule's delay is 0, or when the new policy
//!   [only restricts](Policy::only_restricts) the old one: revoking a
//!   compromised signer takes effect at this very leaf.
//! - **Announced**: `sig_count >= quorum` and `effective_time >= time + delay`.
//!   The state records it as pending, and every statement exposes it until it
//!   takes effect, so auditors see the change coming. A later announcement
//!   replaces it; an immediate transition to the policy in force cancels it.
//! - **Activation**: `sig_count == 0`, naming the pending policy and its
//!   `effective_time`, timestamped at or after it. Anyone may append it.
//!
//! The switch happens at the transition leaf: the leaves after it are checked
//! under the new policy. The state carries over unchanged (balances, flags,
//! sequence numbers, spending), and a switch clears any pending announcement,
//! so a revocation also cancels a loosening announced under the old keys.
//! No transition is accepted while a signed manifest is open, because its
//! remaining entries were vouched for under the old policy.
//!
//! Replay: `time` must exceed the state's last timestamp, which every leaf
//! advances whether or not a time rule is active, so an old transition can
//! never be appended again, and the origin ID keeps a transition signed for
//! one log out of every other log the same admins govern.

use alloc::vec::Vec;

use crate::codec::{put_u32, put_u64, DecodeError, Reader};
use crate::entry::{SIGNATURE_BYTES, SIGNER_BYTES};
use crate::policy::{GovernanceRule, OriginId, PolicyId};
use crate::{GOVERNANCE_ADMINS_MAX, POLICY_BYTES_MAX};

/// First bytes of every transition, and its signature domain separator.
pub const TRANSITION_MAGIC: [u8; 8] = *b"arbor/t2";
const HEADER_BYTES: usize = 8 + 32 + 8 + 32 + 32 + 8 + 4;
const SIGNATURE_RECORD_BYTES: usize = SIGNER_BYTES + SIGNATURE_BYTES;

/// One admin's signature.
pub type AdminSignature = ([u8; SIGNER_BYTES], [u8; SIGNATURE_BYTES]);

/// A parsed transition leaf. Parsing checks structure only.
#[derive(Clone, Debug)]
pub struct Transition<'a> {
    bytes: &'a [u8],
    pub origin_id: OriginId,
    pub time: u64,
    pub policy_id_old: PolicyId,
    pub policy_id_new: PolicyId,
    pub effective_time: u64,
    /// The new policy's canonical bytes.
    pub policy: &'a [u8],
    signatures: [AdminSignature; GOVERNANCE_ADMINS_MAX as usize],
    signature_count: usize,
    signed_len: usize,
}

impl<'a> Transition<'a> {
    /// True when `bytes` claims to be a transition. Says nothing about validity.
    pub fn is_transition(bytes: &[u8]) -> bool {
        bytes.starts_with(&TRANSITION_MAGIC)
    }

    pub fn parse(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        let bytes_max = HEADER_BYTES
            + POLICY_BYTES_MAX as usize
            + 1
            + GOVERNANCE_ADMINS_MAX as usize * SIGNATURE_RECORD_BYTES;
        if bytes.len() > bytes_max {
            return Err(DecodeError::TooLarge);
        }
        let mut reader = Reader::new(bytes);
        if reader.array::<8>()? != TRANSITION_MAGIC {
            return Err(DecodeError::BadHeader);
        }
        let origin_id = OriginId(reader.array()?);
        let time = reader.u64()?;
        let policy_id_old = PolicyId(reader.array()?);
        let policy_id_new = PolicyId(reader.array()?);
        let effective_time = reader.u64()?;
        let policy_len = reader.u32()?;
        if policy_len == 0 || policy_len > POLICY_BYTES_MAX {
            return Err(DecodeError::TooLarge);
        }
        let policy = reader.take(policy_len as usize)?;
        let signed_len = reader.offset();
        let signature_count = reader.count_u8(GOVERNANCE_ADMINS_MAX)? as usize;
        let mut signatures =
            [([0; SIGNER_BYTES], [0; SIGNATURE_BYTES]); GOVERNANCE_ADMINS_MAX as usize];
        for slot in signatures.iter_mut().take(signature_count) {
            *slot = (reader.array()?, reader.array()?);
        }
        // Strictly increasing IDs: an admin cannot count twice toward a quorum.
        if !signatures[..signature_count]
            .windows(2)
            .all(|pair| pair[0].0 < pair[1].0)
        {
            return Err(DecodeError::NotCanonical);
        }
        reader.finish()?;
        Ok(Self {
            bytes,
            origin_id,
            time,
            policy_id_old,
            policy_id_new,
            effective_time,
            policy,
            signatures,
            signature_count,
            signed_len,
        })
    }

    /// The bytes every admin signs: everything before `sig_count`.
    pub fn signed_message(&self) -> &'a [u8] {
        assert!(self.signed_len >= HEADER_BYTES);
        &self.bytes[..self.signed_len]
    }

    pub fn signatures(&self) -> &[AdminSignature] {
        &self.signatures[..self.signature_count]
    }
}

/// Builds a transition. `sign` returns the signatures of the admins who sign
/// the given message, in any order; return none for an activation. Used by
/// operators, admins, and tests, not the guest.
pub fn build_transition(
    origin_id: &OriginId,
    time: u64,
    policy_id_old: &PolicyId,
    policy_new: &[u8],
    effective_time: u64,
    sign: impl FnOnce(&[u8]) -> Vec<AdminSignature>,
) -> Vec<u8> {
    let policy_len = u32::try_from(policy_new.len()).expect("policy fits u32");
    assert!(policy_len > 0 && policy_len <= POLICY_BYTES_MAX);
    let mut out = Vec::with_capacity(HEADER_BYTES + policy_new.len() + 1);
    out.extend_from_slice(&TRANSITION_MAGIC);
    out.extend_from_slice(&origin_id.0);
    put_u64(&mut out, time);
    out.extend_from_slice(&policy_id_old.0);
    out.extend_from_slice(&PolicyId::of_bytes(policy_new).0);
    put_u64(&mut out, effective_time);
    put_u32(&mut out, policy_len);
    out.extend_from_slice(policy_new);
    let mut signatures = sign(&out);
    assert!(signatures.len() <= GOVERNANCE_ADMINS_MAX as usize);
    signatures.sort_by_key(|(id, _)| *id);
    out.push(u8::try_from(signatures.len()).expect("bounded above"));
    for (id, signature) in &signatures {
        out.extend_from_slice(id);
        out.extend_from_slice(signature);
    }
    out
}

/// The quorum check's inputs, shared with [`crate::Checker`].
pub(crate) fn quorum_met(rule: &GovernanceRule, signatures: usize) -> bool {
    assert!(rule.quorum >= 1);
    signatures >= usize::from(rule.quorum)
}
