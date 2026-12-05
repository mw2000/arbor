//! Evaluating a policy over a batch of entries.

use serde::{Deserialize, Serialize};

use alloc::boxed::Box;
use alloc::vec::Vec;
use arbor_core::CommittedEntry;

use crate::balances::{Halt, PolicyState, StateError};
use crate::codec::DecodeError;
use crate::entry::{Entry, SIGNATURE_BYTES};
use crate::hash::Hash;
use crate::manifest::{self, Manifest};
use crate::policy::{Policy, PolicyId, SignerRule};
use crate::rules::controls::{self, Onboarding};
use crate::rules::{self, ledger, signer::SignerKeys, Violation};
use crate::state::{OpenManifest, PendingPolicy, Salt, Spend, State, StateCommitment};
use crate::transition::{self, Transition};
use crate::{
    BATCH_ENTRIES_MAX, BATCH_TRANSITIONS_MAX, LEDGER_POSTINGS_MAX, ONBOARDING_ACCOUNTS_MAX,
    STATE_SIGNERS_MAX,
};

/// The inclusive timestamp range a batch's entries must fall in. Public.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    pub not_before: u64,
    pub not_after: u64,
}

impl Window {
    /// A window that accepts every timestamp.
    pub const ANY: Window = Window {
        not_before: 0,
        not_after: u64::MAX,
    };
}

/// What a policy proof makes public. Nothing here reveals an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Statement {
    /// The rules every entry satisfied.
    pub policy_id: PolicyId,
    /// Commitment to the private state before the batch.
    pub state_before: StateCommitment,
    /// Commitment to the private state after the batch.
    pub state_after: StateCommitment,
    /// The window every timestamp fell in.
    pub window: Window,
    /// Number of leaves checked: entries and manifests.
    pub entry_count: u32,
    /// How many of the `entry_count` leaves are signed manifests rather than
    /// entries, so `entry_count - manifest_count` entries were logged.
    pub manifest_count: u32,
    /// Entries accepted under a manifest that is still open after the batch.
    /// Their signer has signed a digest that is not yet checked, so they are
    /// not yet proven signed. A verifier must not treat a log head with
    /// `entries_pending > 0` as fully signed.
    pub entries_pending: u32,
    /// The policy in force after the batch: `policy_id` unless a policy
    /// transition in the batch switched it.
    pub policy_id_after: PolicyId,
    /// The leaf, counted from the batch's first, at which the policy switched.
    pub transition_index: Option<u32>,
    /// A policy change governance announced that is not yet in force, so
    /// auditors see it before it takes effect.
    pub pending: Option<PendingPolicy>,
}

/// Why a batch was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// The policy bytes are not a canonical policy.
    Policy(DecodeError),
    /// The window's start is after its end.
    WindowInvalid,
    /// The batch has more than `BATCH_ENTRIES_MAX` entries.
    BatchTooLarge,
    /// Entry `index` broke a rule.
    Entry { index: u32, violation: Violation },
    /// The state lacks data leaf `index` needs (an account a partial state does
    /// not open). The witness is bad, not the entry.
    StateMissing { index: u32, error: StateError },
    /// Leaf `index` is a second policy switch in the batch: the statement
    /// names one, so the prover must cut the batch after each.
    TransitionsTooMany { index: u32 },
}

fn rejection(index: u32, halt: Halt) -> Rejection {
    match halt {
        Halt::Violation(violation) => Rejection::Entry { index, violation },
        Halt::State(error) => Rejection::StateMissing { index, error },
    }
}

/// A full [`State`] opens every account, so it never halts on missing data.
fn full(halt: Halt) -> Violation {
    match halt {
        Halt::Violation(violation) => violation,
        Halt::State(error) => panic!("a full State reported {error:?}"),
    }
}

/// A log leaf as the policy sees it: the entry (or manifest) bytes, and, in a
/// committed log, the 32-byte leaf commitment `commit_entry(nonce, entry)`
/// the log stores for it.
///
/// Signed manifests chain the commitments of the entries they cover, so an
/// entry covered by a manifest must come with its commitment. Plain bytes
/// have none: they work for every rule except manifest coverage.
/// [`CommittedEntry`] computes its commitment from its nonce, so it is always
/// the true leaf; the guest, which already computed the leaves to append
/// them, passes [`CommittedLeaf`] to avoid hashing each entry twice.
pub trait Leaf {
    fn entry(&self) -> &[u8];
    fn commitment(&self) -> Option<Hash>;
}

impl Leaf for [u8] {
    fn entry(&self) -> &[u8] {
        self
    }
    fn commitment(&self) -> Option<Hash> {
        None
    }
}

impl Leaf for Vec<u8> {
    fn entry(&self) -> &[u8] {
        self
    }
    fn commitment(&self) -> Option<Hash> {
        None
    }
}

impl<T: Leaf + ?Sized> Leaf for &T {
    fn entry(&self) -> &[u8] {
        (**self).entry()
    }
    fn commitment(&self) -> Option<Hash> {
        (**self).commitment()
    }
}

impl Leaf for CommittedEntry {
    fn entry(&self) -> &[u8] {
        &self.entry
    }
    fn commitment(&self) -> Option<Hash> {
        Some(self.leaf())
    }
}

/// An entry with its leaf commitment.
///
/// `commitment` must be the leaf the log stores for `entry`, that is
/// `arbor_core::commit_entry(nonce, entry)`: a manifest vouches for the
/// commitment, and only the commitment binds it to these bytes. The guest
/// passes the value it appends to the tree, so it cannot differ there.
#[derive(Clone, Copy, Debug)]
pub struct CommittedLeaf<'a> {
    pub entry: &'a [u8],
    pub commitment: Hash,
}

impl Leaf for CommittedLeaf<'_> {
    fn entry(&self) -> &[u8] {
        self.entry
    }
    fn commitment(&self) -> Option<Hash> {
        Some(self.commitment)
    }
}

/// Receives start and end marks around each step so the guest can count
/// cycles per rule. Labels are static and pair up exactly.
pub trait Meter {
    fn start(&mut self, label: &'static str);
    fn end(&mut self, label: &'static str);
}

/// A meter that records nothing.
pub struct NoMeter;

impl Meter for NoMeter {
    fn start(&mut self, _label: &'static str) {}
    fn end(&mut self, _label: &'static str) {}
}

/// Checks every leaf in `entries` against the policy encoded in `policy_bytes`.
///
/// `state` is the private state before the batch, hidden in the statement
/// under `salt_before`; on success the returned state is the state after,
/// hidden under `salt_after`. The leaf bytes appended to the log must be
/// exactly `entries`, which is what binds this check to the append proof.
///
/// Equivalent to [`Checker::new`] followed by [`Checker::apply`] on each leaf,
/// so batches compose: checking A and then B from the carried state accepts
/// or rejects exactly as checking A ++ B does, and ends in the same state,
/// for every split point, including one inside an open manifest.
pub fn check_batch<E: Leaf, S: PolicyState>(
    policy_bytes: &[u8],
    state: S,
    salt_before: &Salt,
    salt_after: &Salt,
    window: Window,
    entries: &[E],
) -> Result<(Statement, S), Rejection> {
    check_batch_metered(
        policy_bytes,
        state,
        salt_before,
        salt_after,
        window,
        entries,
        &mut NoMeter,
    )
}

/// [`check_batch`] with cycle marks around policy decoding, each rule, and
/// state commitments.
pub fn check_batch_metered<E: Leaf, S: PolicyState>(
    policy_bytes: &[u8],
    mut state: S,
    salt_before: &Salt,
    salt_after: &Salt,
    window: Window,
    entries: &[E],
    meter: &mut impl Meter,
) -> Result<(Statement, S), Rejection> {
    if entries.len() > BATCH_ENTRIES_MAX as usize {
        return Err(Rejection::BatchTooLarge);
    }
    meter.start("policy_decode");
    let checker = Checker::new(policy_bytes, window);
    meter.end("policy_decode");
    let mut checker = checker?;

    meter.start("state_commit");
    let state_before = state.commit(salt_before);
    meter.end("state_commit");

    let policy_id = checker.active.policy_id;
    let mut manifest_count = 0u32;
    let mut transition_index: Option<u32> = None;
    for (index, leaf) in entries.iter().enumerate() {
        let index = u32::try_from(index).expect("bounded by BATCH_ENTRIES_MAX");
        let applied = checker
            .apply_step(&mut state, leaf, meter)
            .map_err(|halt| rejection(index, halt))?;
        manifest_count += u32::from(applied == Applied::Manifest);
        if applied == Applied::Switch {
            if transition_index.is_some() {
                return Err(Rejection::TransitionsTooMany { index });
            }
            transition_index = Some(index);
        }
    }
    const { assert!(BATCH_TRANSITIONS_MAX == 1) };
    assert!(manifest_count as usize <= entries.len());

    meter.start("state_commit");
    let state_after = state.commit(salt_after);
    meter.end("state_commit");

    let statement = Statement {
        policy_id,
        state_before,
        state_after,
        window,
        entry_count: u32::try_from(entries.len()).expect("bounded by BATCH_ENTRIES_MAX"),
        manifest_count,
        entries_pending: state.meta().entries_pending(),
        policy_id_after: checker.active.policy_id,
        transition_index,
        pending: state.meta().pending,
    };
    assert!(transition_index.is_some() || statement.policy_id_after == statement.policy_id);
    Ok((statement, state))
}

/// A decoded policy and window that checks leaves one at a time.
///
/// For admission control: the sequencer keeps a speculative [`State`] and
/// applies each submission as it arrives, with the exact verdicts the guest
/// will reach over the same leaves. [`Checker::apply`] leaves the state
/// unchanged when it rejects, and [`Checker::apply_all`] admits a whole
/// submission or none of it, so neither needs to clone the state.
pub struct Checker {
    /// The policy in force. A policy transition replaces it at its leaf.
    active: Active,
    window: Window,
}

/// A decoded policy, with its allowlists parsed on first use.
struct Active {
    policy: Policy,
    policy_id: PolicyId,
    signer_keys: Option<SignerKeys>,
    /// The governance admins, who sign policy transitions.
    admin_keys: Option<SignerKeys>,
}

impl Active {
    fn new(policy: Policy, policy_id: PolicyId) -> Self {
        let signer_keys = policy.signer.as_ref().map(SignerKeys::new);
        let admin_keys = policy.governance.as_ref().map(|rule| {
            SignerKeys::new(&SignerRule {
                keys: rule.admins.clone(),
            })
        });
        Self {
            policy,
            policy_id,
            signer_keys,
            admin_keys,
        }
    }
}

/// What one accepted leaf was, for the batch statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Applied {
    Entry,
    Manifest,
    /// A transition that switched the policy (not an announcement).
    Switch,
}

/// What [`Checker::apply`] changes, so [`Checker::apply_all`] can undo it.
struct Undo {
    last_timestamp: Option<u64>,
    open: Option<OpenManifest>,
    /// A signer and its sequence number before a manifest bumped it.
    seq: Option<([u8; 32], u64)>,
    balances: [(u64, i64); LEDGER_POSTINGS_MAX as usize],
    balance_count: usize,
    /// A signer and its spend before a limit rule changed it.
    spend: Option<([u8; 32], Spend)>,
    /// Onboarding flags before an onboarding entry changed them.
    flags: [(u64, bool); ONBOARDING_ACCOUNTS_MAX as usize],
    flag_count: usize,
    pending: Option<PendingPolicy>,
    /// The policy in force before a transition switched it.
    active: Option<Box<Active>>,
}

/// The state changes one accepted leaf makes, computed before any of them is
/// applied, so a rejection leaves the state as it was. Lives on the stack for
/// one leaf; boxing the larger variant would allocate per entry in the guest.
#[allow(clippy::large_enum_variant)]
enum Step {
    /// A manifest opens: bump its signer's sequence number and record it.
    Open { seq: u64, open: OpenManifest },
    /// An entry: its timestamp, the open manifest after it, and its ledger changes.
    Entry {
        timestamp: u64,
        open: Option<OpenManifest>,
        ledger: Option<ledger::Changes>,
        /// The initiator's spend after this transaction, under a limit rule.
        spend: Option<([u8; 32], Spend)>,
        /// The flags an onboarding entry sets.
        onboarding: Option<Onboarding>,
    },
    /// A policy transition: the pending announcement after it, and the
    /// policy it switches to, if it takes effect at this leaf.
    Transition {
        timestamp: u64,
        pending: Option<PendingPolicy>,
        switch: Option<Box<Active>>,
    },
}

impl Checker {
    /// Decodes the policy and checks the window.
    pub fn new(policy_bytes: &[u8], window: Window) -> Result<Self, Rejection> {
        if window.not_before > window.not_after {
            return Err(Rejection::WindowInvalid);
        }
        let policy = Policy::decode(policy_bytes).map_err(Rejection::Policy)?;
        Ok(Self {
            active: Active::new(policy, PolicyId::of_bytes(policy_bytes)),
            window,
        })
    }

    pub fn policy(&self) -> &Policy {
        &self.active.policy
    }

    pub fn policy_id(&self) -> PolicyId {
        self.active.policy_id
    }

    pub fn window(&self) -> Window {
        self.window
    }

    /// Checks one leaf against the policy and, if it passes, applies it to
    /// `state`. On error `state` is unchanged.
    pub fn apply<L: Leaf + ?Sized>(
        &mut self,
        state: &mut State,
        leaf: &L,
    ) -> Result<(), Violation> {
        self.apply_partial(state, leaf).map_err(full)
    }

    /// Applies every leaf, or none: on error `state` is unchanged and the
    /// error names the first failing leaf's index.
    pub fn apply_all<E: Leaf>(
        &mut self,
        state: &mut State,
        leaves: &[E],
    ) -> Result<(), (usize, Violation)> {
        self.apply_all_partial(state, leaves)
            .map_err(|(index, halt)| (index, full(halt)))
    }

    /// [`Checker::apply`] on any [`PolicyState`], such as a partial state that
    /// opens only some accounts. Reading an account it does not open halts
    /// with [`Halt::State`], before anything changes.
    pub fn apply_partial<S: PolicyState, L: Leaf + ?Sized>(
        &mut self,
        state: &mut S,
        leaf: &L,
    ) -> Result<(), Halt> {
        self.apply_partial_metered(state, leaf, &mut NoMeter)
    }

    /// [`Checker::apply_partial`] with cycle marks around each rule.
    pub fn apply_partial_metered<S: PolicyState, L: Leaf + ?Sized>(
        &mut self,
        state: &mut S,
        leaf: &L,
        meter: &mut impl Meter,
    ) -> Result<(), Halt> {
        self.apply_step(state, leaf, meter).map(|_| ())
    }

    /// Applies one leaf and says what it was.
    fn apply_step<S: PolicyState, L: Leaf + ?Sized>(
        &mut self,
        state: &mut S,
        leaf: &L,
        meter: &mut impl Meter,
    ) -> Result<Applied, Halt> {
        let step = self.plan(state, leaf, meter)?;
        let applied = match &step {
            Step::Open { .. } => Applied::Manifest,
            Step::Transition {
                switch: Some(_), ..
            } => Applied::Switch,
            _ => Applied::Entry,
        };
        self.commit_step(state, step);
        Ok(applied)
    }

    /// Applies a planned step, switching the policy if it is a transition
    /// that takes effect, and returns how to undo both.
    fn commit_step<S: PolicyState>(&mut self, state: &mut S, mut step: Step) -> Undo {
        let switch = match &mut step {
            Step::Transition { switch, .. } => switch.take(),
            _ => None,
        };
        let mut undo = commit(state, step);
        if let Some(next) = switch {
            undo.active = Some(Box::new(core::mem::replace(&mut self.active, *next)));
        }
        undo
    }

    fn rollback_step<S: PolicyState>(&mut self, state: &mut S, mut undo: Undo) {
        if let Some(previous) = undo.active.take() {
            self.active = *previous;
        }
        rollback(state, undo);
    }

    /// [`Checker::apply_all`] on any [`PolicyState`].
    pub fn apply_all_partial<S: PolicyState, E: Leaf>(
        &mut self,
        state: &mut S,
        leaves: &[E],
    ) -> Result<(), (usize, Halt)> {
        let mut undos: Vec<Undo> = Vec::with_capacity(leaves.len());
        for (index, leaf) in leaves.iter().enumerate() {
            match self.plan(state, leaf, &mut NoMeter) {
                Ok(step) => {
                    let undo = self.commit_step(state, step);
                    undos.push(undo);
                }
                Err(halt) => {
                    // Undo in reverse: each undo restores the state (and the
                    // policy) its leaf saw.
                    while let Some(undo) = undos.pop() {
                        self.rollback_step(state, undo);
                    }
                    return Err((index, halt));
                }
            }
        }
        assert_eq!(undos.len(), leaves.len());
        Ok(())
    }

    /// Every check for one leaf, with no change to `state`.
    fn plan<S: PolicyState, L: Leaf + ?Sized>(
        &mut self,
        state: &S,
        leaf: &L,
        meter: &mut impl Meter,
    ) -> Result<Step, Halt> {
        let meta = state.meta();
        let commitment = leaf.commitment();
        let leaf = leaf.entry();
        // Only a policy with a governance rule can change, so only it
        // recognizes transitions; elsewhere the leaf fails as an entry.
        if self.active.policy.governance.is_some() && Transition::is_transition(leaf) {
            meter.start("rule_transition");
            let step = self.plan_transition(meta, leaf);
            meter.end("rule_transition");
            return Ok(step?);
        }
        if meta.open.is_none()
            && self.active.policy.manifest.is_some()
            && Manifest::is_manifest(leaf)
        {
            return Ok(self.plan_manifest(meta, leaf, meter)?);
        }

        meter.start("entry_parse");
        let entry = Entry::parse(leaf).map_err(Violation::EntryMalformed);
        meter.end("entry_parse");
        let entry = entry?;

        let open = match meta.open {
            Some(open) => self.plan_covered(open, &entry, commitment.as_ref(), meter)?,
            None => {
                if let Some(keys) = self.active.signer_keys.as_mut() {
                    meter.start("rule_signer");
                    let result = rules::signer::check(keys, &entry);
                    meter.end("rule_signer");
                    result?;
                }
                None
            }
        };
        if let Some(rule) = &self.active.policy.schema {
            meter.start("rule_schema");
            let result = rules::schema::check(rule, &entry);
            meter.end("rule_schema");
            result?;
        }
        if let Some(rule) = &self.active.policy.time {
            meter.start("rule_time");
            let result =
                rules::time::check(rule, &self.window, meta.last_timestamp, entry.timestamp);
            meter.end("rule_time");
            result?;
        }
        let onboarding_value = self
            .active
            .policy
            .counterparty
            .as_ref()
            .and_then(|rule| entry.field(rule.onboarding_tag));
        let (ledger, onboarding) = match (&self.active.policy.ledger, onboarding_value) {
            (Some(ledger_rule), Some(value)) => {
                let rule = self
                    .active
                    .policy
                    .counterparty
                    .as_ref()
                    .expect("value came from it");
                meter.start("rule_counterparty");
                let result = controls::plan_onboarding(rule, ledger_rule, state, &entry, value);
                meter.end("rule_counterparty");
                (None, Some(result?))
            }
            (Some(rule), None) => {
                meter.start("rule_ledger");
                let result = ledger::plan(rule, state, &entry);
                meter.end("rule_ledger");
                let changes = result?;
                if self.active.policy.counterparty.is_some() {
                    meter.start("rule_counterparty");
                    let result = controls::check_counterparties(rule, state, changes.accounts());
                    meter.end("rule_counterparty");
                    result?;
                }
                (Some(changes), None)
            }
            (None, _) => (None, None),
        };
        if let Some(rule) = &self.active.policy.approval {
            let keys = self
                .active
                .signer_keys
                .as_mut()
                .expect("validated: approval needs signer");
            let amount = ledger.as_ref().map_or(0, ledger::Changes::amount);
            meter.start("rule_approval");
            let result = controls::check_approval(rule, keys, &entry, amount);
            meter.end("rule_approval");
            result?;
        }
        let spend = match (&self.active.policy.limit, &ledger) {
            (Some(rule), Some(changes)) => {
                meter.start("rule_limit");
                let result = controls::plan_limit(
                    rule,
                    meta,
                    &entry.signer,
                    entry.timestamp,
                    changes.amount(),
                );
                meter.end("rule_limit");
                Some((entry.signer, result?))
            }
            _ => None,
        };
        Ok(Step::Entry {
            timestamp: entry.timestamp,
            // `None` both outside a manifest and when this entry closes one.
            open,
            ledger,
            spend,
            onboarding,
        })
    }

    fn plan_manifest(
        &mut self,
        state: &State,
        leaf: &[u8],
        meter: &mut impl Meter,
    ) -> Result<Step, Violation> {
        let rule = self.active.policy.manifest.expect("checked by caller");
        assert!(state.open.is_none());
        let manifest = Manifest::parse(leaf).map_err(Violation::ManifestMalformed)?;
        if manifest.policy_id != self.active.policy_id {
            return Err(Violation::ManifestPolicyMismatch);
        }
        if manifest.count == 0 || manifest.count > rule.entries_max {
            return Err(Violation::ManifestCount);
        }
        let seq_previous = state.seq(&manifest.signer);
        if seq_previous.checked_add(1) != Some(manifest.seq) {
            return Err(Violation::ManifestSequence);
        }
        if manifest.time < self.window.not_before || manifest.time > self.window.not_after {
            return Err(Violation::ManifestTimeOutsideWindow);
        }
        // A signer with spending but no manifest yet already has a record.
        let signer_new =
            seq_previous == 0 && state.spend(&manifest.signer) == crate::Spend::default();
        if signer_new && state.signers_count() >= STATE_SIGNERS_MAX as usize {
            return Err(Violation::SignersTooMany);
        }
        let keys = self
            .active
            .signer_keys
            .as_mut()
            .expect("validated: manifest needs signer");
        meter.start("manifest_verify");
        let result = rules::signer::verify(
            keys,
            &manifest.signer,
            manifest.signed_message(),
            &manifest.signature,
        );
        meter.end("manifest_verify");
        result?;
        Ok(Step::Open {
            seq: manifest.seq,
            open: OpenManifest {
                policy_id: manifest.policy_id.0,
                signer: manifest.signer,
                time: manifest.time,
                count: manifest.count,
                covered: 0,
                digest: manifest.digest,
                link: manifest::link_start(),
            },
        })
    }

    /// Checks a policy transition leaf against the governance rule in force.
    fn plan_transition(&mut self, meta: &State, leaf: &[u8]) -> Result<Step, Violation> {
        let rule = self
            .active
            .policy
            .governance
            .clone()
            .expect("checked by caller");
        let transition = Transition::parse(leaf).map_err(Violation::TransitionMalformed)?;
        if transition.policy_id_old != self.active.policy_id {
            return Err(Violation::TransitionPolicyMismatch);
        }
        if PolicyId::of_bytes(transition.policy) != transition.policy_id_new {
            return Err(Violation::TransitionPolicyInvalid);
        }
        let time = transition.time;
        if time < self.window.not_before || time > self.window.not_after {
            return Err(Violation::TransitionTimeOutsideWindow);
        }
        // Every leaf records its timestamp, so this also stops replays.
        if meta.last_timestamp.is_some_and(|last| time <= last) {
            return Err(Violation::TransitionNotAfterLast);
        }
        // Its remaining entries were vouched for under the policy in force.
        if meta.open.is_some() {
            return Err(Violation::TransitionManifestOpen);
        }
        let policy_new =
            Policy::decode(transition.policy).map_err(|_| Violation::TransitionPolicyInvalid)?;
        let switch = |policy: Policy| Step::Transition {
            timestamp: time,
            pending: None,
            switch: Some(Box::new(Active::new(policy, transition.policy_id_new))),
        };

        if transition.signatures().is_empty() {
            // Activation of the announced change.
            let pending = meta.pending.ok_or(Violation::TransitionNotPending)?;
            if pending.policy_id != transition.policy_id_new.0
                || pending.effective_time != transition.effective_time
            {
                return Err(Violation::TransitionNotPending);
            }
            if time < pending.effective_time {
                return Err(Violation::TransitionTooEarly);
            }
            return Ok(switch(policy_new));
        }

        if !transition::quorum_met(&rule, transition.signatures().len()) {
            return Err(Violation::TransitionQuorum);
        }
        let keys = self
            .active
            .admin_keys
            .as_mut()
            .expect("governance has admins");
        for (admin, signature) in transition.signatures() {
            rules::signer::verify(keys, admin, transition.signed_message(), signature).map_err(
                |violation| match violation {
                    Violation::SignerNotAllowed => Violation::TransitionSignerNotAdmin,
                    Violation::SignatureInvalid => Violation::TransitionSignatureInvalid,
                    other => other,
                },
            )?;
        }
        if transition.effective_time <= time {
            // Immediate: a revocation (or a cancel), or any change without a delay.
            if rule.delay > 0 && !self.active.policy.only_restricts(&policy_new) {
                return Err(Violation::TransitionTooEarly);
            }
            return Ok(switch(policy_new));
        }
        // Announced: wide sums, so a huge delay cannot wrap to "now".
        if u128::from(transition.effective_time) < u128::from(time) + u128::from(rule.delay) {
            return Err(Violation::TransitionTooEarly);
        }
        Ok(Step::Transition {
            timestamp: time,
            pending: Some(PendingPolicy {
                policy_id: transition.policy_id_new.0,
                effective_time: transition.effective_time,
            }),
            switch: None,
        })
    }

    /// Checks an entry the open manifest covers. Returns the manifest after
    /// it: `None` when the entry was the last one and the digest matched.
    fn plan_covered(
        &self,
        mut open: OpenManifest,
        entry: &Entry<'_>,
        commitment: Option<&Hash>,
        meter: &mut impl Meter,
    ) -> Result<Option<OpenManifest>, Violation> {
        assert!(open.covered < open.count);
        // A policy change mid-manifest would check entries against rules the
        // signer did not vouch for.
        if open.policy_id != self.active.policy_id.0 || self.active.policy.manifest.is_none() {
            return Err(Violation::ManifestPolicyMismatch);
        }
        if entry.signer != open.signer {
            return Err(Violation::ManifestSignerMismatch);
        }
        if entry.signature != [0; SIGNATURE_BYTES] {
            return Err(Violation::ManifestEntrySigned);
        }
        if entry.timestamp > open.time {
            return Err(Violation::ManifestEntryLate);
        }
        // Manifests chain leaf commitments, so they need a committed log.
        let commitment = commitment.ok_or(Violation::ManifestNeedsCommitment)?;
        meter.start("manifest_link");
        open.link = manifest::link_next(&open.link, commitment);
        meter.end("manifest_link");
        open.covered += 1;
        if open.covered < open.count {
            return Ok(Some(open));
        }
        if open.link != open.digest {
            return Err(Violation::ManifestDigest);
        }
        Ok(None)
    }
}

/// Applies a planned step and returns how to undo it.
fn commit<S: PolicyState>(state: &mut S, step: Step) -> Undo {
    let meta = state.meta();
    let mut undo = Undo {
        last_timestamp: meta.last_timestamp,
        open: meta.open,
        seq: None,
        balances: [(0, 0); LEDGER_POSTINGS_MAX as usize],
        balance_count: 0,
        spend: None,
        flags: [(0, false); ONBOARDING_ACCOUNTS_MAX as usize],
        flag_count: 0,
        pending: meta.pending,
        active: None,
    };
    match step {
        Step::Open { seq, open } => {
            let meta = state.meta_mut();
            undo.seq = Some((open.signer, meta.seq(&open.signer)));
            meta.set_seq(&open.signer, seq)
                .expect("plan checked STATE_SIGNERS_MAX");
            meta.open = Some(open);
        }
        Step::Transition {
            timestamp,
            pending,
            switch,
        } => {
            assert!(switch.is_none(), "the Checker takes the switch first");
            let meta = state.meta_mut();
            assert!(meta.open.is_none());
            meta.pending = pending;
            meta.last_timestamp = Some(timestamp);
        }
        Step::Entry {
            timestamp,
            open,
            ledger,
            spend,
            onboarding,
        } => {
            if let Some(onboarding) = onboarding {
                for (slot, &(account, _)) in undo.flags.iter_mut().zip(onboarding.changes()) {
                    let flag = state
                        .counterparty(account)
                        .expect("plan read, so opened, every account it changes");
                    *slot = (account, flag);
                    undo.flag_count += 1;
                }
                onboarding.apply(state);
            }
            if let Some((signer, spend)) = spend {
                let meta = state.meta_mut();
                undo.spend = Some((signer, meta.spend(&signer)));
                meta.set_spend(&signer, spend)
                    .expect("plan checked STATE_SIGNERS_MAX");
            }
            if let Some(changes) = ledger {
                for (slot, account) in undo.balances.iter_mut().zip(changes.accounts()) {
                    let balance = state
                        .balance(account)
                        .expect("plan read, so opened, every account it changes");
                    *slot = (account, balance);
                    undo.balance_count += 1;
                }
                changes.apply(state);
            }
            let meta = state.meta_mut();
            meta.open = open;
            // Recorded whether or not a time rule is active, so adding one
            // later continues from the true last timestamp.
            meta.last_timestamp = Some(timestamp);
        }
    }
    undo
}

fn rollback<S: PolicyState>(state: &mut S, undo: Undo) {
    let meta = state.meta_mut();
    meta.last_timestamp = undo.last_timestamp;
    meta.open = undo.open;
    meta.pending = undo.pending;
    assert!(
        undo.active.is_none(),
        "the Checker restores the policy first"
    );
    if let Some((signer, seq)) = undo.seq {
        meta.remove_or_set_seq(&signer, seq);
    }
    if let Some((signer, spend)) = undo.spend {
        meta.set_spend(&signer, spend)
            .expect("restores a state that fit");
    }
    // Offboarding first, so a removed leaf frees room before an added one needs it.
    for onboarded in [false, true] {
        for &(account, flag) in &undo.flags[..undo.flag_count] {
            if flag == onboarded {
                state
                    .set_counterparty(account, flag)
                    .expect("restores a state that fit");
            }
        }
    }
    let balances = &undo.balances[..undo.balance_count];
    // Zeros first, so a removal frees room before an insertion needs it.
    for zeros in [true, false] {
        for &(account, balance) in balances {
            if (balance == 0) == zeros {
                state
                    .set_balance(account, balance)
                    .expect("restores a state that fit");
            }
        }
    }
}
