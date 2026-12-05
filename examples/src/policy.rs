//! Policy proofs end to end: an operator that proves private batches under a
//! policy, and an auditor that accepts them from the public statement alone.
//!
//! The operator holds every entry, the policy state (last timestamp, ledger
//! balances), and the salts. For each batch it checks the policy natively
//! (so a bad batch fails fast with a reason), then proves the append with the
//! real guest, which runs the same check over the same leaf bytes. The
//! auditor receives only an [`AppendProof`] and checks, in order: the proof,
//! that the log grew from the root it already trusts, that the policy is the
//! one it expects, and that the private state continues from the previous
//! batch's commitment.

use std::time::Instant;

use arbor_chain::{
    policy_changes, verify_chain, ChainErrorKind, ChainHead, ChainRules, PolicyChange,
    PolicyRequirement,
};
use arbor_core::{
    AppendProof, AppendWitness, CommittedEntry, CompactRange, EntriesNew, LeafMode, PolicyWitness,
};
use arbor_policy::transition::Transition;
use arbor_policy::{check_batch, Policy, Salt, State, Window};
use arbor_verify::Verifier;
use jolt_sdk::PrivateInput;

/// Where the guest ELF is built and cached across runs.
const GUEST_TARGET_DIR: &str = "/tmp/arbor-guest-targets";

type ProveFn = Box<
    dyn Fn(
        PrivateInput<AppendWitness>,
    ) -> (
        arbor_core::AppendStatement,
        jolt_sdk::RV64IMACProof,
        jolt_sdk::JoltDevice,
    ),
>;

/// Compiles the guest once and returns a prover and the matching verifier.
pub fn setup() -> (ProveFn, Verifier) {
    let started = Instant::now();
    println!("Compiling the guest and preprocessing (once; cached in {GUEST_TARGET_DIR})...");
    let mut program = guest::compile_prove_append(GUEST_TARGET_DIR);
    arbor_verify::dory_setup::install_pinned().expect("Dory setup");
    let shared = guest::preprocess_shared_prove_append(&mut program).expect("preprocess");
    let prover_preprocessing = guest::preprocess_prover_prove_append(shared);
    let verifier = Verifier::from_preprocessing(
        guest::verifier_preprocessing_from_prover_prove_append(&prover_preprocessing),
    );
    let prove = guest::build_prover_prove_append(program, prover_preprocessing);
    println!("  ready in {:.1}s\n", started.elapsed().as_secs_f64());
    (Box::new(prove), verifier)
}

/// The log operator: holds the entries, the policy state, and the salts.
pub struct Operator {
    policy_bytes: Vec<u8>,
    state: State,
    salt: Salt,
    tree: CompactRange,
}

impl Operator {
    /// A fresh log whose policy state starts at the public genesis commitment.
    pub fn new(policy: &Policy) -> Self {
        Self {
            policy_bytes: policy.encode(),
            state: State::default(),
            salt: [0; 32],
            tree: CompactRange::new(),
        }
    }

    /// The private state after every batch so far. Never sent to auditors.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Checks `entries` against the policy without proving. A batch that fails
    /// here has no proof: the guest runs the same check and would panic.
    pub fn check(&self, entries: &[Vec<u8>], window: Window) -> Result<(), String> {
        self.check_leaves(&open(entries.to_vec()), window)
    }

    /// [`Operator::check`] for leaves already opened with their nonces, such
    /// as a signed manifest and the entries it covers.
    pub fn check_leaves(&self, entries: &[CommittedEntry], window: Window) -> Result<(), String> {
        check_batch(
            &self.policy_bytes,
            self.state.clone(),
            &self.salt,
            &fresh_salt(),
            window,
            entries,
        )
        .map(|_| ())
        .map_err(|rejection| format!("{rejection:?}"))
    }

    /// Proves one batch of individually signed entries and advances the tree,
    /// state, and salt.
    pub fn prove_batch(
        &mut self,
        prove: &ProveFn,
        entries: Vec<Vec<u8>>,
        window: Window,
    ) -> AppendProof {
        self.prove_leaves(prove, open(entries), window)
    }

    /// [`Operator::prove_batch`] for leaves already opened with their nonces.
    pub fn prove_leaves(
        &mut self,
        prove: &ProveFn,
        entries: Vec<CommittedEntry>,
        window: Window,
    ) -> AppendProof {
        self.check_leaves(&entries, window)
            .expect("operator only proves batches that pass");
        let salt_after = fresh_salt();
        let entries_new = EntriesNew::Committed(entries.clone());
        let log_leaves = entries_new.log_leaves();
        let state_before =
            guest::open_policy_state(&self.policy_bytes, &self.state, window, &entries_new)
                .expect("checked above");
        let witness = AppendWitness {
            frontier_old: self.tree.frontier().to_vec(),
            tree_size_old: self.tree.size(),
            entries_new,
            policy: Some(PolicyWitness {
                policy_bytes: self.policy_bytes.clone(),
                state_before,
                salt_before: self.salt,
                salt_after,
                window_not_before: window.not_before,
                window_not_after: window.not_after,
            }),
        };

        let started = Instant::now();
        let (statement, proof, device) = prove(PrivateInput::new(witness));
        assert!(
            !device.panic,
            "the guest rejected a batch the native check accepted"
        );
        let proof_bytes = jolt_sdk::serialize_verifier_object(&proof).expect("serialize proof");
        println!(
            "  Proved {} entries in {:.1}s ({} KiB proof)",
            entries.len(),
            started.elapsed().as_secs_f64(),
            proof_bytes.len() / 1024
        );

        let (_, state_after) = check_batch(
            &self.policy_bytes,
            self.state.clone(),
            &self.salt,
            &salt_after,
            window,
            &entries,
        )
        .expect("checked above");
        for leaf in &log_leaves {
            self.tree.append(leaf);
        }
        assert_eq!(statement.root_new, self.tree.root());
        self.state = state_after;
        self.salt = salt_after;
        // A proven transition switched the policy: check what follows under it.
        if let Some(index) = statement.policy.and_then(|p| p.transition_index) {
            let leaf = &entries[index as usize].entry;
            let transition = Transition::parse(leaf).expect("the guest accepted it");
            self.policy_bytes = transition.policy.to_vec();
        }
        AppendProof::new(statement, proof_bytes)
    }
}

/// The auditor: trusts one root and one policy, and nothing the operator says.
/// The checks are `arbor_chain::verify_chain`'s, one proof at a time.
pub struct Auditor {
    verifier: Verifier,
    head: ChainHead,
    rules: ChainRules,
    history: Vec<PolicyChange>,
}

impl Auditor {
    /// Starts at the empty log and the genesis policy state.
    pub fn new(verifier: Verifier, policy: &Policy, window_max: Window) -> Self {
        Self {
            verifier,
            head: ChainHead::genesis(),
            rules: ChainRules {
                leaf_mode: LeafMode::Committed,
                policy: Some(PolicyRequirement {
                    policy_id: policy.id(),
                    window: window_max,
                }),
            },
            history: Vec::new(),
        }
    }

    /// Accepts a batch and advances the trusted root and state commitment.
    pub fn accept(&mut self, proof: &AppendProof) -> Result<(), String> {
        let proofs = std::slice::from_ref(proof);
        self.head = verify_chain(&self.verifier, &self.head, &self.rules, proofs)
            .map_err(|error| explain(error.kind).to_string())?;
        self.history.extend(policy_changes(
            proofs
                .iter()
                .map(|p| p.statement)
                .collect::<Vec<_>>()
                .as_slice(),
        ));
        Ok(())
    }

    /// Every proven policy switch so far, with the leaf it took effect at.
    pub fn history(&self) -> &[PolicyChange] {
        &self.history
    }
}

fn explain(kind: ChainErrorKind) -> &'static str {
    match kind {
        ChainErrorKind::RootNotLinked => "the batch does not extend the root I trust",
        ChainErrorKind::PolicyMissing => "the proof checked no policy",
        ChainErrorKind::LeafModeMismatch => "the log stores plain entries, not commitments",
        ChainErrorKind::PolicyMismatch => "the batch was checked against a different policy",
        ChainErrorKind::PolicyTransition => "the policy changed without a signed transition",
        ChainErrorKind::StateNotLinked => "the policy state does not continue from the last batch",
        ChainErrorKind::WindowOutside => "the timestamp window is outside what I accept",
        ChainErrorKind::ProofInvalid => "the zero-knowledge proof does not verify",
        _ => "the statement is malformed",
    }
}

/// Opens entries for a committed log: each gets a fresh nonce, which the
/// operator keeps to issue its owner a receipt. The log stores only
/// `commit_entry(nonce, entry)`.
pub fn open(entries: Vec<Vec<u8>>) -> Vec<CommittedEntry> {
    entries
        .into_iter()
        .map(|entry| CommittedEntry {
            nonce: fresh_salt(),
            entry,
        })
        .collect()
}

fn fresh_salt() -> Salt {
    let mut salt = [0u8; 32];
    getrandom::getrandom(&mut salt).expect("OS randomness");
    salt
}

/// Prints the public statement: everything an auditor learns about a batch.
pub fn print_statement(proof: &AppendProof) {
    let statement = &proof.statement;
    println!("  Public statement (all the auditor sees):");
    println!(
        "    tree {} -> {} leaves, root {} -> {}",
        statement.tree_size_old,
        statement.tree_size_new,
        crate::hex(&statement.root_old),
        crate::hex(&statement.root_new)
    );
    if let Some(policy) = statement.policy {
        println!("    policy_id    {}", crate::hex(&policy.policy_id));
        println!(
            "    state        {} -> {}",
            crate::hex(&policy.state_before),
            crate::hex(&policy.state_after)
        );
        println!(
            "    window       [{}, {}], {} leaves checked ({} manifests), {} pending under an open manifest",
            policy.window_not_before,
            policy.window_not_after,
            policy.entry_count,
            policy.manifest_count,
            policy.entries_pending
        );
        if let Some(index) = policy.transition_index {
            println!(
                "    policy switched at leaf {} to {}",
                statement.tree_size_old + u64::from(index),
                crate::hex(&policy.policy_id_after)
            );
        }
        if let Some(pending) = policy.pending_policy_id {
            println!(
                "    announced    policy {} takes effect at {}",
                crate::hex(&pending),
                policy.pending_effective_time
            );
        }
    }
}

/// A key that signs log entries: an HSM or cloud KMS (P-256) or a service's
/// own Ed25519 key.
///
/// Every signed message (an entry or a manifest) carries the key's next
/// sequence number, exactly one more than its last one the log admitted, so
/// the log accepts it once and in order. The signer counts its own messages;
/// after a message the log rejects, it asks the log for its last admitted
/// number with [`EntrySigner::sync`] and reuses the rejected one.
pub struct EntrySigner {
    key: Key,
    last_seq: std::cell::Cell<u64>,
}

enum Key {
    P256(p256::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
}

impl EntrySigner {
    fn new(key: Key) -> Self {
        Self {
            key,
            last_seq: std::cell::Cell::new(0),
        }
    }

    /// A deterministic demo key; real deployments use keys in an HSM or KMS.
    pub fn p256_from_seed(seed: u8) -> Self {
        let mut secret = [seed; 32];
        secret[0] = 0x11;
        Self::new(Key::P256(
            p256::ecdsa::SigningKey::from_bytes(&secret.into()).expect("valid scalar"),
        ))
    }

    pub fn ed25519_from_seed(seed: u8) -> Self {
        Self::new(Key::Ed25519(ed25519_dalek::SigningKey::from_bytes(
            &[seed; 32],
        )))
    }

    /// The key the policy allowlists.
    pub fn public_key(&self) -> arbor_policy::SignerKey {
        match &self.key {
            Key::P256(key) => {
                let point = key.verifying_key().to_encoded_point(false);
                let mut xy = [0u8; 64];
                xy.copy_from_slice(&point.as_bytes()[1..]);
                arbor_policy::SignerKey::P256(xy)
            }
            Key::Ed25519(key) => arbor_policy::SignerKey::Ed25519(key.verifying_key().to_bytes()),
        }
    }

    /// Resets the count to the last sequence number `state` admitted for
    /// this key, as a client does by asking the log after a rejection.
    pub fn sync(&self, state: &State) -> &Self {
        self.last_seq.set(state.seq(&self.public_key().id()));
        self
    }

    /// The sequence number the next signed message carries.
    fn next_seq(&self) -> u64 {
        self.last_seq
            .get()
            .checked_add(1)
            .expect("sequence fits u64")
    }

    /// Uses up the next sequence number and returns it.
    fn take_seq(&self) -> u64 {
        let seq = self.next_seq();
        self.last_seq.set(seq);
        seq
    }

    /// Signs one manifest over `entries` instead of each entry: the operator
    /// opens the unsigned entries (fresh nonces), the signer chains their leaf
    /// commitments and signs once. Returns the manifest leaf followed by the
    /// covered entries, in log order. The manifest takes this key's next
    /// sequence number, and the covered entries carry 0; `time` is when it
    /// signs, no earlier than any entry.
    pub fn sign_manifest(
        &self,
        policy: &Policy,
        time: u64,
        entries: &[arbor_policy::EntryBuilder],
    ) -> Vec<CommittedEntry> {
        let signer_id = self.public_key().id();
        let covered = open(
            entries
                .iter()
                .map(|entry| entry.clone().with_seq(0).build(&signer_id, |_| [0; 64]))
                .collect(),
        );
        let commitments: Vec<[u8; 32]> = covered.iter().map(CommittedEntry::leaf).collect();
        let manifest = arbor_policy::build_manifest(
            &policy.origin_id(),
            &policy.id(),
            &signer_id,
            self.take_seq(),
            time,
            &commitments,
            |message| self.sign_bytes(message),
        );
        let mut leaves = open(vec![manifest]);
        leaves.extend(covered);
        leaves
    }

    /// Signs a governance message, such as a policy transition, as one admin.
    pub fn sign_admin(&self, message: &[u8]) -> arbor_policy::transition::AdminSignature {
        (self.public_key().id(), self.sign_bytes(message))
    }

    fn sign_bytes(&self, message: &[u8]) -> [u8; 64] {
        match &self.key {
            Key::P256(key) => {
                use p256::ecdsa::signature::Signer as _;
                let signature: p256::ecdsa::Signature = key.sign(message);
                arbor_policy::rules::p256::normalize_s(&signature.to_bytes().into())
            }
            Key::Ed25519(key) => {
                use ed25519_dalek::Signer as _;
                key.sign(message).to_bytes()
            }
        }
    }

    /// Approves `entry` for `initiator` under the two-person rule: adds the
    /// approval field `tag`, which must be the entry's largest tag. The
    /// approval covers the initiator's next sequence number, so `initiator`
    /// must sign the result next.
    pub fn approve(
        &self,
        entry: arbor_policy::EntryBuilder,
        tag: u16,
        initiator: &EntrySigner,
    ) -> arbor_policy::EntryBuilder {
        entry.with_seq(initiator.next_seq()).approve(
            tag,
            &initiator.public_key().id(),
            &self.public_key().id(),
            |message| self.sign_bytes(message),
        )
    }

    /// Signs an entry envelope with this key's next sequence number and
    /// returns the leaf bytes.
    pub fn sign(&self, entry: &arbor_policy::EntryBuilder) -> Vec<u8> {
        let entry = entry.clone().with_seq(self.take_seq());
        // KMS signatures may have high s; `sign_bytes` normalizes, as the policy requires.
        entry.build(&self.public_key().id(), |message| self.sign_bytes(message))
    }
}
