//! `arbor policy transition`: change a log's policy inside the log.
//!
//! A policy with a governance rule (`arbor policy create --admin ...`) can be
//! replaced by a signed transition leaf (`arbor/t2`, see
//! `arbor_policy::transition`). The guest checks it like any leaf, so every
//! change is proven and every auditor sees it.
//!
//! - `revoke`: takes effect at its leaf. The new policy may only take powers
//!   away (remove signers, approvers, or onboarding admins), as for a leaked key.
//! - `announce`: any other change. It takes effect no earlier than the rule's
//!   delay after its leaf, and statements expose it as pending until then.
//! - `activate`: switches to the announced policy once its time has come.
//!   Needs no signatures; anyone may append it.
//!
//! Each command writes one transition file (JSON, `arbor-policy-transition`
//! version 1) holding the unsigned leaf and the admins' keys. Each admin adds
//! a signature with `sign`, in any order and on any machine, and `append`
//! checks the quorum and appends the finished leaf to a batch file for
//! `arbor prove`. The file is public: it holds no secret.

use std::path::{Path, PathBuf};

use arbor_policy::rules::signer::{self, SignerKeys};
use arbor_policy::transition::{build_transition, AdminSignature, Transition};
use arbor_policy::{GovernanceRule, Policy, PolicyId, SignerRule, State, GOVERNANCE_ADMINS_MAX};
use arbor_proof_file::{hex, unhex, unhex_hash};
use serde::{Deserialize, Serialize};

use crate::keys::{format_public_key, parse_public_key, EntrySigner, KEY_TEXT_BYTES_MAX};
use crate::{log, policy, prove};

const FILE_FORMAT: &str = "arbor-policy-transition";
const FILE_VERSION: u32 = 1;
/// Largest transition file read, in bytes: a policy plus 16 signatures.
const FILE_BYTES_MAX: u64 = 1 << 20;

#[derive(clap::Subcommand)]
pub enum TransitionCommand {
    /// Revoke at once: the new policy only takes powers away (a leaked key).
    Revoke(BuildArgs),
    /// Announce any other change; it takes effect after the governance delay.
    Announce(BuildArgs),
    /// Switch to the announced policy once its effective time has come.
    Activate(BuildArgs),
    /// Add one admin's signature to a transition file.
    Sign {
        file: PathBuf,
        /// The admin's signing key file (`arbor keys generate`).
        #[arg(long)]
        key: PathBuf,
    },
    /// Print what a transition file changes and who has signed it.
    Show { file: PathBuf },
    /// Check the quorum and append the transition leaf to a batch file.
    Append {
        file: PathBuf,
        /// Batch file for `arbor prove` (one hex leaf per line).
        #[arg(long)]
        entries: PathBuf,
    },
}

#[derive(clap::Args)]
pub struct BuildArgs {
    /// The policy in force now.
    #[arg(long)]
    policy: PathBuf,
    /// The policy to switch to.
    #[arg(long)]
    to: PathBuf,
    /// Where to write the transition file.
    #[arg(long)]
    out: PathBuf,
    /// The leaf's timestamp: after every earlier leaf in the log. Default: now.
    #[arg(long)]
    time: Option<u64>,
    /// When the change takes effect. announce: default and minimum, --time
    /// plus the delay. activate: the announced time, read from --state by default.
    #[arg(long)]
    effective_time: Option<u64>,
    /// The operator state file (activate): its pending announcement.
    #[arg(long, default_value = "arbor-operator-state.json")]
    state: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Revoke,
    Announce,
    Activate,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransitionFile {
    format: String,
    version: u32,
    kind: Kind,
    policy_id_old: String,
    policy_id_new: String,
    time: u64,
    effective_time: u64,
    /// The leaf without signatures (`sig_count` 0). Admins sign every byte
    /// before its last.
    leaf_unsigned: String,
    /// The old policy's governance admins (public keys) and quorum.
    admins: Vec<String>,
    quorum: u8,
    signatures: Vec<SignatureRecord>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureRecord {
    admin: String,
    signature: String,
}

pub fn run(command: TransitionCommand) -> Result<(), String> {
    match command {
        TransitionCommand::Revoke(args) => create(Kind::Revoke, &args),
        TransitionCommand::Announce(args) => create(Kind::Announce, &args),
        TransitionCommand::Activate(args) => create(Kind::Activate, &args),
        TransitionCommand::Sign { file, key } => sign(&file, &key),
        TransitionCommand::Show { file } => {
            print!("{}", describe(&read(&file)?)?);
            Ok(())
        }
        TransitionCommand::Append { file, entries } => append(&file, &entries),
    }
}

fn create(kind: Kind, args: &BuildArgs) -> Result<(), String> {
    let (_, old) = policy::load(&args.policy)?;
    let (new_bytes, new) = policy::load(&args.to)?;
    let rule = old.governance.clone().ok_or(format!(
        "{} has no governance rule, so it can never change; a new policy needs a new chain",
        args.policy.display()
    ))?;
    if new.origin != old.origin {
        return Err(format!(
            "the new policy governs {:?}, not this log ({:?})",
            new.origin, old.origin
        ));
    }
    if new.id() == old.id() && kind != Kind::Revoke {
        return Err("the new policy is the policy in force".into());
    }
    let time = args.time.unwrap_or_else(log::now_s);
    let effective_time = effective_time(kind, args, &old, &new, &rule, time)?;
    let leaf_unsigned = build_transition(
        &old.origin_id(),
        time,
        &old.id(),
        &new_bytes,
        effective_time,
        |_| Vec::new(),
    );
    assert!(Transition::parse(&leaf_unsigned).is_ok());
    let file = TransitionFile {
        format: FILE_FORMAT.into(),
        version: FILE_VERSION,
        kind,
        policy_id_old: hex(&old.id().0),
        policy_id_new: hex(&new.id().0),
        time,
        effective_time,
        leaf_unsigned: hex(&leaf_unsigned),
        admins: rule.admins.iter().map(format_public_key).collect(),
        quorum: rule.quorum,
        signatures: Vec::new(),
    };
    write(&args.out, &file)?;
    let needs = match kind {
        Kind::Activate => "no signatures; append it".to_string(),
        _ => format!(
            "{} of {} admins must sign it (arbor policy transition sign)",
            rule.quorum,
            rule.admins.len()
        ),
    };
    eprintln!(
        "Wrote {} ({kind:?}, takes effect at {effective_time}): {needs}.",
        args.out.display()
    );
    Ok(())
}

/// When the change takes effect, checked against what the guest will accept
/// so an operator learns early. The guest checks it again.
fn effective_time(
    kind: Kind,
    args: &BuildArgs,
    old: &Policy,
    new: &Policy,
    rule: &GovernanceRule,
    time: u64,
) -> Result<u64, String> {
    match kind {
        Kind::Revoke => {
            if rule.delay > 0 && !old.only_restricts(new) {
                return Err(
                    "the new policy does more than take powers away, so it must wait out the \
                     delay: use arbor policy transition announce"
                        .into(),
                );
            }
            if args.effective_time.is_some_and(|t| t != time) {
                return Err("a revocation takes effect at its own --time".into());
            }
            Ok(time)
        }
        Kind::Announce => {
            let earliest = time
                .checked_add(rule.delay)
                .ok_or("--time plus the delay overflows")?;
            let effective = args.effective_time.unwrap_or(earliest);
            if effective < earliest {
                return Err(format!(
                    "--effective-time {effective} is before --time plus the {} s delay ({earliest})",
                    rule.delay
                ));
            }
            Ok(effective)
        }
        Kind::Activate => {
            if let Some(effective) = args.effective_time {
                return Ok(effective);
            }
            let (state_bytes, _) = prove::read_policy_state(&args.state)?;
            let state = State::decode(&state_bytes).map_err(|e| format!("policy state: {e:?}"))?;
            let pending = state.pending.ok_or(format!(
                "{} has no announced change; announce one first",
                args.state.display()
            ))?;
            if pending.policy_id != new.id().0 {
                return Err(format!(
                    "the announced policy is {}, not {}",
                    hex(&pending.policy_id),
                    hex(&new.id().0)
                ));
            }
            // An early activation is not refused here: the guest refuses it,
            // which is the point.
            Ok(pending.effective_time)
        }
    }
}

fn sign(path: &Path, key_path: &Path) -> Result<(), String> {
    let mut file = read(path)?;
    if file.kind == Kind::Activate {
        return Err("an activation carries no signatures".into());
    }
    let key_text = read_text(key_path, KEY_TEXT_BYTES_MAX as u64)?;
    let admin = EntrySigner::from_file_json(&key_text)?;
    let id = admin.public_key().id();
    let rule = rule_of(&file)?;
    if !rule.admins.iter().any(|key| key.id() == id) {
        return Err(format!(
            "{} is not a governance admin of policy {}",
            format_public_key(&admin.public_key()),
            file.policy_id_old
        ));
    }
    if signatures(&file)?.iter().any(|(signed, _)| *signed == id) {
        return Err("this admin has already signed".into());
    }
    let leaf = unhex(&file.leaf_unsigned).ok_or("leaf_unsigned is not hex")?;
    let message = &leaf[..leaf.len() - 1];
    let signature = admin.sign_bytes(message);
    file.signatures.push(SignatureRecord {
        admin: hex(&id),
        signature: hex(&signature),
    });
    // Check the new signature the way the guest will before saving it.
    let collected = signatures(&file)?;
    assert!(collected.len() <= GOVERNANCE_ADMINS_MAX as usize);
    write(path, &file)?;
    eprintln!(
        "Signed as {}: {} of {} required signatures.",
        hex(&id),
        collected.len(),
        file.quorum
    );
    Ok(())
}

fn append(path: &Path, entries: &Path) -> Result<(), String> {
    let file = read(path)?;
    let collected = signatures(&file)?;
    let required = match file.kind {
        Kind::Activate => 0,
        _ => usize::from(file.quorum),
    };
    if collected.len() < required {
        return Err(format!(
            "{} of {required} required admin signatures",
            collected.len()
        ));
    }
    let signed = collected.len();
    let leaf = finished_leaf(&file, collected)?;
    use std::io::Write as _;
    let mut batch = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(entries)
        .map_err(|e| format!("{}: {e}", entries.display()))?;
    writeln!(batch, "{}", hex(&leaf)).map_err(|e| e.to_string())?;
    // Once a manifest drew nonces for this batch, every leaf needs one.
    if prove::nonces_path(entries).exists() {
        let count = prove::read_entries(entries)?.len();
        prove::extend_nonces(entries, count)?;
    }
    eprintln!(
        "Appended the {:?} transition ({} bytes, {} signatures) to {}.",
        file.kind,
        leaf.len(),
        signed,
        entries.display()
    );
    Ok(())
}

/// The leaf with `signatures` in place, sorted by admin ID as the guest requires.
fn finished_leaf(
    file: &TransitionFile,
    signatures: Vec<AdminSignature>,
) -> Result<Vec<u8>, String> {
    let unsigned = unhex(&file.leaf_unsigned).ok_or("leaf_unsigned is not hex")?;
    let parsed = Transition::parse(&unsigned).map_err(|e| format!("transition leaf: {e:?}"))?;
    let message = &unsigned[..unsigned.len() - 1];
    let count = signatures.len();
    let leaf = build_transition(
        &parsed.origin_id,
        parsed.time,
        &parsed.policy_id_old,
        parsed.policy,
        parsed.effective_time,
        |signed| {
            assert_eq!(signed, message);
            signatures
        },
    );
    let finished = Transition::parse(&leaf).map_err(|e| format!("transition leaf: {e:?}"))?;
    assert_eq!(finished.signatures().len(), count);
    assert_eq!(finished.signed_message(), message);
    Ok(leaf)
}

/// The file's governance rule, rebuilt from its admin keys.
fn rule_of(file: &TransitionFile) -> Result<GovernanceRule, String> {
    if file.admins.is_empty() || file.admins.len() > GOVERNANCE_ADMINS_MAX as usize {
        return Err("the transition file lists no admins, or too many".into());
    }
    let mut admins = Vec::with_capacity(file.admins.len());
    for text in &file.admins {
        admins.push(parse_public_key(text)?);
    }
    Ok(GovernanceRule {
        admins,
        quorum: file.quorum,
        delay: 0,
    })
}

/// Every signature in the file, each checked: from a distinct admin, and
/// valid over the leaf's signed bytes.
fn signatures(file: &TransitionFile) -> Result<Vec<AdminSignature>, String> {
    let rule = rule_of(file)?;
    let mut keys = SignerKeys::new(&SignerRule::new(rule.admins.clone()));
    let unsigned = unhex(&file.leaf_unsigned).ok_or("leaf_unsigned is not hex")?;
    if unsigned.last() != Some(&0) {
        return Err("leaf_unsigned must carry no signatures".into());
    }
    let message = &unsigned[..unsigned.len() - 1];
    let mut out: Vec<AdminSignature> = Vec::with_capacity(file.signatures.len());
    for record in &file.signatures {
        let id = unhex_hash(&record.admin).ok_or("an admin ID is not a hex hash")?;
        let signature: [u8; 64] = unhex(&record.signature)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or("a signature is not 64 bytes of hex")?;
        if out.iter().any(|(seen, _)| *seen == id) {
            return Err(format!("admin {} signed twice", record.admin));
        }
        signer::verify(&mut keys, &id, message, &signature)
            .map_err(|v| format!("admin {}'s signature does not verify: {v:?}", record.admin))?;
        out.push((id, signature));
    }
    assert!(out.len() == file.signatures.len());
    Ok(out)
}

fn describe(file: &TransitionFile) -> Result<String, String> {
    let collected = signatures(file)?;
    let mut out = format!(
        "{:?} transition\n  from policy   {}\n  to policy     {}\n  leaf time     {}\n  takes effect  {}\n",
        file.kind, file.policy_id_old, file.policy_id_new, file.time, file.effective_time
    );
    if file.kind == Kind::Activate {
        out.push_str("  signatures    none needed\n");
        return Ok(out);
    }
    out.push_str(&format!(
        "  signatures    {} of {} required\n",
        collected.len(),
        file.quorum
    ));
    for (id, _) in &collected {
        out.push_str(&format!("                {}\n", hex(id)));
    }
    Ok(out)
}

fn read(path: &Path) -> Result<TransitionFile, String> {
    let text = read_text(path, FILE_BYTES_MAX)?;
    let file: TransitionFile = serde_json::from_str(&text)
        .map_err(|e| format!("{}: not a transition file: {e}", path.display()))?;
    if file.format != FILE_FORMAT || file.version != FILE_VERSION {
        return Err(format!("{}: unsupported transition file", path.display()));
    }
    let unsigned = unhex(&file.leaf_unsigned).ok_or("leaf_unsigned is not hex")?;
    let parsed = Transition::parse(&unsigned).map_err(|e| format!("transition leaf: {e:?}"))?;
    // The summary fields must say what the leaf says.
    let consistent = hex(&parsed.policy_id_old.0) == file.policy_id_old
        && hex(&parsed.policy_id_new.0) == file.policy_id_new
        && hex(&PolicyId::of_bytes(parsed.policy).0) == file.policy_id_new
        && parsed.time == file.time
        && parsed.effective_time == file.effective_time;
    if !consistent {
        return Err(format!(
            "{}: its fields disagree with its leaf",
            path.display()
        ));
    }
    Ok(file)
}

fn read_text(path: &Path, bytes_max: u64) -> Result<String, String> {
    let length = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if length > bytes_max {
        return Err(format!("{} is over {bytes_max} bytes", path.display()));
    }
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn write(path: &Path, file: &TransitionFile) -> Result<(), String> {
    let json = serde_json::to_string_pretty(file).expect("serializable") + "\n";
    std::fs::write(path, json).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use arbor_policy::{check_batch, Rejection, Violation, Window};

    use super::*;
    use crate::keys::Scheme;

    const ORIGIN: &str = "example.com/log/test";
    const DELAY_S: u64 = 300;
    const WINDOW_ALL: Window = Window {
        not_before: 0,
        not_after: u64::MAX,
    };

    struct Setup {
        dir: tempfile::TempDir,
        admins: Vec<PathBuf>,
        outsider: PathBuf,
    }

    fn key_file(dir: &Path, name: &str) -> (PathBuf, EntrySigner) {
        let key = EntrySigner::generate(Scheme::Ed25519).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, key.to_file_json()).unwrap();
        (path, key)
    }

    /// Writes a policy file: two signers (the second only when `teller`),
    /// governed by three admins, two to sign, with a delay.
    fn policy_file(setup: &Setup, name: &str, signers: &[&EntrySigner]) -> PathBuf {
        let mut admins: Vec<_> = setup
            .admins
            .iter()
            .map(|p| {
                let text = std::fs::read_to_string(p).unwrap();
                EntrySigner::from_file_json(&text).unwrap().public_key()
            })
            .collect();
        admins.sort_by_key(arbor_policy::SignerKey::id);
        let mut policy = Policy::new(ORIGIN);
        policy.signer = Some(SignerRule::new(
            signers.iter().map(|s| s.public_key()).collect(),
        ));
        policy.governance = Some(GovernanceRule {
            admins,
            quorum: 2,
            delay: DELAY_S,
        });
        let path = setup.dir.path().join(name);
        std::fs::write(&path, policy.encode()).unwrap();
        path
    }

    fn setup() -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let admins = (0..3)
            .map(|i| key_file(dir.path(), &format!("admin{i}.key")).0)
            .collect();
        let outsider = key_file(dir.path(), "outsider.key").0;
        Setup {
            dir,
            admins,
            outsider,
        }
    }

    fn args(policy: &Path, to: &Path, out: &Path, time: u64) -> BuildArgs {
        BuildArgs {
            policy: policy.to_path_buf(),
            to: to.to_path_buf(),
            out: out.to_path_buf(),
            time: Some(time),
            effective_time: None,
            state: PathBuf::from("/nonexistent"),
        }
    }

    fn leaves(path: &Path) -> Vec<Vec<u8>> {
        prove::read_entries(path).unwrap()
    }

    fn check(policy: &Path, leaves: &[Vec<u8>]) -> Result<arbor_policy::Statement, Rejection> {
        let bytes = std::fs::read(policy).unwrap();
        check_batch(
            &bytes,
            State::default(),
            &[0; 32],
            &[1; 32],
            WINDOW_ALL,
            leaves,
        )
        .map(|(statement, _)| statement)
    }

    #[test]
    fn a_quorum_revokes_a_key_at_its_leaf() {
        let setup = setup();
        let dir = setup.dir.path();
        let (_, hsm) = key_file(dir, "hsm.key");
        let (_, teller) = key_file(dir, "teller.key");
        let both = policy_file(&setup, "both.policy", &[&hsm, &teller]);
        let revoked = policy_file(&setup, "revoked.policy", &[&hsm]);
        let file = dir.join("revoke.transition");
        let batch = dir.join("b.entries");

        create(Kind::Revoke, &args(&both, &revoked, &file, 100)).unwrap();
        // Not enough signatures yet, and only admins may sign, once each.
        let short = append(&file, &batch).unwrap_err();
        assert!(short.contains("0 of 2"), "{short}");
        let outsider = sign(&file, &setup.outsider).unwrap_err();
        assert!(outsider.contains("not a governance admin"), "{outsider}");
        sign(&file, &setup.admins[2]).unwrap();
        let twice = sign(&file, &setup.admins[2]).unwrap_err();
        assert!(twice.contains("already signed"), "{twice}");
        sign(&file, &setup.admins[0]).unwrap();
        assert!(describe(&read(&file).unwrap())
            .unwrap()
            .contains("2 of 2 required"));
        append(&file, &batch).unwrap();

        // The policy engine (what the guest runs) switches at the leaf: the
        // teller's next entry is refused, the HSM's accepted.
        let mut leaves = leaves(&batch);
        let switched = check(&both, &leaves).unwrap();
        assert_eq!(switched.transition_index, Some(0));
        assert_eq!(
            switched.policy_id_after.0,
            Policy::decode(&std::fs::read(&revoked).unwrap())
                .unwrap()
                .id()
                .0
        );
        let entry = |signer: &EntrySigner| {
            let origin = arbor_policy::OriginId::of(ORIGIN);
            signer.sign(&arbor_policy::EntryBuilder::new(origin, 1, 101))
        };
        leaves.push(entry(&teller));
        let refused = check(&both, &leaves).unwrap_err();
        assert_eq!(
            refused,
            Rejection::Entry {
                index: 1,
                violation: Violation::SignerNotAllowed
            }
        );
        leaves[1] = entry(&hsm);
        assert!(check(&both, &leaves).is_ok());
    }

    #[test]
    fn a_loosening_change_waits_out_the_delay() {
        let setup = setup();
        let dir = setup.dir.path();
        let (_, hsm) = key_file(dir, "hsm.key");
        let (_, teller) = key_file(dir, "teller.key");
        let old = policy_file(&setup, "old.policy", &[&hsm]);
        let new = policy_file(&setup, "new.policy", &[&hsm, &teller]);

        // Adding a signer is not a revocation.
        let error = create(Kind::Revoke, &args(&old, &new, &dir.join("r"), 100)).unwrap_err();
        assert!(error.contains("announce"), "{error}");
        let mut early = args(&old, &new, &dir.join("a"), 100);
        early.effective_time = Some(100 + DELAY_S - 1);
        let error = create(Kind::Announce, &early).unwrap_err();
        assert!(error.contains("delay"), "{error}");

        let announce = dir.join("announce.transition");
        create(Kind::Announce, &args(&old, &new, &announce, 100)).unwrap();
        assert_eq!(read(&announce).unwrap().effective_time, 100 + DELAY_S);
        sign(&announce, &setup.admins[0]).unwrap();
        sign(&announce, &setup.admins[1]).unwrap();
        let batch = dir.join("b.entries");
        append(&announce, &batch).unwrap();
        let pending = check(&old, &leaves(&batch)).unwrap();
        assert_eq!(pending.transition_index, None);
        assert_eq!(
            pending.pending.map(|p| p.effective_time),
            Some(100 + DELAY_S)
        );

        // Activation names the announced time; one second early is refused.
        let activate = |time: u64, name: &str| {
            let path = dir.join(name);
            let mut build = args(&old, &new, &path, time);
            build.effective_time = Some(100 + DELAY_S);
            create(Kind::Activate, &build).unwrap();
            assert!(sign(&path, &setup.admins[0]).is_err());
            let batch = dir.join(format!("{name}.entries"));
            std::fs::copy(dir.join("b.entries"), &batch).unwrap();
            append(&path, &batch).unwrap();
            check(&old, &leaves(&batch))
        };
        let refused = activate(100 + DELAY_S - 1, "early").unwrap_err();
        assert_eq!(
            refused,
            Rejection::Entry {
                index: 1,
                violation: Violation::TransitionTooEarly
            }
        );
        let switched = activate(100 + DELAY_S, "on-time").unwrap();
        assert_eq!(switched.transition_index, Some(1));
        assert!(switched.pending.is_none());
    }

    #[test]
    fn an_edited_transition_file_is_refused() {
        let setup = setup();
        let dir = setup.dir.path();
        let (_, hsm) = key_file(dir, "hsm.key");
        let (_, teller) = key_file(dir, "teller.key");
        let both = policy_file(&setup, "both.policy", &[&hsm, &teller]);
        let revoked = policy_file(&setup, "revoked.policy", &[&hsm]);
        let file = dir.join("t");
        create(Kind::Revoke, &args(&both, &revoked, &file, 100)).unwrap();
        sign(&file, &setup.admins[0]).unwrap();
        let text = std::fs::read_to_string(&file).unwrap();

        // A summary field that disagrees with the leaf.
        let mut json: serde_json::Value = serde_json::from_str(&text).unwrap();
        json["effective_time"] = 999.into();
        std::fs::write(&file, json.to_string()).unwrap();
        assert!(read(&file).err().unwrap().contains("disagree"));

        // A signature from an admin that does not verify.
        let mut json: serde_json::Value = serde_json::from_str(&text).unwrap();
        let signature = json["signatures"][0]["signature"].as_str().unwrap();
        let flipped = format!(
            "{}{}",
            if &signature[..1] == "0" { "1" } else { "0" },
            &signature[1..]
        );
        json["signatures"][0]["signature"] = flipped.into();
        std::fs::write(&file, json.to_string()).unwrap();
        let error = sign(&file, &setup.admins[1]).unwrap_err();
        assert!(error.contains("does not verify"), "{error}");
    }
}
