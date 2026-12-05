//! `arbor policy create` and `arbor policy show`.
//!
//! A policy file holds the canonical policy bytes (`arbor/p2`): the exact
//! bytes the guest checks and whose hash is the policy_id in every proof.

use std::path::PathBuf;

use arbor_policy::rules::ledger::{Posting, Side};
use arbor_policy::{
    FieldKind, FieldRule, GovernanceRule, LedgerRule, LimitRule, ManifestRule, Policy, SchemaRule,
    SignerKey, SignerRule, TimeRule, ENTRY_BYTES_MAX, LEDGER_POSTINGS_MAX,
};
use arbor_proof_file::hex;

use crate::keys::{format_public_key, parse_public_key};
use crate::log::text_or_file;

/// Largest policy file read, in bytes.
const POLICY_FILE_BYTES_MAX: u64 = 64 * 1024;

#[derive(clap::Subcommand)]
pub enum PolicyCommand {
    /// Create a policy file and print its policy_id.
    Create(CreateArgs),
    /// Print a policy's rules and policy_id.
    Show {
        policy: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Change the policy inside the log with a signed transition: build it,
    /// collect the admins' signatures, and append it to a batch file.
    Transition {
        #[command(subcommand)]
        command: crate::transition::TransitionCommand,
    },
}

#[derive(clap::Args)]
pub struct CreateArgs {
    #[arg(long)]
    out: PathBuf,
    /// The log this policy governs, as in its checkpoints, such as
    /// example.com/ledger. Every signed entry and manifest names it, so
    /// nothing signed for one log is accepted by another.
    #[arg(long)]
    origin: String,
    /// An allowed signer: a public key (p256:HEX, ed25519:HEX, PEM) or a file with one (repeatable).
    #[arg(long = "signer", value_name = "KEY")]
    signers: Vec<String>,
    /// Timestamps must be inside the batch window and `strict`ly increasing
    /// or `non-decreasing`, or are not checked (`none`). Default: strict when
    /// there is a signer or ledger rule, else none.
    #[arg(long, value_name = "strict|non-decreasing|none")]
    time: Option<String>,
    /// A schema field, TAG:ascii|bytes:MIN:MAX[:optional] (repeatable).
    #[arg(long = "field", value_name = "TAG:KIND:MIN:MAX")]
    fields: Vec<String>,
    /// Largest entry envelope in bytes (with --field).
    #[arg(long, default_value_t = 1024)]
    max_entry_bytes: u32,
    /// Allow fields the schema does not list.
    #[arg(long)]
    allow_unknown_fields: bool,
    /// Require balanced ledger postings in this field tag.
    #[arg(long)]
    ledger_tag: Option<u16>,
    /// An account allowed to go negative, such as external cash (repeatable).
    #[arg(long = "issuer", value_name = "ACCOUNT")]
    issuers: Vec<u64>,
    /// Let allowed signers vouch for up to N entries with one signed manifest
    /// (`arbor sign --manifest`) instead of signing each. Needs --signer.
    #[arg(long, value_name = "N")]
    manifest_entries_max: Option<u16>,
    /// A governance admin, who may sign policy transitions (repeatable; a key
    /// or a file with one, as for --signer). Without admins the policy can
    /// never change.
    #[arg(long = "admin", value_name = "KEY")]
    admins: Vec<String>,
    /// Distinct admins that must sign a transition. Default: a majority.
    #[arg(long, requires = "admins")]
    quorum: Option<u8>,
    /// Seconds between announcing a change that loosens the policy and its
    /// taking effect. Revocations (changes that only take powers away) skip it.
    #[arg(long, default_value_t = 0, requires = "admins")]
    delay: u64,
    /// Most one signer may move in one transaction (per-signer limit; needs
    /// --ledger-tag and --time).
    #[arg(long, value_name = "AMOUNT")]
    limit_entry_max: Option<u64>,
    /// The limit period in seconds (with --limit-entry-max).
    #[arg(long, default_value_t = 86_400, requires = "limit_entry_max")]
    limit_period: u64,
    /// Most one signer may move per period. Default: unlimited.
    #[arg(long, value_name = "AMOUNT", requires = "limit_entry_max")]
    limit_period_max: Option<u64>,
}

pub fn run(command: PolicyCommand) -> Result<(), String> {
    match command {
        PolicyCommand::Create(args) => {
            let policy = build(&args)?;
            let bytes = policy.encode();
            std::fs::write(&args.out, &bytes)
                .map_err(|e| format!("{}: {e}", args.out.display()))?;
            println!("{}", hex(&policy.id().0));
            eprintln!(
                "Wrote {} ({} bytes). Its policy_id is above.",
                args.out.display(),
                bytes.len()
            );
            Ok(())
        }
        PolicyCommand::Show { policy, json } => {
            let length = std::fs::metadata(&policy)
                .map_err(|e| format!("{}: {e}", policy.display()))?
                .len();
            if length > POLICY_FILE_BYTES_MAX {
                return Err(format!("{} is too large for a policy", policy.display()));
            }
            let bytes = std::fs::read(&policy).map_err(|e| format!("{}: {e}", policy.display()))?;
            let decoded =
                Policy::decode(&bytes).map_err(|e| format!("not a canonical policy: {e:?}"))?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&describe_json(&decoded)).expect("json")
                );
            } else {
                print!("{}", describe(&decoded));
            }
            Ok(())
        }
        PolicyCommand::Transition { command } => crate::transition::run(command),
    }
}

/// Read and decode a policy file, bounded by `POLICY_FILE_BYTES_MAX`.
/// Returns the canonical bytes and the decoded policy.
pub fn load(path: &std::path::Path) -> Result<(Vec<u8>, Policy), String> {
    let length = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if length > POLICY_FILE_BYTES_MAX {
        return Err(format!("{} is too large for a policy", path.display()));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let policy = Policy::decode(&bytes)
        .map_err(|e| format!("{}: not a canonical policy: {e:?}", path.display()))?;
    assert_eq!(policy.encode(), bytes);
    Ok((bytes, policy))
}

fn build(args: &CreateArgs) -> Result<Policy, String> {
    if !arbor_policy::origin_valid(&args.origin) {
        return Err(format!(
            "--origin {:?}: use 1 to 255 printable ASCII bytes without spaces",
            args.origin
        ));
    }
    let mut policy = Policy::new(&args.origin);
    if !args.signers.is_empty() {
        let mut keys = Vec::with_capacity(args.signers.len());
        for signer in &args.signers {
            keys.push(parse_public_key(&text_or_file(signer)?)?);
        }
        policy.signer = Some(SignerRule::new(keys));
    }
    if !args.fields.is_empty() {
        if args.max_entry_bytes > ENTRY_BYTES_MAX {
            return Err(format!("--max-entry-bytes is at most {ENTRY_BYTES_MAX}"));
        }
        let mut fields = Vec::with_capacity(args.fields.len());
        for field in &args.fields {
            fields.push(parse_field(field)?);
        }
        fields.sort_by_key(|f: &FieldRule| f.tag);
        policy.schema = Some(SchemaRule {
            max_entry_bytes: args.max_entry_bytes,
            allow_unknown: args.allow_unknown_fields,
            fields,
        });
    }
    policy.time = match args.time.as_deref() {
        None | Some("none") => None,
        Some("strict") => Some(TimeRule { strict: true }),
        Some("non-decreasing") => Some(TimeRule { strict: false }),
        Some(other) => {
            return Err(format!(
                "--time {other:?}: use strict, non-decreasing, or none"
            ))
        }
    };
    if let Some(tag) = args.ledger_tag {
        let mut issuers = args.issuers.clone();
        issuers.sort_unstable();
        policy.ledger = Some(LedgerRule {
            postings_tag: tag,
            issuers,
        });
    } else if !args.issuers.is_empty() {
        return Err("--issuer needs --ledger-tag".into());
    }
    // Defense in depth against replays: sequence numbers already stop a
    // signed entry from being appended twice.
    if args.time.is_none() && (policy.signer.is_some() || policy.ledger.is_some()) {
        policy.time = Some(TimeRule { strict: true });
    }
    if let Some(entry_max) = args.limit_entry_max {
        policy.limit = Some(LimitRule {
            entry_max,
            period: args.limit_period,
            period_max: args.limit_period_max.unwrap_or(u64::MAX),
        });
    }
    if !args.admins.is_empty() {
        let mut admins = Vec::with_capacity(args.admins.len());
        for admin in &args.admins {
            admins.push(parse_public_key(&text_or_file(admin)?)?);
        }
        admins.sort_by_key(SignerKey::id);
        let majority = u8::try_from(admins.len() / 2 + 1).map_err(|_| "too many admins")?;
        policy.governance = Some(GovernanceRule {
            admins,
            quorum: args.quorum.unwrap_or(majority),
            delay: args.delay,
        });
    }
    policy.manifest = args
        .manifest_entries_max
        .map(|entries_max| ManifestRule { entries_max });
    policy.validate().map_err(|e| {
        format!("invalid policy (duplicate key, issuer, or field, or a limit): {e:?}")
    })?;
    Ok(policy)
}

fn parse_field(text: &str) -> Result<FieldRule, String> {
    let parts: Vec<&str> = text.split(':').collect();
    if parts.len() != 4 && parts.len() != 5 {
        return Err(format!(
            "--field {text:?}: expected TAG:ascii|bytes:MIN:MAX[:optional]"
        ));
    }
    let number = |s: &str| -> Result<u16, String> {
        s.parse()
            .map_err(|_| format!("--field {text:?}: {s:?} is not a number"))
    };
    let kind = match parts[1] {
        "ascii" => FieldKind::Ascii,
        "bytes" => FieldKind::Bytes,
        other => {
            return Err(format!(
                "--field {text:?}: kind {other:?} is not ascii or bytes"
            ))
        }
    };
    let required = match parts.get(4) {
        None => true,
        Some(&"optional") => false,
        Some(other) => return Err(format!("--field {text:?}: {other:?} is not `optional`")),
    };
    Ok(FieldRule {
        tag: number(parts[0])?,
        required,
        kind,
        min_len: number(parts[2])?,
        max_len: number(parts[3])?,
    })
}

/// `ACCOUNT:debit|credit:AMOUNT` strings to the ledger field encoding.
pub fn encode_postings(texts: &[String]) -> Result<Vec<u8>, String> {
    if texts.len() > LEDGER_POSTINGS_MAX as usize {
        return Err(format!("at most {LEDGER_POSTINGS_MAX} postings per entry"));
    }
    let mut postings = Vec::with_capacity(texts.len());
    for text in texts {
        let parts: Vec<&str> = text.split(':').collect();
        let [account, side, amount] = parts[..] else {
            return Err(format!(
                "--posting {text:?}: expected ACCOUNT:debit|credit:AMOUNT"
            ));
        };
        postings.push(Posting {
            account: account
                .parse()
                .map_err(|_| format!("--posting {text:?}: bad account"))?,
            side: match side {
                "debit" => Side::Debit,
                "credit" => Side::Credit,
                _ => return Err(format!("--posting {text:?}: side is debit or credit")),
            },
            amount: amount
                .parse()
                .map_err(|_| format!("--posting {text:?}: bad amount"))?,
        });
    }
    Ok(arbor_policy::rules::ledger::encode_postings(&postings))
}

fn key_text(key: &SignerKey) -> String {
    format!("{} (id {})", format_public_key(key), hex(&key.id()))
}

pub fn describe(policy: &Policy) -> String {
    let mut out = format!(
        "policy_id {}\norigin    {}\n",
        hex(&policy.id().0),
        policy.origin
    );
    match &policy.signer {
        Some(rule) => {
            out.push_str(&format!("signer    one of {} keys:\n", rule.keys.len()));
            for key in &rule.keys {
                out.push_str(&format!("            {}\n", key_text(key)));
            }
        }
        None => out.push_str("signer    any (no signer rule)\n"),
    }
    match &policy.schema {
        Some(rule) => {
            out.push_str(&format!(
                "schema    entries at most {} bytes, unknown fields {}\n",
                rule.max_entry_bytes,
                if rule.allow_unknown {
                    "allowed"
                } else {
                    "rejected"
                }
            ));
            for field in &rule.fields {
                out.push_str(&format!(
                    "            field {}: {:?}, {} to {} bytes, {}\n",
                    field.tag,
                    field.kind,
                    field.min_len,
                    field.max_len,
                    if field.required {
                        "required"
                    } else {
                        "optional"
                    }
                ));
            }
        }
        None => out.push_str("schema    any (no schema rule)\n"),
    }
    match &policy.time {
        Some(rule) => out.push_str(&format!(
            "time      inside the batch window, {}\n",
            if rule.strict {
                "strictly increasing"
            } else {
                "non-decreasing"
            }
        )),
        None => out.push_str("time      unchecked\n"),
    }
    match &policy.ledger {
        Some(rule) => out.push_str(&format!(
            "ledger    postings in field {} balance; only accounts {:?} may go negative\n",
            rule.postings_tag, rule.issuers
        )),
        None => out.push_str("ledger    unchecked\n"),
    }
    match &policy.manifest {
        Some(rule) => out.push_str(&format!(
            "manifest  a signer may vouch for up to {} entries with one signed manifest\n",
            rule.entries_max
        )),
        None => out.push_str("manifest  none: every entry carries its own signature\n"),
    }
    if let Some(rule) = &policy.limit {
        let period_max = if rule.period_max == u64::MAX {
            "unlimited".to_string()
        } else {
            rule.period_max.to_string()
        };
        out.push_str(&format!(
            "limit     each signer moves at most {} per transaction and {period_max} per {} s\n",
            rule.entry_max, rule.period
        ));
    }
    match &policy.governance {
        Some(rule) => {
            out.push_str(&format!(
                "governance {} of {} admins sign a change; loosening waits {} s, revocation is immediate:\n",
                rule.quorum,
                rule.admins.len(),
                rule.delay
            ));
            for key in &rule.admins {
                out.push_str(&format!("            {}\n", key_text(key)));
            }
        }
        None => out.push_str("governance none: this policy can never change\n"),
    }
    out
}

fn describe_json(policy: &Policy) -> serde_json::Value {
    serde_json::json!({
        "policy_id": hex(&policy.id().0),
        "origin": policy.origin,
        "signers": policy.signer.as_ref().map(|r| r.keys.iter().map(format_public_key).collect::<Vec<_>>()),
        "schema": policy.schema.as_ref().map(|r| serde_json::json!({
            "max_entry_bytes": r.max_entry_bytes,
            "allow_unknown": r.allow_unknown,
            "fields": r.fields.iter().map(|f| serde_json::json!({
                "tag": f.tag, "kind": format!("{:?}", f.kind).to_lowercase(),
                "min_len": f.min_len, "max_len": f.max_len, "required": f.required,
            })).collect::<Vec<_>>(),
        })),
        "time": policy.time.map(|r| if r.strict { "strict" } else { "non-decreasing" }),
        "ledger": policy.ledger.as_ref().map(|r| serde_json::json!({
            "postings_tag": r.postings_tag, "issuers": r.issuers,
        })),
        "manifest": policy.manifest.map(|r| serde_json::json!({ "entries_max": r.entries_max })),
        "limit": policy.limit.map(|r| serde_json::json!({
            "entry_max": r.entry_max, "period": r.period, "period_max": r.period_max,
        })),
        "governance": policy.governance.as_ref().map(|r| serde_json::json!({
            "admins": r.admins.iter().map(format_public_key).collect::<Vec<_>>(),
            "quorum": r.quorum, "delay": r.delay,
        })),
    })
}
