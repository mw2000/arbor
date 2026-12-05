//! `arbor query-policy`: the guardrails an operator publishes for which
//! questions it answers with disclosures (`arbor_disclosure::QueryPolicy`).
//!
//! The file is the canonical encoding (`arbor/q2`, 45 bytes), so its SHA-256
//! under the query-policy domain is the `query_policy_id` every disclosure
//! proven under it carries. The claim rules, the group minimum, and range
//! alignment (epoch checkpoints, whole time buckets) are proven in the guest;
//! the query budgets are declared here and enforced by the operator.

use std::path::{Path, PathBuf};

use arbor_disclosure::{QueryPolicy, QUERY_POLICY_BYTES};
use arbor_proof_file::hex;

#[derive(clap::Subcommand)]
pub enum QueryPolicyCommand {
    /// Create a query policy file and print its query_policy_id.
    Create(CreateArgs),
    /// Print a query policy's rules and query_policy_id.
    Show {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

/// Every claim kind is allowed unless denied; every limit defaults to the
/// unrestricted policy's.
#[derive(clap::Args)]
pub struct CreateArgs {
    #[arg(long)]
    out: PathBuf,
    /// Refuse balance claims that reveal the exact balance.
    #[arg(long)]
    deny_balance_exact: bool,
    /// Refuse "balance is at least B" claims.
    #[arg(long)]
    deny_balance_at_least: bool,
    /// Refuse range counts (event counts, membership, non-membership).
    #[arg(long)]
    deny_range_counts: bool,
    /// Refuse range debit and credit totals.
    #[arg(long)]
    deny_range_amounts: bool,
    /// Refuse range filters on one account.
    #[arg(long)]
    deny_account_filter: bool,
    /// Refuse range filters on one signer.
    #[arg(long)]
    deny_signer_filter: bool,
    /// A disclosed amount must total zero entries or at least this many (proven).
    #[arg(long, default_value_t = 1)]
    amounts_matched_min: u32,
    /// Range claims must start and end at multiples of this many leaves, the
    /// epoch checkpoints (proven). 0: any tree size.
    #[arg(long, default_value_t = 0)]
    range_epoch_leaves: u64,
    /// Range time filters must cover whole buckets of this many seconds (proven).
    /// 0: any window.
    #[arg(long, default_value_t = 0)]
    time_bucket: u64,
    /// Queries one requester may make per window (declared; enforced by the operator).
    #[arg(long, default_value_t = u32::MAX)]
    requester_queries_max: u32,
    #[arg(long, default_value_t = 1)]
    requester_window_ms: u64,
    /// Queries one requester may make about one account per window (declared).
    #[arg(long, default_value_t = u32::MAX)]
    account_queries_max: u32,
}

pub fn run(command: QueryPolicyCommand) -> Result<(), String> {
    match command {
        QueryPolicyCommand::Create(args) => create(&args),
        QueryPolicyCommand::Show { file, json } => {
            let policy = load(&file)?;
            if json {
                let value = serde_json::json!({
                    "query_policy_id": hex(&policy.id()),
                    "policy": policy,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&value).expect("serializable")
                );
            } else {
                print!("{}", describe(&policy));
            }
            Ok(())
        }
    }
}

fn create(args: &CreateArgs) -> Result<(), String> {
    let policy = QueryPolicy {
        balance_exact: !args.deny_balance_exact,
        balance_at_least: !args.deny_balance_at_least,
        range_counts: !args.deny_range_counts,
        range_amounts: !args.deny_range_amounts,
        filter_account: !args.deny_account_filter,
        filter_signer: !args.deny_signer_filter,
        amounts_matched_min: args.amounts_matched_min,
        requester_queries_max: args.requester_queries_max,
        requester_window_ms: args.requester_window_ms,
        account_queries_max: args.account_queries_max,
        range_epoch_leaves: args.range_epoch_leaves,
        time_bucket: args.time_bucket,
    };
    if !policy.is_valid() {
        return Err("every limit (matches, queries, window) must be at least 1".into());
    }
    let bytes = policy.encode();
    assert_eq!(bytes.len(), QUERY_POLICY_BYTES);
    std::fs::write(&args.out, &bytes).map_err(|e| format!("{}: {e}", args.out.display()))?;
    println!("{}", hex(&policy.id()));
    eprintln!(
        "Wrote {} ({} bytes). Its query_policy_id is above; publish it to the people you answer.",
        args.out.display(),
        bytes.len()
    );
    Ok(())
}

/// Read and decode a query policy file.
pub fn load(path: &Path) -> Result<QueryPolicy, String> {
    let length = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if length != QUERY_POLICY_BYTES as u64 {
        return Err(format!(
            "{} is {length} bytes; a query policy (arbor/q2) is {QUERY_POLICY_BYTES}",
            path.display()
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    QueryPolicy::decode(&bytes)
        .map_err(|e| format!("{} is not a canonical query policy: {e:?}", path.display()))
}

/// The proven alignment rules, as the report prints them.
pub fn alignment(policy: &QueryPolicy) -> String {
    let epochs = match policy.range_epoch_leaves {
        0 => "any tree size".to_string(),
        leaves => format!("every {leaves} leaves"),
    };
    let buckets = match policy.time_bucket {
        0 => "any time window".to_string(),
        seconds => format!("whole {seconds} s buckets"),
    };
    format!(
        "range_epoch_leaves {} ({epochs}), time_bucket {} ({buckets})",
        policy.range_epoch_leaves, policy.time_bucket
    )
}

pub fn describe(policy: &QueryPolicy) -> String {
    let allowed = |on: bool| if on { "allowed" } else { "refused" };
    let mut out = String::new();
    let mut line = |text: String| {
        out.push_str(&text);
        out.push('\n');
    };
    line(format!("query_policy_id {}", hex(&policy.id())));
    line(format!("balance exact   {}", allowed(policy.balance_exact)));
    line(format!(
        "balance >= B    {}",
        allowed(policy.balance_at_least)
    ));
    line(format!("range counts    {}", allowed(policy.range_counts)));
    line(format!(
        "range amounts   {}, over 0 or >= {} entries",
        allowed(policy.range_amounts),
        policy.amounts_matched_min
    ));
    line(format!(
        "account filter  {}",
        allowed(policy.filter_account)
    ));
    line(format!("signer filter   {}", allowed(policy.filter_signer)));
    line(format!("alignment       {}", alignment(policy)));
    line(format!(
        "budgets         {} queries per requester per {} ms, {} per account (enforced by the operator)",
        policy.requester_queries_max, policy.requester_window_ms, policy.account_queries_max
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_then_load_round_trips_alignment() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("q.policy");
        let args = CreateArgs {
            out: out.clone(),
            deny_balance_exact: true,
            deny_balance_at_least: false,
            deny_range_counts: false,
            deny_range_amounts: false,
            deny_account_filter: true,
            deny_signer_filter: false,
            amounts_matched_min: 5,
            range_epoch_leaves: 4,
            time_bucket: 86_400,
            requester_queries_max: 10,
            requester_window_ms: 3_600_000,
            account_queries_max: 2,
        };
        create(&args).unwrap();
        let policy = load(&out).unwrap();
        assert_eq!(policy.range_epoch_leaves, 4);
        assert_eq!(policy.time_bucket, 86_400);
        assert!(!policy.balance_exact);
        assert!(!policy.filter_account);
        assert_ne!(policy.id(), QueryPolicy::UNRESTRICTED.id());
        // A truncated file is refused before decoding.
        std::fs::write(&out, &policy.encode()[..29]).unwrap();
        assert!(load(&out).unwrap_err().contains("45"));
    }
}
