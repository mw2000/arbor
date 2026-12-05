//! Authentication and authorization for Arbor's gRPC service and witness HTTP API.
//!
//! A [`Policy`] maps credentials to principals and principals to roles. It is loaded
//! once from a TOML file and never changes while serving:
//!
//! ```toml
//! # Roles callers without credentials get. Omit for none.
//! anonymous = ["read"]
//!
//! [[principal]]
//! name = "bank-teller"               # 1..=24 bytes of [a-z0-9._-]
//! roles = ["submit"]
//! token_sha256 = ["9f86d0…"]         # SHA-256 of a bearer token, hex
//!
//! [[principal]]
//! name = "regulator"
//! roles = ["read", "audit", "disclose"]
//! cert_sha256 = ["3b4a…"]            # SHA-256 of an mTLS client certificate (DER), hex
//! owners = ["bank-teller"]           # whose jobs it may audit; "*" is every job
//! ```
//!
//! Roles:
//! - `submit`: QueueLeaves, ProveAppend, SubmitAppend. Jobs it submits are its own:
//!   their IDs are `{name}~{uuid}` (see [`JobOwner`]).
//! - `read`: public log data (tree state, stored proofs, Merkle proofs, verification).
//! - `audit`: GetJobStatus for jobs of the principals in `owners`.
//! - `disclose`: GetReceipt for jobs of the principals in `owners`. A receipt holds the
//!   nonce that opens an entry's commitment, so reading someone else's is a disclosure.
//!
//! Every principal may read its own jobs' status and receipts. Jobs created before
//! auth was on have bare-UUID IDs and no owner; only `owners = ["*"]` reaches them.
//!
//! The gRPC side is a tower layer ([`grpc::AuthLayer`]), not a tonic interceptor: an
//! interceptor sees neither the method nor the job ID. [`http`] guards axum routers.

use std::collections::HashMap;
use std::path::Path;
use std::sync::LazyLock;

use arbor_metrics::prometheus::IntCounterVec;
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub mod client;
pub mod grpc;
pub mod http;
pub mod tls;

/// Principals in one policy.
pub const PRINCIPALS_MAX: usize = 1024;
/// Credentials (tokens plus certificates) per principal, and owners it may audit.
pub const PRINCIPAL_ENTRIES_MAX: usize = 64;
/// Longest principal name: `{name}~{uuid}` stays within the engine's 64-byte job IDs.
pub const NAME_BYTES_MAX: usize = 24;
/// Largest policy file read.
pub const CONFIG_BYTES_MAX: u64 = 1 << 20;
/// Longest bearer token accepted; longer ones are refused before hashing.
pub const TOKEN_BYTES_MAX: usize = 512;
/// Separates the owner from the UUID in a job ID.
pub const JOB_OWNER_SEPARATOR: char = '~';

pub static DENIED: LazyLock<IntCounterVec> = LazyLock::new(|| {
    arbor_metrics::counter_vec(
        "auth_denied_total",
        "Requests refused by authentication or authorization, by surface and reason",
        &["surface", "reason"],
    )
});

/// Register this crate's metrics so they appear before the first denial.
pub fn init() {
    LazyLock::force(&DENIED);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Submit,
    Read,
    Audit,
    Disclose,
}

/// The owner a submission's job ID carries. The auth layer puts it in the request's
/// extensions for SubmitAppend; the service then names the job `{owner}~{uuid}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobOwner(pub String);

impl JobOwner {
    /// A job ID for `uuid` owned by this principal.
    pub fn job_id(&self, uuid: &str) -> String {
        assert!(is_valid_name(&self.0));
        assert!(!uuid.contains(JOB_OWNER_SEPARATOR));
        format!("{}{JOB_OWNER_SEPARATOR}{uuid}", self.0)
    }
}

/// The owner named in a job ID, if any: the part before the first separator.
pub fn job_owner(job_id: &str) -> Option<&str> {
    job_id
        .split_once(JOB_OWNER_SEPARATOR)
        .map(|(owner, _)| owner)
}

pub fn is_valid_name(name: &str) -> bool {
    (1..=NAME_BYTES_MAX).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub name: String,
    pub roles: Vec<Role>,
    /// Owners whose jobs `audit` and `disclose` reach; `*` is every job.
    pub owners: Vec<String>,
}

impl Principal {
    pub fn has(&self, role: Role) -> bool {
        self.roles.contains(&role)
    }

    fn may_reach(&self, owner: Option<&str>) -> bool {
        self.owners
            .iter()
            .any(|o| o == "*" || Some(o.as_str()) == owner)
    }
}

/// What a request asks to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action<'a> {
    /// A call that needs one role.
    Call(Role),
    JobStatus {
        job_id: &'a str,
    },
    Receipt {
        job_id: &'a str,
    },
}

/// Why a request was refused; also the metric label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    /// Credentials were presented and are not valid.
    BadCredentials,
    /// No credentials, and anonymous callers lack the role.
    Unauthenticated,
    MissingRole,
    NotOwner,
    /// The request could not be read well enough to authorize it.
    Malformed,
    /// A method this policy does not know: refused, never passed through.
    UnknownMethod,
}

impl Denied {
    pub fn reason(self) -> &'static str {
        match self {
            Denied::BadCredentials => "bad_credentials",
            Denied::Unauthenticated => "unauthenticated",
            Denied::MissingRole => "missing_role",
            Denied::NotOwner => "not_owner",
            Denied::Malformed => "malformed",
            Denied::UnknownMethod => "unknown_method",
        }
    }

    pub fn count(self, surface: &'static str) {
        DENIED.with_label_values(&[surface, self.reason()]).inc();
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    #[serde(default)]
    anonymous: Vec<Role>,
    #[serde(default, rename = "principal")]
    principals: Vec<PrincipalFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalFile {
    name: String,
    roles: Vec<Role>,
    #[serde(default)]
    token_sha256: Vec<String>,
    #[serde(default)]
    cert_sha256: Vec<String>,
    #[serde(default)]
    owners: Vec<String>,
}

/// Who may do what. Immutable once loaded.
#[derive(Debug)]
pub struct Policy {
    anonymous: Vec<Role>,
    principals: Vec<Principal>,
    tokens: HashMap<[u8; 32], usize>,
    certs: HashMap<[u8; 32], usize>,
}

impl Policy {
    pub fn load(path: &Path) -> Result<Policy, String> {
        let size = std::fs::metadata(path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .len();
        if size > CONFIG_BYTES_MAX {
            return Err(format!("{}: over {CONFIG_BYTES_MAX} bytes", path.display()));
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Policy::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Policy, String> {
        let file: ConfigFile = toml::from_str(text).map_err(|e| e.to_string())?;
        if file.principals.len() > PRINCIPALS_MAX {
            return Err(format!("more than {PRINCIPALS_MAX} principals"));
        }
        if file.anonymous.contains(&Role::Disclose) || file.anonymous.contains(&Role::Audit) {
            return Err(
                "anonymous callers own no jobs; give audit and disclose to principals".into(),
            );
        }
        let mut policy = Policy {
            anonymous: file.anonymous,
            principals: Vec::with_capacity(file.principals.len()),
            tokens: HashMap::new(),
            certs: HashMap::new(),
        };
        for (index, p) in file.principals.into_iter().enumerate() {
            if !is_valid_name(&p.name) {
                return Err(format!(
                    "principal name {:?} must be 1..={NAME_BYTES_MAX} bytes of [a-z0-9._-]",
                    p.name
                ));
            }
            if policy.principals.iter().any(|q| q.name == p.name) {
                return Err(format!("principal {:?} is listed twice", p.name));
            }
            let entries = p.token_sha256.len() + p.cert_sha256.len() + p.owners.len();
            if entries > PRINCIPAL_ENTRIES_MAX {
                return Err(format!(
                    "principal {:?}: more than {PRINCIPAL_ENTRIES_MAX} entries",
                    p.name
                ));
            }
            if p.token_sha256.is_empty() && p.cert_sha256.is_empty() {
                return Err(format!(
                    "principal {:?} has no token or certificate",
                    p.name
                ));
            }
            for owner in &p.owners {
                if owner != "*" && !is_valid_name(owner) {
                    return Err(format!(
                        "principal {:?}: owner {owner:?} is not a principal name",
                        p.name
                    ));
                }
            }
            for (field, hexes, map) in [
                ("token_sha256", &p.token_sha256, &mut policy.tokens),
                ("cert_sha256", &p.cert_sha256, &mut policy.certs),
            ] {
                for hex in hexes {
                    let digest = parse_digest(hex).ok_or_else(|| {
                        format!(
                            "principal {:?}: {field} {hex:?} is not 64 hex digits",
                            p.name
                        )
                    })?;
                    if map.insert(digest, index).is_some() {
                        return Err(format!("{field} {hex} is listed twice"));
                    }
                }
            }
            policy.principals.push(Principal {
                name: p.name,
                roles: p.roles,
                owners: p.owners,
            });
        }
        assert!(policy.principals.len() <= PRINCIPALS_MAX);
        Ok(policy)
    }

    /// Whether any principal authenticates with a bearer token.
    pub fn uses_tokens(&self) -> bool {
        !self.tokens.is_empty()
    }

    /// The caller's principal: `None` is anonymous. A token that matches no principal is
    /// an error, never anonymous. An unknown client certificate is only transport (it
    /// chained to the configured CA) and so anonymous.
    pub fn authenticate(
        &self,
        bearer: Option<&str>,
        cert_der: Option<&[u8]>,
    ) -> Result<Option<&Principal>, Denied> {
        let by_token = match bearer {
            Some(token) if token.is_empty() || token.len() > TOKEN_BYTES_MAX => {
                return Err(Denied::BadCredentials)
            }
            Some(token) => {
                let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
                Some(*self.tokens.get(&digest).ok_or(Denied::BadCredentials)?)
            }
            None => None,
        };
        let by_cert = cert_der.and_then(|der| {
            let digest: [u8; 32] = Sha256::digest(der).into();
            self.certs.get(&digest).copied()
        });
        let index = match (by_token, by_cert) {
            // Two credentials naming different principals: refuse rather than pick one.
            (Some(t), Some(c)) if t != c => return Err(Denied::BadCredentials),
            (Some(i), _) | (None, Some(i)) => i,
            (None, None) => return Ok(None),
        };
        Ok(Some(&self.principals[index]))
    }

    pub fn authorize(&self, who: Option<&Principal>, action: Action) -> Result<(), Denied> {
        let lacking = || {
            if who.is_none() {
                Denied::Unauthenticated
            } else {
                Denied::MissingRole
            }
        };
        match action {
            Action::Call(role) => {
                let allowed = self.anonymous.contains(&role) || who.is_some_and(|p| p.has(role));
                if allowed {
                    Ok(())
                } else {
                    Err(lacking())
                }
            }
            Action::JobStatus { job_id } => self.job_access(who, job_id, Role::Audit),
            Action::Receipt { job_id } => self.job_access(who, job_id, Role::Disclose),
        }
    }

    /// The job's owner, or a principal with `role` whose `owners` reach the job's owner.
    /// The owner comes from the requested ID itself: the service generates IDs, so a
    /// client can name a job but never choose who owns it.
    fn job_access(&self, who: Option<&Principal>, job_id: &str, role: Role) -> Result<(), Denied> {
        let Some(principal) = who else {
            return Err(Denied::Unauthenticated);
        };
        let owner = job_owner(job_id);
        if owner == Some(principal.name.as_str()) {
            return Ok(());
        }
        if principal.has(role) && principal.may_reach(owner) {
            return Ok(());
        }
        Err(Denied::NotOwner)
    }
}

fn parse_digest(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.chunks(2).enumerate() {
        let text = std::str::from_utf8(pair).ok()?;
        out[i] = u8::from_str_radix(text, 16).ok()?;
    }
    Some(out)
}

/// Lowercase hex SHA-256, for writing `token_sha256` and `cert_sha256` entries.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
