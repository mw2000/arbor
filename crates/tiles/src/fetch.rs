//! Where tile log resources come from.
//!
//! [`Fetcher`] is the only I/O the tiles client does. [`MemoryFetcher`] serves
//! a map (tests and the deterministic simulator), [`DirectoryFetcher`] reads a
//! log on disk (such as a Tessera POSIX log), and `HttpFetcher` (feature
//! `http`) reads a log over HTTPS.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Mutex;

/// Longest resource path accepted, in bytes.
pub const PATH_BYTES_MAX: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    /// The resource does not exist (HTTP 404). Partial tiles may disappear
    /// once the full tile exists.
    #[error("not found: {0}")]
    NotFound(String),
    /// The resource is larger than the caller's limit.
    #[error("{path} is larger than {bytes_max} bytes")]
    TooLarge { path: String, bytes_max: usize },
    /// The source is unreachable or failed. Retrying may succeed.
    #[error("unavailable: {0}")]
    Unavailable(String),
    /// The source answered in a way the protocol forbids (such as a redirect).
    #[error("invalid response: {0}")]
    Invalid(String),
}

/// Reads resources of a tile log by path below its prefix, such as
/// `checkpoint` or `tile/0/x001/234.p/17`.
pub trait Fetcher: Send + Sync {
    /// The resource at `path`, which must be at most `bytes_max` bytes.
    fn fetch(
        &self,
        path: &str,
        bytes_max: usize,
    ) -> impl Future<Output = Result<Vec<u8>, FetchError>> + Send;
}

fn check_path(path: &str) {
    assert!(!path.is_empty());
    assert!(path.len() <= PATH_BYTES_MAX);
    assert!(!path.starts_with('/'));
    assert!(!path
        .split('/')
        .any(|part| part.is_empty() || part == "." || part == ".."));
}

impl<F: Fetcher> Fetcher for std::sync::Arc<F> {
    fn fetch(
        &self,
        path: &str,
        bytes_max: usize,
    ) -> impl Future<Output = Result<Vec<u8>, FetchError>> + Send {
        self.as_ref().fetch(path, bytes_max)
    }
}

/// Serves resources from memory. Share one between a writer and a client with `Arc`.
#[derive(Debug, Default)]
pub struct MemoryFetcher {
    resources: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MemoryFetcher {
    pub fn new() -> MemoryFetcher {
        MemoryFetcher::default()
    }

    pub fn insert(&self, path: &str, bytes: Vec<u8>) {
        check_path(path);
        self.resources
            .lock()
            .expect("lock")
            .insert(path.to_string(), bytes);
    }

    pub fn remove(&self, path: &str) -> Option<Vec<u8>> {
        self.resources.lock().expect("lock").remove(path)
    }

    pub fn get(&self, path: &str) -> Option<Vec<u8>> {
        self.resources.lock().expect("lock").get(path).cloned()
    }

    pub fn len(&self) -> usize {
        self.resources.lock().expect("lock").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Fetcher for MemoryFetcher {
    async fn fetch(&self, path: &str, bytes_max: usize) -> Result<Vec<u8>, FetchError> {
        check_path(path);
        let bytes = self
            .get(path)
            .ok_or_else(|| FetchError::NotFound(path.to_string()))?;
        if bytes.len() > bytes_max {
            return Err(FetchError::TooLarge {
                path: path.to_string(),
                bytes_max,
            });
        }
        Ok(bytes)
    }
}

/// Reads a log laid out on disk under `root`, as Tessera's POSIX storage does.
#[derive(Debug, Clone)]
pub struct DirectoryFetcher {
    root: PathBuf,
}

impl DirectoryFetcher {
    pub fn new(root: impl Into<PathBuf>) -> DirectoryFetcher {
        DirectoryFetcher { root: root.into() }
    }
}

impl Fetcher for DirectoryFetcher {
    async fn fetch(&self, path: &str, bytes_max: usize) -> Result<Vec<u8>, FetchError> {
        use std::io::Read as _;
        check_path(path);
        let full = self.root.join(path);
        let file = std::fs::File::open(&full).map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => FetchError::NotFound(path.to_string()),
            _ => FetchError::Unavailable(format!("{}: {error}", full.display())),
        })?;
        // Read one byte past the limit to detect oversized files without
        // trusting their metadata.
        let mut bytes = Vec::new();
        file.take(bytes_max as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| FetchError::Unavailable(format!("{}: {error}", full.display())))?;
        if bytes.len() > bytes_max {
            return Err(FetchError::TooLarge {
                path: path.to_string(),
                bytes_max,
            });
        }
        Ok(bytes)
    }
}

#[cfg(feature = "http")]
pub use http::{HttpFetcher, USER_AGENT_DEFAULT};

#[cfg(feature = "http")]
mod http {
    use super::{check_path, FetchError, Fetcher};
    use crate::exact::AddError;

    /// Per-request timeout. The only clock the tiles crate uses, and only here.
    const REQUEST_TIMEOUT_MS: u64 = 30_000;
    /// Default User-Agent. Some logs (Sunlight's Skylight) rate-limit clients
    /// without contact details, so it names the project.
    pub const USER_AGENT_DEFAULT: &str = concat!(
        "arbor-tiles/",
        env!("CARGO_PKG_VERSION"),
        " (+https://github.com/mw2000/arbor)"
    );
    /// Longest response to a Tessera `POST /add` (a decimal index).
    const ADD_RESPONSE_BYTES_MAX: usize = 32;

    /// Reads a tile log over HTTP(S) from one URL prefix.
    #[derive(Debug, Clone)]
    pub struct HttpFetcher {
        client: reqwest::Client,
        prefix: String,
    }

    impl HttpFetcher {
        /// `prefix` is the log's monitoring URL, such as
        /// `https://log2025-1.rekor.sigstore.dev/api/v2/`.
        pub fn new(prefix: &str) -> Result<HttpFetcher, FetchError> {
            HttpFetcher::with_user_agent(prefix, USER_AGENT_DEFAULT)
        }

        /// Like [`HttpFetcher::new`] with a User-Agent of the operator's choice,
        /// ideally with a contact email.
        pub fn with_user_agent(prefix: &str, user_agent: &str) -> Result<HttpFetcher, FetchError> {
            let parsed = reqwest::Url::parse(prefix)
                .map_err(|error| FetchError::Invalid(format!("bad prefix {prefix}: {error}")))?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(FetchError::Invalid(format!(
                    "prefix {prefix} is not http(s)"
                )));
            }
            let client = reqwest::Client::builder()
                // tlog-tiles forbids redirects; treat one as an error.
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_millis(REQUEST_TIMEOUT_MS))
                .user_agent(user_agent)
                .build()
                .map_err(|error| FetchError::Invalid(error.to_string()))?;
            let prefix = format!("{}/", prefix.trim_end_matches('/'));
            Ok(HttpFetcher { client, prefix })
        }

        pub fn prefix(&self) -> &str {
            &self.prefix
        }

        /// Submit an entry with Tessera's `POST <prefix>/add` (the conformance
        /// personality's write API). Returns the index the log assigned. Only a
        /// connect failure is [`AddError::NotSent`]; any other failure may have
        /// been sequenced.
        pub async fn add(&self, entry: &[u8]) -> Result<u64, AddError> {
            let url = format!("{}add", self.prefix);
            let response = self
                .client
                .post(&url)
                .body(entry.to_vec())
                .send()
                .await
                .map_err(|error| {
                    let why = format!("POST {url}: {error}");
                    if error.is_connect() {
                        AddError::NotSent(why)
                    } else {
                        AddError::Ambiguous(why)
                    }
                })?;
            let body = read_body(response, "add", ADD_RESPONSE_BYTES_MAX)
                .await
                .map_err(|error| AddError::Ambiguous(error.to_string()))?;
            let text = std::str::from_utf8(&body)
                .map_err(|_| AddError::Ambiguous("add response is not UTF-8".into()))?;
            text.trim()
                .parse::<u64>()
                .map_err(|_| AddError::Ambiguous(format!("add response {text:?} is not an index")))
        }
    }

    impl Fetcher for HttpFetcher {
        async fn fetch(&self, path: &str, bytes_max: usize) -> Result<Vec<u8>, FetchError> {
            check_path(path);
            let url = format!("{}{path}", self.prefix);
            let response = self
                .client
                .get(&url)
                .send()
                .await
                .map_err(|error| FetchError::Unavailable(format!("GET {url}: {error}")))?;
            read_body(response, path, bytes_max).await
        }
    }

    /// Read a response body of at most `bytes_max` bytes after decompression.
    async fn read_body(
        mut response: reqwest::Response,
        path: &str,
        bytes_max: usize,
    ) -> Result<Vec<u8>, FetchError> {
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(FetchError::NotFound(path.to_string()));
        }
        if status.is_redirection() {
            return Err(FetchError::Invalid(format!("{path}: redirect {status}")));
        }
        if !status.is_success() {
            return Err(FetchError::Unavailable(format!("{path}: HTTP {status}")));
        }
        let too_large = || FetchError::TooLarge {
            path: path.to_string(),
            bytes_max,
        };
        if response
            .content_length()
            .is_some_and(|length| length > bytes_max as u64)
        {
            return Err(too_large());
        }
        let mut body = Vec::new();
        // Each chunk is at least one byte, so this loop ends within
        // `bytes_max + 1` iterations.
        for _ in 0..=bytes_max {
            let chunk = response
                .chunk()
                .await
                .map_err(|error| FetchError::Unavailable(format!("{path}: {error}")))?;
            let Some(chunk) = chunk else { return Ok(body) };
            if body.len() + chunk.len() > bytes_max {
                return Err(too_large());
            }
            body.extend_from_slice(&chunk);
        }
        Err(too_large())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn memory_and_directory_fetchers_enforce_limits() {
        let memory = MemoryFetcher::new();
        memory.insert("tile/0/000", vec![1, 2, 3]);
        assert_eq!(memory.fetch("tile/0/000", 3).await, Ok(vec![1, 2, 3]));
        assert!(matches!(
            memory.fetch("tile/0/000", 2).await,
            Err(FetchError::TooLarge { .. })
        ));
        assert!(matches!(
            memory.fetch("checkpoint", 9).await,
            Err(FetchError::NotFound(_))
        ));

        let root = std::env::temp_dir().join(format!("arbor-tiles-{}", std::process::id()));
        std::fs::create_dir_all(root.join("tile/0")).unwrap();
        std::fs::write(root.join("tile/0/000"), [7u8; 10]).unwrap();
        let directory = DirectoryFetcher::new(&root);
        assert_eq!(directory.fetch("tile/0/000", 10).await.unwrap().len(), 10);
        assert!(matches!(
            directory.fetch("tile/0/000", 9).await,
            Err(FetchError::TooLarge { .. })
        ));
        assert!(matches!(
            directory.fetch("tile/0/001", 9).await,
            Err(FetchError::NotFound(_))
        ));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    #[should_panic]
    fn paths_may_not_escape_the_prefix() {
        MemoryFetcher::new().insert("tile/../../etc/passwd", vec![]);
    }
}
