//! `RemoteProver`: leases each witness to one worker of a pool, with a deadline and retries.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arbor_core::{AppendProof, AppendWitness};
use arbor_server::node::Prover;
use tracing::{info, warn};

use crate::{metrics, wire, WORKERS_MAX};

/// Checks a returned proof beyond its statement, typically `Verifier::verify_append`.
pub type ProofCheck = dyn Fn(&AppendProof) -> Result<(), String> + Send + Sync;

#[derive(Clone, Copy, Debug)]
pub struct RemoteProverConfig {
    /// How long one worker may hold a lease before it is given to another worker.
    pub lease_ms: u64,
    /// Most leases per `prove` call, across all workers.
    pub attempts_max: u32,
    /// Longest wait to connect to a worker.
    pub connect_timeout_ms: u64,
    /// The pause before the next lease when every worker is leased or a lease failed, so a
    /// restarting worker gets about `attempts_max * idle_wait_ms` to come back.
    pub idle_wait_ms: u64,
}

impl Default for RemoteProverConfig {
    fn default() -> Self {
        Self {
            // A full 2^24 chunk proves in about 2 minutes on 8 cores; allow slow machines.
            lease_ms: 10 * 60 * 1000,
            attempts_max: 6,
            connect_timeout_ms: 2_000,
            // A worker process restarts (loads its Dory setup, preprocesses) in about 20 s;
            // the 5 pauses between 6 leases give it 50 s.
            idle_wait_ms: 10_000,
        }
    }
}

struct Worker {
    /// `host:port` as given, resolved on every lease: a Kubernetes worker pod gets a new IP
    /// when it restarts, and may not be in DNS yet when the service starts.
    address: String,
    /// The TLS server name: the host part of the address as given, so a worker certificate
    /// is checked against `arbor-prover-0.arbor-prover`, not the IP it resolved to.
    server_name: rustls::pki_types::ServerName<'static>,
    /// Held by one `prove` call while it waits on this worker.
    leased: AtomicBool,
}

/// A [`Prover`] backed by a pool of `arbor-prover` workers.
///
/// Each call leases the witness to an idle worker. A lease ends in one of:
/// - a proof whose statement equals the statement the guest computes natively for the witness,
///   and which passes the optional [`ProofCheck`]: the call returns it;
/// - 422 from the worker (the guest rejects the witness): the call fails without retrying,
///   since every worker would reject it;
/// - anything else (deadline passed, connection refused or dropped, 409 busy, 500, a proof of
///   another statement, a proof that fails the check): the worker loses the lease and the
///   witness goes to another worker, up to `attempts_max` leases.
///
/// Late answers from a worker whose lease ended are never read: the connection is dropped.
pub struct RemoteProver {
    workers: Vec<Worker>,
    next: AtomicUsize,
    config: RemoteProverConfig,
    check: Option<Arc<ProofCheck>>,
    tls: Option<Arc<rustls::ClientConfig>>,
}

impl RemoteProver {
    /// `workers` are `host:port` addresses, resolved on every lease. `tls` (from
    /// `arbor_auth::tls::prover_client_config`) sends each witness over mTLS; `None` sends it
    /// in plaintext, which exposes entries and nonces to the network.
    pub fn new(
        workers: &[String],
        config: RemoteProverConfig,
        check: Option<Arc<ProofCheck>>,
        tls: Option<Arc<rustls::ClientConfig>>,
    ) -> Result<Self, String> {
        if workers.is_empty() || workers.len() > WORKERS_MAX {
            return Err(format!(
                "need 1 to {WORKERS_MAX} workers, got {}",
                workers.len()
            ));
        }
        assert!(config.attempts_max > 0);
        assert!(config.lease_ms > 0);
        let mut pool = Vec::with_capacity(workers.len());
        for worker in workers {
            let host =
                host_of(worker).ok_or_else(|| format!("worker {worker} is not host:port"))?;
            let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
                .map_err(|e| format!("worker {worker}: {e}"))?;
            pool.push(Worker {
                address: worker.clone(),
                server_name,
                leased: AtomicBool::new(false),
            });
        }
        metrics::init_remote(workers);
        Ok(Self {
            workers: pool,
            next: AtomicUsize::new(0),
            config,
            check,
            tls,
        })
    }

    pub fn workers_count(&self) -> usize {
        self.workers.len()
    }

    /// Takes an idle worker, starting after the last one used. `None` when all are leased.
    fn lease(&self) -> Option<usize> {
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        (0..self.workers.len())
            .map(|offset| (start + offset) % self.workers.len())
            .find(|&index| {
                self.workers[index]
                    .leased
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            })
            .inspect(|&index| {
                let worker = &self.workers[index].address;
                metrics::REMOTE_LEASED.with_label_values(&[worker]).set(1);
            })
    }

    fn release(&self, index: usize) {
        let worker = &self.workers[index];
        metrics::REMOTE_LEASED
            .with_label_values(&[&worker.address])
            .set(0);
        let was_leased = worker.leased.swap(false, Ordering::AcqRel);
        assert!(was_leased);
    }

    /// One lease: send the witness, wait until the deadline, parse the answer.
    fn attempt(&self, index: usize, body: &[u8]) -> Result<AppendProof, Attempt> {
        let worker = &self.workers[index];
        let deadline = Instant::now() + Duration::from_millis(self.config.lease_ms);
        let connect = Duration::from_millis(self.config.connect_timeout_ms);
        let address = resolve(&worker.address).map_err(|e| Attempt::Retry("refused", e))?;
        let stream = TcpStream::connect_timeout(&address, connect)
            .map_err(|e| Attempt::Retry("refused", format!("connect: {e}")))?;
        let lease = Some(Duration::from_millis(self.config.lease_ms));
        // Bound the handshake and the send by the lease; reads are bounded by the deadline.
        stream
            .set_write_timeout(lease)
            .and_then(|()| stream.set_read_timeout(lease))
            .map_err(|e| Attempt::Retry("failed", e.to_string()))?;
        let socket = stream
            .try_clone()
            .map_err(|e| Attempt::Retry("failed", e.to_string()))?;
        let response = match &self.tls {
            None => exchange(stream, socket, deadline, body),
            Some(tls) => {
                let connection =
                    rustls::ClientConnection::new(Arc::clone(tls), worker.server_name.clone())
                        .map_err(|e| Attempt::Retry("failed", format!("TLS: {e}")))?;
                exchange(
                    rustls::StreamOwned::new(connection, stream),
                    socket,
                    deadline,
                    body,
                )
            }
        }?;
        let status = wire::status_of(&response).map_err(|e| Attempt::Retry("failed", e))?;
        let text = || String::from_utf8_lossy(&response.body).into_owned();
        match status {
            wire::STATUS_OK => postcard::from_bytes(&response.body)
                .map_err(|e| Attempt::Retry("invalid", format!("proof does not decode: {e}"))),
            wire::STATUS_REJECTED => Err(Attempt::Rejected(text())),
            wire::STATUS_BUSY => Err(Attempt::Retry("busy", format!("status 409: {}", text()))),
            other => Err(Attempt::Retry(
                "failed",
                format!("status {other}: {}", text()),
            )),
        }
    }
}

enum Attempt {
    /// The guest rejects the witness: deterministic, do not retry.
    Rejected(String),
    /// This worker failed; another may succeed. The first field is the lease outcome
    /// (one of [`crate::metrics::LEASE_OUTCOMES`]).
    Retry(&'static str, String),
}

/// Sends one request over `stream` and reads the response before `deadline`. `socket` is
/// the stream's TCP socket, for read timeouts.
fn exchange(
    mut stream: impl Read + Write,
    socket: TcpStream,
    deadline: Instant,
    body: &[u8],
) -> Result<wire::Message, Attempt> {
    // A send that times out is a TLS handshake or a worker that stopped reading.
    wire::write_request(&mut stream, "POST", "/prove", body)
        .map_err(|e| Attempt::Retry(timed_out(deadline), format!("send: {e}")))?;
    wire::read_message(&mut Deadline {
        stream,
        socket,
        deadline,
    })
    .map_err(|e| Attempt::Retry(timed_out(deadline), format!("receive: {e}")))
}

/// `timeout` once the lease deadline passed, else `failed` (a dropped connection).
fn timed_out(deadline: Instant) -> &'static str {
    if Instant::now() >= deadline {
        "timeout"
    } else {
        "failed"
    }
}

/// Counts one lease of `worker` that ended in `outcome`.
fn record(worker: &str, outcome: &'static str) {
    debug_assert!(metrics::LEASE_OUTCOMES.contains(&outcome));
    metrics::REMOTE_LEASES
        .with_label_values(&[worker, outcome])
        .inc();
}

/// The first address `host:port` resolves to now.
fn resolve(address: &str) -> Result<SocketAddr, String> {
    address
        .to_socket_addrs()
        .map_err(|e| format!("resolve: {e}"))?
        .next()
        .ok_or_else(|| "resolve: no address".to_string())
}

/// Takes `host` from `host:port` or `[v6]:port`.
fn host_of(address: &str) -> Option<&str> {
    let (host, port) = address.rsplit_once(':')?;
    port.parse::<u16>().ok()?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    (!host.is_empty()).then_some(host)
}

/// A stream whose reads fail once `deadline` passes.
struct Deadline<S> {
    stream: S,
    socket: TcpStream,
    deadline: Instant,
}

impl<S: Read> Read for Deadline<S> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "lease deadline passed",
            ));
        }
        self.socket.set_read_timeout(Some(remaining))?;
        self.stream.read(buffer)
    }
}

impl Prover for RemoteProver {
    fn prove(&self, witness: &AppendWitness) -> Result<AppendProof, String> {
        // The statement every honest worker must return. A rejection here saves a round trip.
        let expected = guest::append_checked(witness).map_err(|e| format!("witness: {e:?}"))?;
        let body = postcard::to_allocvec(witness).map_err(|e| format!("encode: {e}"))?;
        if body.len() > crate::BODY_BYTES_MAX {
            return Err(format!("witness of {} bytes is too large", body.len()));
        }
        let mut errors = Vec::with_capacity(self.config.attempts_max as usize);
        for attempt in 0..self.config.attempts_max {
            let Some(index) = self.lease() else {
                errors.push("every worker is leased".to_string());
                std::thread::sleep(Duration::from_millis(self.config.idle_wait_ms));
                continue;
            };
            let address = &self.workers[index].address;
            let started = Instant::now();
            let result = self.attempt(index, &body);
            let seconds = started.elapsed().as_secs_f64();
            self.release(index);
            metrics::REMOTE_LEASED_SECONDS
                .with_label_values(&[address])
                .inc_by(seconds);
            let (outcome, error) = match result {
                Ok(proof) if proof.statement != expected => {
                    ("invalid", "proof of a different statement".to_string())
                }
                Ok(proof) => match self.check.as_ref().map_or(Ok(()), |check| check(&proof)) {
                    Ok(()) => {
                        record(address, "proved");
                        metrics::REMOTE_PROOF_SECONDS
                            .with_label_values(&[address])
                            .observe(seconds);
                        info!(%address, attempt, seconds, "remote proof");
                        return Ok(proof);
                    }
                    Err(error) => ("invalid", format!("proof check failed: {error}")),
                },
                Err(Attempt::Rejected(reason)) => {
                    record(address, "rejected");
                    return Err(format!("worker {address} rejected the witness: {reason}"));
                }
                Err(Attempt::Retry(outcome, error)) => (outcome, error),
            };
            record(address, outcome);
            warn!(%address, attempt, %error, "lease failed; re-leasing");
            errors.push(format!("{address}: {error}"));
            // A refused connection fails in microseconds: without a pause, a restarting
            // worker (the only one, or every one) would burn all leases before it is back.
            if attempt + 1 < self.config.attempts_max {
                std::thread::sleep(Duration::from_millis(self.config.idle_wait_ms));
            }
        }
        assert_eq!(errors.len(), self.config.attempts_max as usize);
        Err(format!(
            "no proof after {} leases: {}",
            self.config.attempts_max,
            errors.join("; ")
        ))
    }
}
