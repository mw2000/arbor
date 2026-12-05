//! The prover protocol over mTLS: a witness reaches a worker only from a client whose
//! certificate chains to the worker's CA (and names an allowed client, when listed), and the
//! client checks the worker's certificate against the worker's address.
//!
//! Each test names the wrong setup it is built to catch. Stub provers return the statement
//! the guest computes natively, with fake proof bytes, so no Jolt proving runs.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use arbor_core::{AppendProof, AppendWitness, CommittedEntry, EntriesNew, PolicyWitness};
use arbor_policy::{EntryBuilder, OriginId, Policy, State, TimeRule};
use arbor_prover::worker::{self, ProveFn, WorkerTls};
use arbor_prover::{RemoteProver, RemoteProverConfig};
use arbor_server::node::Prover;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

fn witness() -> AppendWitness {
    let policy = Policy {
        time: Some(TimeRule { strict: true }),
        ..Policy::new("example.com/mtls")
    };
    AppendWitness {
        frontier_old: vec![],
        tree_size_old: 0,
        entries_new: EntriesNew::Committed(vec![CommittedEntry {
            nonce: [7; 32],
            entry: EntryBuilder::new(OriginId::of("example.com/mtls"), 0, 7)
                .build(&[0; 32], |_| [0; 64]),
        }]),
        policy: Some(PolicyWitness {
            policy_bytes: policy.encode(),
            state_before: State::default().encode(),
            salt_before: [0; 32],
            salt_after: [9; 32],
            window_not_before: 0,
            window_not_after: 200,
        }),
    }
}

fn honest(witness: &AppendWitness) -> Result<AppendProof, String> {
    let statement = guest::append_checked(witness).map_err(|e| format!("{e:?}"))?;
    Ok(AppendProof::new(statement, vec![0xAB]))
}

/// A CA in its own directory, issuing certificates as PEM files.
struct Ca {
    dir: PathBuf,
    cert: rcgen::Certificate,
    key: KeyPair,
}

impl Ca {
    fn new(name: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "arbor-prover-mtls-{}-{}-{name}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        std::fs::write(dir.join("ca.pem"), cert.pem()).unwrap();
        Self { dir, cert, key }
    }

    fn ca(&self) -> PathBuf {
        self.dir.join("ca.pem")
    }

    /// Issues a certificate for `san` (an IP or DNS name); returns (cert, key) paths.
    fn issue(&self, file: &str, san: &str) -> (PathBuf, PathBuf) {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec![san.to_string()])
            .unwrap()
            .signed_by(&key, &self.cert, &self.key)
            .unwrap();
        let (cert_path, key_path) = (
            self.dir.join(format!("{file}.pem")),
            self.dir.join(format!("{file}.key")),
        );
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        (cert_path, key_path)
    }
}

/// Starts a TLS worker for `ca`'s clients; returns its address and how many proofs it ran.
fn spawn_tls(ca: &Ca, client_names: &[&str]) -> (String, Arc<AtomicUsize>) {
    let (cert, key) = ca.issue("worker", "127.0.0.1");
    let config = arbor_auth::tls::prover_server_config(&cert, &key, &ca.ca()).unwrap();
    let tls = Arc::new(WorkerTls {
        config,
        client_names: client_names.iter().map(|n| n.to_string()).collect(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let prove: Arc<ProveFn> = Arc::new(move |w: &AppendWitness| {
        counted.fetch_add(1, Ordering::SeqCst);
        honest(w)
    });
    std::thread::spawn(move || worker::serve(listener, prove, Some(tls)));
    (address, calls)
}

fn client(ca: &Path, cert: &Path, key: &Path) -> Arc<rustls::ClientConfig> {
    arbor_auth::tls::prover_client_config(ca, cert, key).unwrap()
}

fn config() -> RemoteProverConfig {
    RemoteProverConfig {
        lease_ms: 2_000,
        attempts_max: 2,
        connect_timeout_ms: 500,
        idle_wait_ms: 50,
    }
}

/// Catches: the TLS path breaking the request framing, or the client checking the wrong name.
#[test]
fn the_service_certificate_gets_a_proof() {
    let ca = Ca::new("good");
    let (worker, calls) = spawn_tls(&ca, &["arbor-service"]);
    let (cert, key) = ca.issue("service", "arbor-service");
    let tls = client(&ca.ca(), &cert, &key);
    let prover = RemoteProver::new(&[worker], config(), None, Some(tls)).unwrap();
    let witness = witness();
    let proof = prover.prove(&witness).unwrap();
    assert_eq!(proof.statement, honest(&witness).unwrap().statement);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// Catches: a worker that does not require a client certificate, or trusts any CA.
#[test]
fn a_client_from_another_ca_never_reaches_the_prover() {
    let ca = Ca::new("worker-ca");
    let (worker, calls) = spawn_tls(&ca, &[]);
    let other = Ca::new("other-ca");
    let (cert, key) = other.issue("intruder", "arbor-service");
    // It trusts the worker's CA, so only the worker's check can refuse it.
    let tls = client(&ca.ca(), &cert, &key);
    let prover = RemoteProver::new(&[worker], config(), None, Some(tls)).unwrap();
    assert!(prover.prove(&witness()).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// Catches: a worker that accepts any certificate from a shared CA despite `client_names`.
#[test]
fn a_certificate_of_the_wrong_name_is_refused() {
    let ca = Ca::new("shared");
    let (worker, calls) = spawn_tls(&ca, &["arbor-service"]);
    let (cert, key) = ca.issue("explorer", "arbor-explorer");
    let tls = client(&ca.ca(), &cert, &key);
    let prover = RemoteProver::new(&[worker], config(), None, Some(tls)).unwrap();
    assert!(prover.prove(&witness()).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// Catches: a TLS worker that also answers plaintext requests.
#[test]
fn a_plaintext_client_is_refused() {
    let ca = Ca::new("plain");
    let (worker, calls) = spawn_tls(&ca, &[]);
    let prover = RemoteProver::new(&[worker], config(), None, None).unwrap();
    assert!(prover.prove(&witness()).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// Catches: a client that skips checking the worker's certificate (a worker impersonator
/// would then receive the witness).
#[test]
fn the_client_refuses_a_worker_from_another_ca() {
    let worker_ca = Ca::new("impostor-ca");
    let (worker, calls) = spawn_tls(&worker_ca, &[]);
    let service_ca = Ca::new("service-ca");
    let (cert, key) = worker_ca.issue("service", "arbor-service");
    // Presents a certificate the worker accepts, but trusts only service_ca for workers.
    let tls = client(&service_ca.ca(), &cert, &key);
    let prover = RemoteProver::new(&[worker], config(), None, Some(tls)).unwrap();
    assert!(prover.prove(&witness()).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
