//! Distributed proving for Arbor.
//!
//! A proof of a full 2^24-cycle chunk takes about two minutes and 4.5 GB on 8 cores, and one
//! prover already uses every core of its machine. Throughput therefore scales by adding
//! machines. This crate provides both ends:
//!
//! - [`worker::serve`]: a stateless prover worker. It accepts one witness at a time over HTTP,
//!   proves it, and returns the proof. It holds no state between requests, so a worker can be
//!   killed, restarted, or added at any time. The `arbor-prover` binary runs it with the Jolt
//!   prover.
//! - [`RemoteProver`]: an `arbor_server::node::Prover` that leases each witness to one worker
//!   of a pool, with a deadline. A worker that misses its deadline, drops the connection,
//!   answers with an error, or returns a proof of the wrong statement loses the lease, and the
//!   witness is leased to another worker. Each `prove` call returns exactly one proof whose
//!   statement equals the one the native guest computes for the witness, or an error.
//!
//! What this crate does not do: run several jobs at once or remember jobs across calls. The
//! node leases jobs from its store and runs one `prove` loop per pool slot, so a chunk is
//! re-leased after a node crash and a late proof of an already-completed job is discarded
//! there. Both answers to one job are the same statement (the job's roots, sizes, and policy
//! commitments are fixed when it is created), so no chunk is proven twice into the chain.
//!
//! The wire format is HTTP/1.1 with `Connection: close` and postcard bodies, implemented in
//! [`wire`] with no HTTP dependency so that every length is bounded before allocation.

pub mod metrics;
pub mod remote;
pub mod wire;
pub mod worker;

pub use remote::{RemoteProver, RemoteProverConfig};

/// Largest request or response body: a witness (the guest's 1 MiB private input) or a proof
/// (about 100 KiB), with headroom.
pub const BODY_BYTES_MAX: usize = 4 << 20;
/// Largest request or response head (request line, status line, and headers).
pub const HEAD_BYTES_MAX: usize = 8 << 10;
/// Most workers in one pool.
pub const WORKERS_MAX: usize = 256;
