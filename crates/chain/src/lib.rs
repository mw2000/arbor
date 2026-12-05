//! Chains of append proofs: the throughput path for signed policy batches.
//!
//! One proof covers at most `max_trace_length` cycles, about 35 entries under
//! a full P-256 policy at 2^24. A larger batch is split into chunks whose
//! public statements link: chunk k+1's `root_old`, `tree_size_old`, and
//! `state_before` are chunk k's `root_new`, `tree_size_new`, and
//! `state_after`. Chunks are independent once planned, so they prove in
//! parallel, and an auditor checks the whole sequence with one call.
//!
//! - [`plan_chunks`] (operator): splits a batch into witnesses, computing
//!   each chunk's frontier, policy state, and salts natively.
//! - [`prove_chunks`] (operator): proves witnesses on a bounded pool of threads.
//! - [`check_links`] (auditor, no Jolt): checks that statements form one chain
//!   from a trusted head under the expected policy.
//! - [`verify_chain`] (auditor): [`check_links`], then every proof.

mod links;
mod plan;
mod prove;

pub use links::{
    check_links, policy_changes, verify_chain, ChainError, ChainErrorKind, ChainHead, ChainRules,
    PolicyChange, PolicyRequirement,
};
pub use plan::{plan_chunks, ChunkPlan, PlanError, PolicyCarry};
pub use prove::{prove_chunks, ProveError, ProveFn};

/// Most proofs one chain check accepts. Bounds auditor work on untrusted input.
pub const CHAIN_PROOFS_MAX: usize = 1 << 16;
/// Most chunks proved at the same time; each one holds a full prover in memory.
pub const PROVE_CONCURRENCY_MAX: usize = 64;
