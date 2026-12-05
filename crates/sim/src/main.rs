//! `arbor-sim --seed N` replays one seed verbosely; `arbor-sim --seeds K [--start S]` sweeps
//! seeds S..S+K and exits non-zero listing every failing seed.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::process::ExitCode;

/// Most seeds one sweep runs.
const SEEDS_MAX: u64 = 1_000_000;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| -> Option<u64> {
        let position = args.iter().position(|arg| arg == name)?;
        let value = args.get(position + 1).unwrap_or_else(|| usage());
        Some(value.parse().unwrap_or_else(|_| usage()))
    };
    if let Some(seed) = flag("--seed") {
        println!("{}", arbor_sim::run(seed));
        return ExitCode::SUCCESS;
    }
    let seeds = flag("--seeds").unwrap_or(100);
    let start = flag("--start").unwrap_or(0);
    if seeds == 0 || seeds > SEEDS_MAX {
        usage();
    }
    // Panics print their message (which names the seed) through the default hook.
    let mut failed = Vec::new();
    for seed in start..start + seeds {
        match catch_unwind(AssertUnwindSafe(|| arbor_sim::run(seed))) {
            Ok(summary) if seed % 50 == 0 || std::env::var_os("ARBOR_SIM_VERBOSE").is_some() => {
                println!("{summary}")
            }
            Ok(_) => {}
            Err(_) => failed.push(seed),
        }
    }
    if failed.is_empty() {
        println!("all {seeds} seeds from {start} passed");
        return ExitCode::SUCCESS;
    }
    eprintln!("{} of {seeds} seeds failed: {failed:?}", failed.len());
    eprintln!(
        "replay one with: cargo run -p arbor-sim -- --seed {}",
        failed[0]
    );
    ExitCode::FAILURE
}

fn usage() -> ! {
    eprintln!("usage: arbor-sim --seed N | --seeds K [--start S]");
    std::process::exit(2)
}
