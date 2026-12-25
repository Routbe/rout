//! dst-sim CLI.
//!
//! Usage:
//!   dst-sim [--seed-start <u64>] [--runs <u64>] [--mutant <name>]
//!   dst-sim --seed <u64> [--mutant <name>]
//!
//! Exit 0: every run satisfied every invariant; prints one summary
//! line including the aggregate digest. Exit 1: a run failed; prints
//! the failing seed and step so the run replays exactly. Exit 2:
//! usage error. No clock, no RNG and no environment input beyond the
//! arguments: same arguments, same output, on any machine.

#![forbid(unsafe_code)]

use dst_sim::{hex, run_many, run_seed, Mutant, STEPS_PER_RUN};
use std::process::ExitCode;

fn parse_u64(value: &str) -> Option<u64> {
    if let Some(hex_part) = value.strip_prefix("0x") {
        u64::from_str_radix(hex_part, 16).ok()
    } else {
        value.parse::<u64>().ok()
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut seed_start: u64 = 0;
    let mut runs: u64 = 10_000;
    let mut single_seed: Option<u64> = None;
    let mut mutant: Option<Mutant> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let value = args.get(i + 1).map(String::as_str);
        match flag {
            "--seed-start" => match value.and_then(parse_u64) {
                Some(v) => seed_start = v,
                None => return usage("--seed-start needs a u64 value"),
            },
            "--runs" => match value.and_then(parse_u64) {
                Some(v) if v > 0 => runs = v,
                _ => return usage("--runs needs a positive u64 value"),
            },
            "--seed" => match value.and_then(parse_u64) {
                Some(v) => single_seed = Some(v),
                None => return usage("--seed needs a u64 value"),
            },
            "--mutant" => match value.and_then(Mutant::parse) {
                Some(m) => mutant = Some(m),
                None => return usage(
                    "--mutant must be admit-during-drain, totp-bypass-lockout or ack-before-apply",
                ),
            },
            "--help" | "-h" => {
                println!(
                    "usage: dst-sim [--seed-start <u64>] [--runs <u64>] [--mutant <name>]\n       dst-sim --seed <u64> [--mutant <name>]"
                );
                return ExitCode::SUCCESS;
            }
            other => return usage(&format!("unknown argument {other}")),
        }
        i += 2;
    }

    if let Some(seed) = single_seed {
        return match run_seed(seed, mutant) {
            Ok(report) => {
                println!(
                    "dst-sim seed={} steps={} digest={} outbox_appended={} outbox_acked={} crashes={} partitions={} result=ok",
                    report.seed,
                    report.steps,
                    hex(&report.digest),
                    report.outbox_appended,
                    report.outbox_acked,
                    report.crashes,
                    report.partitions
                );
                ExitCode::SUCCESS
            }
            Err(failure) => {
                eprintln!("{failure}");
                ExitCode::FAILURE
            }
        };
    }

    match run_many(seed_start, runs, mutant) {
        Ok((digest, total_appended)) => {
            println!(
                "dst-sim seed_start={} runs={} steps_per_run={} aggregate_digest={} outbox_appended_total={} result=ok",
                seed_start,
                runs,
                STEPS_PER_RUN,
                hex(&digest),
                total_appended
            );
            ExitCode::SUCCESS
        }
        Err(failure) => {
            eprintln!("{failure}");
            ExitCode::FAILURE
        }
    }
}

fn usage(message: &str) -> ExitCode {
    eprintln!("dst-sim: {message}");
    eprintln!("usage: dst-sim [--seed-start <u64>] [--runs <u64>] [--mutant <name>]");
    ExitCode::from(2)
}
