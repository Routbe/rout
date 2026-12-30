//! Corpus runner: prints per-suite PASS/FAIL and every failure.
//! Exit 0 iff the failure set equals the pinned KNOWN_FAILURES exactly
//! (or, with --strict, iff there are zero failures).

use std::collections::BTreeSet;
use std::process::ExitCode;

fn main() -> ExitCode {
    let strict = std::env::args().any(|a| a == "--strict");
    let cases = rout_redteam_tier_s::corpus::run_all();
    let mut suites: Vec<&str> = Vec::new();
    for c in &cases {
        if !suites.contains(&c.suite) {
            suites.push(c.suite);
        }
    }
    let mut total_pass = 0usize;
    for suite in &suites {
        let in_suite: Vec<_> = cases.iter().filter(|c| c.suite == *suite).collect();
        let pass = in_suite.iter().filter(|c| c.ok).count();
        total_pass += pass;
        println!("{suite}: PASS {pass}/{}", in_suite.len());
    }
    println!("TOTAL: PASS {total_pass}/{}", cases.len());
    let failures: BTreeSet<&str> = cases
        .iter()
        .filter(|c| !c.ok)
        .map(|c| c.id.as_str())
        .collect();
    for c in cases.iter().filter(|c| !c.ok) {
        println!("FAIL {} — {}", c.id, c.detail);
    }
    if strict {
        return if failures.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    let pinned: BTreeSet<&str> = rout_redteam_tier_s::KNOWN_FAILURES.iter().copied().collect();
    if failures == pinned {
        println!("GATE: failure set == pinned known failures ({}).", pinned.len());
        ExitCode::SUCCESS
    } else {
        for f in failures.difference(&pinned) {
            println!("GATE: NEW failure not pinned: {f}");
        }
        for f in pinned.difference(&failures) {
            println!("GATE: STALE pin (now passing, remove pin): {f}");
        }
        ExitCode::FAILURE
    }
}
