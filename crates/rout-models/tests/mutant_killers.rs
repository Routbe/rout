//! Boundary-exact tests that kill cargo-mutants survivors in the
//! exhaustive explorer and pin the four protocol models' reports.
//! Also runs under Miri.

use rout_models::{all_reports, explore, Model, Report};

/// A 0 -> 1 -> 2 chain with a self-loop at 2 and a back edge 2 -> 0.
struct Chain;

impl Model for Chain {
    type State = u8;

    fn init(&self) -> u8 {
        0
    }

    fn successors(&self, state: &u8, out: &mut Vec<u8>) {
        match state {
            0 => out.push(1),
            1 => out.push(2),
            _ => {
                out.push(2);
                out.push(0);
            }
        }
    }

    fn violation(&self, _state: &u8) -> Option<&'static str> {
        None
    }
}

/// Diamond 0 -> {1, 2} -> 3, violation only at 3 (BFS depth 2).
struct Diamond;

impl Model for Diamond {
    type State = u8;

    fn init(&self) -> u8 {
        0
    }

    fn successors(&self, state: &u8, out: &mut Vec<u8>) {
        match state {
            0 => {
                out.push(1);
                out.push(2);
            }
            1 | 2 => out.push(3),
            _ => {}
        }
    }

    fn violation(&self, state: &u8) -> Option<&'static str> {
        if *state == 3 {
            Some("reached-3")
        } else {
            None
        }
    }
}

/// Violation in the initial state itself.
struct BornBad;

impl Model for BornBad {
    type State = u8;

    fn init(&self) -> u8 {
        7
    }

    fn successors(&self, _state: &u8, _out: &mut Vec<u8>) {}

    fn violation(&self, _state: &u8) -> Option<&'static str> {
        Some("born-bad")
    }
}

#[test]
fn explorer_counts_are_exact() {
    assert_eq!(
        explore(&Chain),
        Report {
            states: 3,
            transitions: 4,
            max_depth: 2,
            violation: None,
        }
    );
    assert_eq!(
        explore(&Diamond),
        Report {
            states: 4,
            transitions: 4,
            max_depth: 2,
            violation: Some(("reached-3", 2)),
        }
    );
    assert_eq!(
        explore(&BornBad),
        Report {
            states: 1,
            transitions: 0,
            max_depth: 0,
            violation: Some(("born-bad", 0)),
        }
    );
    // Exploration is deterministic: same model, byte-identical report.
    assert_eq!(explore(&Chain), explore(&Chain));
    assert_eq!(explore(&Diamond), explore(&Diamond));
}

#[test]
fn protocol_models_are_named_ordered_and_clean() {
    let reports = all_reports();
    let names: Vec<&str> = reports.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names,
        vec![
            "cutover-abort",
            "envoy-rollback",
            "openbao-lease-fencing",
            "shamir-recovery"
        ]
    );
    for (name, report) in &reports {
        assert_eq!(report.violation, None, "{name}");
        assert!(report.states > 50, "{name}: {} states", report.states);
        assert!(
            report.transitions > report.states,
            "{name}: {} transitions vs {} states",
            report.transitions,
            report.states
        );
        assert!(report.max_depth >= 5, "{name}: depth {}", report.max_depth);
        // Exact figures are printed for the CI log so a future
        // state-space change is a visible diff, never silent drift.
        println!(
            "MODEL {name}: states={} transitions={} max_depth={}",
            report.states, report.transitions, report.max_depth
        );
    }
    // The four models are distinct state spaces, not copies.
    for i in 0..reports.len() {
        for j in i + 1..reports.len() {
            assert_ne!(
                reports[i].1, reports[j].1,
                "{} vs {}",
                reports[i].0, reports[j].0
            );
        }
    }
    // Deterministic across runs.
    assert_eq!(all_reports(), reports);
}

#[test]
fn mutant_model_reports_are_printed_and_caught() {
    use rout_models::{
        Cutover, CutoverMutant, Envoy, EnvoyMutant, Lease, LeaseMutant, Shamir, ShamirMutant,
    };
    let mutants: Vec<(&str, Report)> = vec![
        ("cutover/dual-writer", explore(&Cutover(CutoverMutant::DualWriter))),
        (
            "cutover/abort-after-ponr",
            explore(&Cutover(CutoverMutant::AbortAfterPonr)),
        ),
        (
            "cutover/ignore-drift",
            explore(&Cutover(CutoverMutant::IgnoreDrift)),
        ),
        (
            "envoy/activate-unhealthy",
            explore(&Envoy(EnvoyMutant::ActivateUnhealthy)),
        ),
        (
            "envoy/rollback-unproven",
            explore(&Envoy(EnvoyMutant::RollbackToUnproven)),
        ),
        ("envoy/serve-partial", explore(&Envoy(EnvoyMutant::ServePartial))),
        ("lease/no-fencing", explore(&Lease(LeaseMutant::NoFencing))),
        ("shamir/one-share", explore(&Shamir(ShamirMutant::OneShare))),
        ("shamir/use-corrupt", explore(&Shamir(ShamirMutant::UseCorrupt))),
        (
            "shamir/residue-on-crash",
            explore(&Shamir(ShamirMutant::ResidueOnCrash)),
        ),
    ];
    for (name, report) in &mutants {
        assert!(report.violation.is_some(), "mutant {name} NOT caught");
        println!(
            "MUTANTMODEL {name}: states={} transitions={} max_depth={} violation={:?}",
            report.states, report.transitions, report.max_depth, report.violation
        );
    }
}

#[test]
fn protocol_model_reports_are_exact() {
    // Pinned from CI run 53023673729 annotations. Any successor /
    // invariant mutation that changes the reachable state space
    // breaks one of these exact figures.
    let expected: Vec<(&str, Report)> = vec![
        (
            "cutover-abort",
            Report {
                states: 444,
                transitions: 1684,
                max_depth: 10,
                violation: None,
            },
        ),
        (
            "envoy-rollback",
            Report {
                states: 228,
                transitions: 832,
                max_depth: 10,
                violation: None,
            },
        ),
        (
            "openbao-lease-fencing",
            Report {
                states: 3096,
                transitions: 16284,
                max_depth: 12,
                violation: None,
            },
        ),
        (
            "shamir-recovery",
            Report {
                states: 1424,
                transitions: 12776,
                max_depth: 10,
                violation: None,
            },
        ),
    ];
    assert_eq!(all_reports(), expected);
}

#[test]
fn mutant_model_reports_are_exact() {
    use rout_models::{Cutover, CutoverMutant, Envoy, EnvoyMutant};
    assert_eq!(
        explore(&Cutover(CutoverMutant::DualWriter)),
        Report {
            states: 444,
            transitions: 1684,
            max_depth: 10,
            violation: Some(("two writers with different epochs", 4)),
        }
    );
    assert_eq!(
        explore(&Cutover(CutoverMutant::AbortAfterPonr)),
        Report {
            states: 468,
            transitions: 1773,
            max_depth: 10,
            violation: Some(("rollback after point of no return", 6)),
        }
    );
    assert_eq!(
        explore(&Cutover(CutoverMutant::IgnoreDrift)),
        Report {
            states: 684,
            transitions: 2586,
            max_depth: 10,
            violation: Some(("promoted despite verify drift", 4)),
        }
    );
    assert_eq!(
        explore(&Envoy(EnvoyMutant::ActivateUnhealthy)),
        Report {
            states: 792,
            transitions: 2988,
            max_depth: 15,
            violation: Some(("served a health-bad/unproven version", 4)),
        }
    );
    assert_eq!(
        explore(&Envoy(EnvoyMutant::RollbackToUnproven)),
        Report {
            states: 660,
            transitions: 2557,
            max_depth: 12,
            violation: Some(("served a health-bad/unproven version", 1)),
        }
    );
    assert_eq!(
        explore(&Envoy(EnvoyMutant::ServePartial)),
        Report {
            states: 792,
            transitions: 2988,
            max_depth: 13,
            violation: Some(("served a partially-applied config", 2)),
        }
    );
}

#[test]
fn lease_shamir_mutant_reports_are_exact() {
    use rout_models::{Lease, LeaseMutant, Shamir, ShamirMutant};
    // Pinned from CI run 53026308821 annotations.
    assert_eq!(
        explore(&Lease(LeaseMutant::NoFencing)),
        Report {
            states: 4140,
            transitions: 21444,
            max_depth: 15,
            violation: Some(("stale-epoch write accepted by resource", 4)),
        }
    );
    assert_eq!(
        explore(&Shamir(ShamirMutant::OneShare)),
        Report {
            states: 2160,
            transitions: 19840,
            max_depth: 10,
            violation: Some(("reconstructed from fewer than 2 valid shares", 2)),
        }
    );
    assert_eq!(
        explore(&Shamir(ShamirMutant::UseCorrupt)),
        Report {
            states: 3584,
            transitions: 31872,
            max_depth: 14,
            violation: Some(("reconstructed from fewer than 2 valid shares", 3)),
        }
    );
    assert_eq!(
        explore(&Shamir(ShamirMutant::ResidueOnCrash)),
        Report {
            states: 2352,
            transitions: 21160,
            max_depth: 12,
            violation: Some(("plaintext residue reachable after crash", 4)),
        }
    );
}
