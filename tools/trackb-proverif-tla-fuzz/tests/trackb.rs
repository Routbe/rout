//! Track B tests: randomized fuzz invariants at scale (in-process),
//! determinism, distinctness, mutant shape, TLA emission.
//! Attribution: ROUT / Delplanche.
use std::collections::HashSet;
use trackb::{mutant_traces, ndjson_to_tla, trace_fingerprint, trace_fuzz};

#[test]
fn fuzz_500_seeds_invariants_and_liveness() {
    let mut fingerprints = HashSet::new();
    let (mut events, mut rejects) = (0usize, 0usize);
    for i in 0..500u64 {
        let (store, stats) = trace_fuzz(1_000_000 + i);
        assert_eq!((stats.final_epoch, stats.final_tier), (4, 2), "seed {i}");
        assert_eq!(stats.accepts, 4, "seed {i}: exactly the 4 scheduled accepts");
        assert!(stats.rejects >= 8, "seed {i}: too few rejects {}", stats.rejects);
        assert!(stats.events >= 30, "seed {i}: trace too short {}", stats.events);
        assert_eq!(store.accepted_epoch, 4);
        assert!(store.shares_max <= 1);
        events += stats.events;
        rejects += stats.rejects;
        fingerprints.insert(trace_fingerprint(&store.trace_ndjson()));
    }
    // Randomized means randomized: near-all traces distinct.
    assert!(fingerprints.len() >= 495, "only {} distinct traces", fingerprints.len());
    assert!(events >= 15_000, "events {events}");
    assert!(rejects >= 4_000, "rejects {rejects}");
}

#[test]
fn fuzz_deterministic_per_seed() {
    let (a, sa) = trace_fuzz(42);
    let (b, sb) = trace_fuzz(42);
    assert_eq!(a.trace_ndjson(), b.trace_ndjson());
    assert_eq!(sa, sb);
    let (c, _) = trace_fuzz(43);
    assert_ne!(a.trace_ndjson(), c.trace_ndjson());
}

#[test]
fn mutants_and_tla_emission() {
    let mutants = mutant_traces();
    assert_eq!(mutants.len(), 4);
    for (name, events) in &mutants {
        assert!(!events.is_empty(), "{name}");
        let ndjson: String = events.iter().map(|e| e.to_ndjson() + "\n").collect();
        let tla = ndjson_to_tla(&ndjson).unwrap();
        assert!(tla.contains("MODULE TraceData"), "{name}");
    }
    let (store, _) = trace_fuzz(7);
    let tla = ndjson_to_tla(&store.trace_ndjson()).unwrap();
    assert!(tla.contains("action |-> \"genesis\""));
    assert!(tla.contains("action |-> \"accept\""));
    assert!(ndjson_to_tla("{\"bogus\":1}\n").is_err());
}
