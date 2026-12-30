//! Gate: corpus size, unique ids, and failure set == pinned set.

use std::collections::BTreeSet;

#[test]
fn corpus_gate() {
    let cases = rout_redteam_tier_s::corpus::run_all();
    assert!(
        cases.len() >= 350,
        "corpus must hold >=350 payloads, has {}",
        cases.len()
    );
    let ids: BTreeSet<&str> = cases.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids.len(), cases.len(), "case ids must be unique");
    let failures: BTreeSet<&str> = cases
        .iter()
        .filter(|c| !c.ok)
        .map(|c| c.id.as_str())
        .collect();
    let pinned: BTreeSet<&str> = rout_redteam_tier_s::KNOWN_FAILURES.iter().copied().collect();
    assert_eq!(
        failures, pinned,
        "failure set must equal pinned known failures exactly; \
         new failures and stale pins both break the gate"
    );
}
