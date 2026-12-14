//! Assurance Graph fixture tests: the valid fixture verifies with
//! its (public, test-only) key trusted; every tamper variant fails.
//! The trusted key below is the fixture test key from
//! `examples/make_test_fixture.rs` — never a production key.

#![cfg(feature = "full")]

use rout_verify::graph::verify_graph;
use rout_verify::Status;
use serde_json::Value;

fn load(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).expect("fixture readable");
    serde_json::from_str(&text).expect("fixture is JSON")
}

fn fixture_key(document: &Value) -> String {
    document["attestations"][0]["public_key_ed25519_hex"]
        .as_str()
        .expect("fixture carries its test key")
        .to_string()
}

#[test]
fn valid_fixture_verifies_with_trusted_key() {
    let document = load("valid-graph.json");
    let key = fixture_key(&document);
    let checks = verify_graph(&document, &[key], false);
    assert!(
        checks.iter().all(|c| c.status == Status::Pass),
        "expected all pass: {checks:?}"
    );
}

#[test]
fn valid_fixture_fails_closed_without_trust() {
    let document = load("valid-graph.json");
    let checks = verify_graph(&document, &[], false);
    assert!(checks.iter().any(|c| c.status == Status::Fail));
    // Explicit --allow-untrusted downgrades to a warning, not a pass.
    let checks = verify_graph(&document, &[], true);
    assert!(checks.iter().all(|c| c.status != Status::Fail));
    assert!(checks.iter().any(|c| c.status == Status::Warn));
}

#[test]
fn tampered_digest_breaks_attestation() {
    let mut document = load("valid-graph.json");
    let key = fixture_key(&document);
    document["nodes"][1]["digest_sha256"] = Value::String("0".repeat(64));
    let checks = verify_graph(&document, &[key], false);
    assert!(
        checks.iter().any(|c| c.status == Status::Fail),
        "{checks:?}"
    );
}

#[test]
fn cycle_and_unknown_endpoint_fail() {
    let mut document = load("valid-graph.json");
    let key = fixture_key(&document);
    document["edges"] = serde_json::json!([
        { "from": "rout-be-release", "to": "source-tree", "relation": "built-from" },
        { "from": "source-tree", "to": "rout-be-release", "relation": "built-from" }
    ]);
    let checks = verify_graph(&document, std::slice::from_ref(&key), false);
    assert!(checks
        .iter()
        .any(|c| c.id == "graph:edges" && c.status == Status::Fail));

    document["edges"] = serde_json::json!([
        { "from": "rout-be-release", "to": "ghost", "relation": "built-from" }
    ]);
    let checks = verify_graph(&document, &[key], false);
    assert!(checks
        .iter()
        .any(|c| c.id == "graph:edges" && c.status == Status::Fail));
}

#[test]
fn unbound_material_and_duplicate_node_fail() {
    let mut document = load("valid-graph.json");
    let key = fixture_key(&document);
    document["provenance"]["materials"][0]["digest_sha256"] = Value::String("f".repeat(64));
    let checks = verify_graph(&document, std::slice::from_ref(&key), false);
    assert!(
        checks
            .iter()
            .any(|c| c.id == "graph:provenance" && c.status == Status::Fail),
        "{checks:?}"
    );

    let mut document = load("valid-graph.json");
    let duplicate = document["nodes"][0].clone();
    document["nodes"].as_array_mut().unwrap().push(duplicate);
    let checks = verify_graph(&document, &[key], false);
    assert!(checks
        .iter()
        .any(|c| c.id == "graph:nodes" && c.status == Status::Fail));
}
