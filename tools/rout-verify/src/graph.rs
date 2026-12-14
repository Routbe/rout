//! Assurance Graph + provenance verification, schema
//! `rout.assurance-graph/v1` (defined here and in
//! `docs/security/ROUT-VERIFY.md`; Track 4A's design was not yet
//! merged when this landed, so this schema is the standalone
//! contract and 4A can adopt or supersede it explicitly).
//!
//! A graph document binds a subject (the artifact being assured) to
//! evidence nodes by SHA-256 digest, dependency edges between nodes,
//! build provenance (builder + materials, SLSA-shaped), and Ed25519
//! attestations. Each attestation signs a domain-separated digest of
//! the canonical JSON of everything except the attestations
//! themselves, so tampering with any node, edge, digest or provenance
//! field invalidates every signature.
//!
//! Canonical JSON here is deliberately small: object keys sorted,
//! no whitespace, strings JSON-escaped, integers only (floats are
//! rejected — a digest must never depend on float formatting).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::{hex_decode, hex_encode, is_sha256_hex, sha256_hex, Check};

pub const SCHEMA: &str = "rout.assurance-graph/v1";
const DOMAIN: &[u8] = b"rout.assurance-graph/v1\n";

/// Canonical JSON encoding. Total: unsupported values are `Err`.
pub fn canonical_json(value: &Value) -> Result<String, String> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &Value, out: &mut String) -> Result<(), String> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                return Err(format!(
                    "non-integer number {n} not allowed in canonical JSON"
                ));
            }
        }
        Value::String(s) => {
            out.push_str(&serde_json::to_string(s).map_err(|e| e.to_string())?);
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).map_err(|e| e.to_string())?);
                out.push(':');
                write_canonical(&map[*key], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// The signed payload digest: SHA-256 over the domain separator plus
/// the canonical JSON of the document without `attestations`.
pub fn signed_digest(document: &Value) -> Result<String, String> {
    let object = document
        .as_object()
        .ok_or("graph document is not a JSON object")?;
    let mut unsigned = serde_json::Map::new();
    for (key, value) in object {
        if key != "attestations" {
            unsigned.insert(key.clone(), value.clone());
        }
    }
    let canonical = canonical_json(&Value::Object(unsigned))?;
    let mut payload = DOMAIN.to_vec();
    payload.extend_from_slice(canonical.as_bytes());
    Ok(sha256_hex(&payload))
}

fn get_str<'a>(value: &'a Value, field: &str) -> Option<&'a str> {
    value.get(field).and_then(|v| v.as_str())
}

/// Verify a graph document. `trusted_keys_hex` is the allowlist of
/// Ed25519 public keys (hex). When empty and `allow_untrusted` is
/// false, verification fails closed: a valid signature from an
/// unknown key proves integrity, not authority.
pub fn verify_graph(
    document: &Value,
    trusted_keys_hex: &[String],
    allow_untrusted: bool,
) -> Vec<Check> {
    let mut checks = Vec::new();
    let fail = |checks: &mut Vec<Check>, id: &str, detail: String| {
        checks.push(Check::fail(format!("graph:{id}"), detail));
    };

    // Schema identity: exact match, no version guessing.
    match get_str(document, "schema") {
        Some(SCHEMA) => checks.push(Check::pass("graph:schema", SCHEMA)),
        other => {
            fail(
                &mut checks,
                "schema",
                format!("expected {SCHEMA:?}, got {other:?}"),
            );
            return checks;
        }
    }

    // Nodes: unique ids, valid digests, known kinds stay open-ended
    // (kind is a label; the digest is the binding).
    let mut node_digests: BTreeMap<String, String> = BTreeMap::new();
    match document.get("nodes").and_then(|n| n.as_array()) {
        Some(nodes) if !nodes.is_empty() => {
            let mut problems = Vec::new();
            for node in nodes {
                let (Some(id), Some(kind), Some(digest)) = (
                    get_str(node, "id"),
                    get_str(node, "kind"),
                    get_str(node, "digest_sha256"),
                ) else {
                    problems.push("node missing id/kind/digest_sha256".to_string());
                    continue;
                };
                if id.is_empty() || kind.is_empty() {
                    problems.push(format!("node {id:?} has empty id/kind"));
                }
                if !is_sha256_hex(digest) {
                    problems.push(format!("node {id} digest is not lowercase sha256 hex"));
                }
                if node_digests
                    .insert(id.to_string(), digest.to_string())
                    .is_some()
                {
                    problems.push(format!("duplicate node id {id}"));
                }
            }
            if problems.is_empty() {
                checks.push(Check::pass(
                    "graph:nodes",
                    format!("{} nodes, unique ids, sha256 digests", node_digests.len()),
                ));
            } else {
                fail(&mut checks, "nodes", problems.join("; "));
            }
        }
        _ => fail(&mut checks, "nodes", "nodes missing or empty".to_string()),
    }

    // Subject must be one of the nodes, with the same digest.
    match document.get("subject") {
        Some(subject) => {
            let subject_id = get_str(subject, "id").unwrap_or("");
            let subject_digest = get_str(subject, "digest_sha256").unwrap_or("");
            match node_digests.get(subject_id) {
                Some(digest) if digest == subject_digest && is_sha256_hex(subject_digest) => {
                    checks.push(Check::pass(
                        "graph:subject",
                        format!("subject {subject_id} digest matches its node"),
                    ));
                }
                _ => fail(
                    &mut checks,
                    "subject",
                    format!("subject {subject_id:?} is not a node with a matching digest"),
                ),
            }
        }
        None => fail(&mut checks, "subject", "subject missing".to_string()),
    }

    // Edges: endpoints exist, no self-loops, graph is acyclic
    // (Kahn's algorithm; leftover nodes mean a cycle).
    match document.get("edges").and_then(|e| e.as_array()) {
        Some(edges) => {
            let mut problems = Vec::new();
            let mut indegree: BTreeMap<&str, usize> =
                node_digests.keys().map(|id| (id.as_str(), 0)).collect();
            let mut outgoing: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
            for edge in edges {
                let (Some(from), Some(to), Some(relation)) = (
                    get_str(edge, "from"),
                    get_str(edge, "to"),
                    get_str(edge, "relation"),
                ) else {
                    problems.push("edge missing from/to/relation".to_string());
                    continue;
                };
                if relation.is_empty() {
                    problems.push(format!("edge {from}->{to} has empty relation"));
                }
                if from == to {
                    problems.push(format!("self-loop on {from}"));
                    continue;
                }
                if !node_digests.contains_key(from) || !node_digests.contains_key(to) {
                    problems.push(format!("edge {from}->{to} references an unknown node"));
                    continue;
                }
                *indegree.get_mut(to).expect("endpoint checked") += 1;
                outgoing.entry(from).or_default().push(to);
            }
            if problems.is_empty() {
                let mut queue: Vec<&str> = indegree
                    .iter()
                    .filter(|(_, degree)| **degree == 0)
                    .map(|(id, _)| *id)
                    .collect();
                let mut visited = 0usize;
                while let Some(id) = queue.pop() {
                    visited += 1;
                    for next in outgoing.get(id).cloned().unwrap_or_default() {
                        let degree = indegree.get_mut(next).expect("endpoint checked");
                        *degree -= 1;
                        if *degree == 0 {
                            queue.push(next);
                        }
                    }
                }
                if visited == node_digests.len() {
                    checks.push(Check::pass(
                        "graph:edges",
                        format!("{} edges, endpoints known, acyclic", edges.len()),
                    ));
                } else {
                    fail(&mut checks, "edges", "graph contains a cycle".to_string());
                }
            } else {
                fail(&mut checks, "edges", problems.join("; "));
            }
        }
        None => fail(&mut checks, "edges", "edges missing".to_string()),
    }

    // Provenance: builder identity plus materials whose digests are
    // bound into the graph (a material that is not a node digest is
    // unbound provenance and fails).
    match document.get("provenance") {
        Some(provenance) => {
            let mut problems = Vec::new();
            let builder = get_str(provenance, "builder_id").unwrap_or("");
            if builder.is_empty() {
                problems.push("provenance.builder_id empty".to_string());
            }
            let node_digest_set: BTreeSet<&str> =
                node_digests.values().map(|d| d.as_str()).collect();
            match provenance.get("materials").and_then(|m| m.as_array()) {
                Some(materials) if !materials.is_empty() => {
                    for material in materials {
                        let uri = get_str(material, "uri").unwrap_or("");
                        let digest = get_str(material, "digest_sha256").unwrap_or("");
                        if uri.is_empty() || !is_sha256_hex(digest) {
                            problems.push(format!("material {uri:?} missing uri/digest"));
                        } else if !node_digest_set.contains(digest) {
                            problems.push(format!(
                                "material {uri} digest is not bound to any graph node"
                            ));
                        }
                    }
                }
                _ => problems.push("provenance.materials missing or empty".to_string()),
            }
            if problems.is_empty() {
                checks.push(Check::pass(
                    "graph:provenance",
                    format!("builder {builder}, materials bound to nodes"),
                ));
            } else {
                fail(&mut checks, "provenance", problems.join("; "));
            }
        }
        None => fail(&mut checks, "provenance", "provenance missing".to_string()),
    }

    // Attestations: recompute the signed digest, verify every
    // Ed25519 signature strictly, and enforce the trust allowlist.
    let digest = match signed_digest(document) {
        Ok(digest) => digest,
        Err(e) => {
            fail(&mut checks, "digest", e);
            return checks;
        }
    };
    match document.get("attestations").and_then(|a| a.as_array()) {
        Some(attestations) if !attestations.is_empty() => {
            for (i, attestation) in attestations.iter().enumerate() {
                let label = format!("graph:attestation[{i}]");
                let signer = get_str(attestation, "signer_id").unwrap_or("");
                let key_hex = get_str(attestation, "public_key_ed25519_hex").unwrap_or("");
                let signature_hex = get_str(attestation, "signature_ed25519_hex").unwrap_or("");
                let claimed_digest = get_str(attestation, "signed_digest_sha256").unwrap_or("");
                if claimed_digest != digest {
                    checks.push(Check::fail(
                        label,
                        format!(
                            "signer {signer}: signed_digest {claimed_digest} != recomputed {digest} (document tampered or stale)"
                        ),
                    ));
                    continue;
                }
                let verified = (|| -> Result<(), String> {
                    let key_bytes = hex_decode(key_hex).map_err(|e| e.to_string())?;
                    let key_array: [u8; 32] = key_bytes
                        .try_into()
                        .map_err(|_| "public key is not 32 bytes".to_string())?;
                    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&key_array)
                        .map_err(|e| format!("bad Ed25519 public key: {e}"))?;
                    let signature_bytes = hex_decode(signature_hex).map_err(|e| e.to_string())?;
                    let signature_array: [u8; 64] = signature_bytes
                        .try_into()
                        .map_err(|_| "signature is not 64 bytes".to_string())?;
                    let signature = ed25519_dalek::Signature::from_bytes(&signature_array);
                    let mut payload = DOMAIN.to_vec();
                    payload.extend_from_slice(canonical_unsigned(document)?.as_bytes());
                    verifying_key
                        .verify_strict(&payload, &signature)
                        .map_err(|_| "Ed25519 signature does not verify".to_string())
                })();
                match verified {
                    Err(e) => checks.push(Check::fail(label, format!("signer {signer}: {e}"))),
                    Ok(()) => {
                        if trusted_keys_hex
                            .iter()
                            .any(|k| k.eq_ignore_ascii_case(key_hex))
                        {
                            checks.push(Check::pass(
                                label,
                                format!("signer {signer}: signature valid, key trusted"),
                            ));
                        } else if allow_untrusted {
                            checks.push(Check::warn(
                                label,
                                format!(
                                    "signer {signer}: signature valid but key NOT in trust allowlist (--allow-untrusted)"
                                ),
                            ));
                        } else {
                            checks.push(Check::fail(
                                label,
                                format!(
                                    "signer {signer}: signature valid but key not trusted; pass --trusted-key or --allow-untrusted"
                                ),
                            ));
                        }
                    }
                }
            }
        }
        _ => fail(&mut checks, "attestations", "no attestations".to_string()),
    }

    checks
}

/// Canonical JSON of the document without `attestations` — the exact
/// bytes (after the domain separator) that signatures cover. Exposed
/// so signers (and Track 4A) can reproduce it byte-for-byte.
pub fn canonical_unsigned(document: &Value) -> Result<String, String> {
    let object = document
        .as_object()
        .ok_or("graph document is not a JSON object")?;
    let mut unsigned = serde_json::Map::new();
    for (key, value) in object {
        if key != "attestations" {
            unsigned.insert(key.clone(), value.clone());
        }
    }
    canonical_json(&Value::Object(unsigned))
}

/// Hex of the domain-separated payload digest, for fixture tooling.
pub fn payload_digest_hex(document: &Value) -> Result<String, String> {
    signed_digest(document)
}

pub fn fingerprint_hex(key_hex: &str) -> String {
    match hex_decode(key_hex) {
        Ok(bytes) => hex_encode(&bytes[..bytes.len().min(8)]),
        Err(_) => "invalid".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_sorts_and_rejects_floats() {
        let value = json!({"b": 1, "a": [true, null, "x"], "c": {"z": 2, "y": 3}});
        assert_eq!(
            canonical_json(&value).unwrap(),
            r#"{"a":[true,null,"x"],"b":1,"c":{"y":3,"z":2}}"#
        );
        assert!(canonical_json(&json!({"a": 1.5})).is_err());
        // Key order in the source must not change the digest.
        let reordered = json!({"c": {"y": 3, "z": 2}, "a": [true, null, "x"], "b": 1});
        assert_eq!(
            canonical_json(&value).unwrap(),
            canonical_json(&reordered).unwrap()
        );
    }

    #[test]
    fn wrong_schema_fails_closed() {
        let checks = verify_graph(&json!({"schema": "other/v9"}), &[], false);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].status, crate::Status::Fail);
    }
}
