#![forbid(unsafe_code)]
//! ROUT Genesis v0 — `cross-domain-genesis-v0`, never hardware.
//!
//! CRITICAL INVARIANT: no machine/sandbox/agent may generate or
//! possess >= 2 FROST shares. Legs: GitHub OIDC/SLSA, independent
//! 2nd build/EU-KMS, owner device enclave (TPM/WebAuthn/StrongBox)
//! outside sandbox. Without real legs Genesis is BLOCKED/OWNER-ONLY.
//! Honest scope (see REPORT.md): FROST(Ed25519, SHA-512) RFC 9591
//! core subset for exactly 2-of-3, single-participant API only;
//! ML-DSA-65 as 2-of-3 quorum of independent keys (NOT threshold
//! ML-DSA, which has no standard); policy layers for OIDC builder
//! quorum, C2SP-style witness cosigning with timelock, TUF root
//! with `assurance_tier=cross-domain-genesis-v0` (max 180 days), and
//! a one-way ratchet v0 -> v1 (hardware-2of3) with downgrade
//! refused forever. `provenance_json` can never claim hardware.
pub mod domain;
pub mod frost;
pub mod mldsa_quorum;
pub mod policy;
pub mod steel_sk;

use sha2::{Digest, Sha256};

pub fn sha256_hex(data: &[u8]) -> String {
    let d = Sha256::digest(data);
    d.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd hex".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "bad hex".to_string()))
        .collect()
}

/// Provenance for a Genesis v0 artifact. `hardware_claim` is a
/// hard-coded `false`: there is no parameter that can set it.
pub fn provenance_json(artifact_sha256: &str, builders: &[&str], issued_unix: u64) -> String {
    let b: Vec<String> = builders.iter().map(|x| format!("\"{x}\"")).collect();
    format!(
        "{{\"schema\":\"rout-genesis-provenance-v0\",\"assurance_tier\":\"cross-domain-genesis-v0\",\"hardware_claim\":false,\"threshold\":\"2-of-3\",\"artifact_sha256\":\"{artifact_sha256}\",\"builders\":[{}],\"issued_unix\":{issued_unix},\"max_validity_days\":180,\"share_colocation\":\"forbidden>=2\",\"genesis_status\":\"BLOCKED/OWNER-ONLY until real cross-domain legs attested\"}}",
        b.join(",")
    )
}
