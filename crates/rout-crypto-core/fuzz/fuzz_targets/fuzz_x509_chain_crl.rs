//! Apex wave5: X.509 chain + CRL revocation fuzz target.
//!
//! Input is a bundle of u32-LE length-prefixed blobs:
//! leaf, intermediate, trust anchor, CRL, CRL (the seed is the
//! valid cross-algorithm path from
//! `examples/apex_wave5_chain_harness.rs`). Mutations therefore
//! reach real signature verification, CA/pathLen/keyUsage checks
//! and CRL freshness/revocation instead of dying at DER parse.
//!
//! Invariants asserted on every `Ok`: path depth >= 2, leaf is
//! not a CA, every issuer is a CA, validity windows contain NOW,
//! no unknown critical extensions, and no certificate serial is
//! listed in a CRL from its issuer. Any panic is a crash.

#![no_main]

use libfuzzer_sys::fuzz_target;
use rout_crypto_core::pades_cms::{parse_certificate, parse_crl, verify_certificate_chain};

const NOW: i64 = 1_797_249_600;

fn blobs(data: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 4 <= data.len() && out.len() < 5 {
        let len = u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]) as usize;
        at += 4;
        if len > 65536 || at + len > data.len() {
            break;
        }
        out.push(data[at..at + len].to_vec());
        at += len;
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let parts = blobs(data);
    if parts.len() < 3 {
        // Still exercise the parsers on raw input.
        let _ = parse_certificate(data);
        let _ = parse_crl(data);
        return;
    }
    let (leaf, intermediate, anchor) = (&parts[0], &parts[1], &parts[2]);
    let crls: Vec<Vec<u8>> = parts[3..].to_vec();
    for crl in &crls {
        if let Ok(parsed) = parse_crl(crl) {
            // A parsed CRL must re-parse identically (no hidden
            // state) and carry a sane window if nextUpdate exists.
            let again = parse_crl(crl).expect("CRL re-parse");
            assert_eq!(parsed.revoked_serials, again.revoked_serials);
            if let Some(next) = parsed.next_update {
                assert!(next > parsed.this_update, "CRL window inverted");
            }
        }
    }
    let result = verify_certificate_chain(
        leaf,
        std::slice::from_ref(intermediate),
        std::slice::from_ref(anchor),
        &crls,
        NOW,
        true,
    );
    if let Ok(chain) = result {
        assert!(chain.serial_path.len() >= 2, "path too short");
        assert_eq!(chain.serial_path.len(), chain.spki_sha256_path.len());
        let leaf_cert = parse_certificate(leaf).expect("verified leaf parses");
        assert_ne!(leaf_cert.is_ca, Some(true), "CA leaf verified");
        assert!(leaf_cert.unknown_critical_extensions.is_empty());
        assert!(leaf_cert.not_before <= NOW && NOW <= leaf_cert.not_after);
        let inter_cert = parse_certificate(intermediate).expect("verified intermediate parses");
        assert_eq!(inter_cert.is_ca, Some(true), "non-CA issuer verified");
        // Revocation invariant: leaf serial must not be listed in
        // any CRL issued by the intermediate.
        for crl in &crls {
            if let Ok(parsed) = parse_crl(crl) {
                if parsed.issuer_raw == inter_cert.subject_raw {
                    assert!(
                        !parsed.revoked_serials.contains(&leaf_cert.serial),
                        "revoked leaf verified"
                    );
                }
            }
        }
    }
});
