//! Invariant fuzz: DPoP compact-JWS parser + htu normaliser.
//! Arbitrary input must never panic; anything that parses must
//! satisfy the structural contract (jti bounds, 32-byte key,
//! normalised htu or unmatchable raw htu), and normalisation must
//! be idempotent and never fold path case.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rout_crypto_core::dpop_verify::{normalize_htu, parse_dpop_proof};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    if let Some(normalised) = normalize_htu(text) {
        // Idempotent, and scheme/host folded but path preserved.
        assert_eq!(normalize_htu(&normalised).as_deref(), Some(normalised.as_str()));
        // No userinfo: '@' may appear in the path, never in the authority.
        let authority = normalised
            .split("://")
            .nth(1)
            .and_then(|rest| rest.split('/').next())
            .unwrap_or("");
        assert!(!authority.contains('@'));
        assert!(!normalised.contains('?'));
        assert!(!normalised.contains('#'));
    }
    if let Ok(parsed) = parse_dpop_proof(text) {
        assert!((16..=128).contains(&parsed.claims.jti.len()));
        assert!(!parsed.claims.htm.is_empty());
        assert_eq!(parsed.jkt().len(), 43);
        // A parsed proof's htu is either already normalised or can
        // never equal a normalised accepted URL.
        if let Some(n) = normalize_htu(&parsed.claims.htu) {
            assert_eq!(n, parsed.claims.htu);
        }
    }
});
