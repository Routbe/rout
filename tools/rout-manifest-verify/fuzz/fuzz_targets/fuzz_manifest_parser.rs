//! Invariant fuzz: schema-2 manifest parser + verifier entry.
//! Arbitrary bytes must never panic; anything that parses has
//! the exact schema-2 shape, and anything that verifies
//! satisfies every structural invariant the verifier claims
//! (positive epoch/generation, bounded non-empty files,
//! checkpoint chaining fields are sha256 hex). The pin is
//! derived from the input so the pin-mismatch refusal does not
//! mask deeper paths: the first 32 bytes double as the pin.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rout_manifest_verify::{fuzz_parse_manifest, parse_sha256_hex, verify_manifest, SCHEMA};

fuzz_target!(|data: &[u8]| {
    if let Ok((schema, _epoch, _generation, files)) = fuzz_parse_manifest(data) {
        // Parser acceptance is shape-only; schema value itself
        // is gated in verify_manifest, files may still be
        // empty/oversized at this layer. What must hold: the
        // input was within the size cap.
        assert!(data.len() <= rout_manifest_verify::MAX_MANIFEST_BYTES);
        let _ = (schema, files);
    }
    let mut pin = [0u8; 32];
    let take = data.len().min(32);
    pin[..take].copy_from_slice(&data[..take]);
    if let Ok(verified) = verify_manifest(data, &pin) {
        assert!(verified.epoch >= 1);
        assert!(verified.generation >= 1);
        assert!(!verified.files.is_empty());
        assert!(verified.files.len() <= 4096);
        assert_eq!(verified.digest_hex().len(), 64);
        assert!(parse_sha256_hex(&verified.prev_checkpoint_sha256).is_ok());
        assert!(parse_sha256_hex(&verified.next_epoch_key_sha256).is_ok());
        for (path, digest) in &verified.files {
            assert!(!path.starts_with('/'));
            assert!(!path.contains('\\'));
            let hex_part = digest.strip_prefix("sha256:").expect("digest prefix");
            assert!(parse_sha256_hex(hex_part).is_ok());
        }
        let _ = SCHEMA;
    }
    // Pin parser on arbitrary UTF-8: acceptance is canonical.
    if let Ok(text) = core::str::from_utf8(data) {
        if let Ok(digest) = parse_sha256_hex(text) {
            assert_eq!(rout_manifest_verify::hex(&digest), text);
        }
    }
});
