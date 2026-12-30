#![no_main]
//! Fuzz target: arbitrary bytes as author HTML must compile to output
//! that the independent second scanner (`verify::scan_compiled`) finds
//! clean — zero external fetches, scripts/active elements, event
//! handlers or CSS fetches, CID images only — and recompiling that
//! output with the same assets must be byte-identical.

use libfuzzer_sys::fuzz_target;
use rout_post_engine::compile::{compile, LocalAsset};
use rout_post_engine::verify::scan_compiled;

fuzz_target!(|data: &[u8]| {
    let Ok(html) = std::str::from_utf8(data) else {
        return;
    };
    let assets = [LocalAsset {
        name: "hero.png".to_string(),
        content_type: "image/png".to_string(),
        bytes: vec![0x89, b'P', b'N', b'G', 1, 2, 3, 4],
    }];
    if let Ok(edition) = compile(html, &assets) {
        let scan = scan_compiled(&edition.html);
        assert!(
            scan.is_clean(),
            "second scan not clean: input {html:?} output {:?} violations {:?}",
            edition.html,
            scan.violations
        );
        let again = compile(&edition.html, &assets).expect("recompile compiled output");
        assert_eq!(again.html, edition.html, "not idempotent: {html:?}");
        assert_eq!(again.text, edition.text, "text not idempotent: {html:?}");
        assert_eq!(again.parts, edition.parts, "parts not idempotent: {html:?}");
        assert_eq!(
            again.edition_hash_hex, edition.edition_hash_hex,
            "hash not idempotent: {html:?}"
        );
    }
});
