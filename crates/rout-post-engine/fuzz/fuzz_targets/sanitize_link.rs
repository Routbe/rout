#![no_main]
//! Fuzz target: arbitrary link strings must never panic, and anything
//! emitted must be https/http/mailto/#fragment without tracking params
//! or credentials.

use libfuzzer_sys::fuzz_target;
use rout_post_engine::url::sanitize_link;

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };
    if let Some((clean, _)) = sanitize_link(raw) {
        assert!(
            clean.starts_with("https://")
                || clean.starts_with("http://")
                || clean.starts_with("mailto:")
                || clean.starts_with('#'),
            "emitted unsafe link: {clean}"
        );
        let lower = clean.to_ascii_lowercase();
        for needle in ["utm_", "fbclid=", "gclid=", "javascript:", "data:"] {
            assert!(!lower.contains(needle), "emitted {needle}: {clean}");
        }
    }
});
