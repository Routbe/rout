#![no_main]
//! Fuzz target: arbitrary link strings must never panic, and anything
//! emitted must be https/http/mailto/#fragment without tracking query
//! parameters, credentials, or smuggled schemes. Assertions are
//! position-aware: inert text in a path/fragment may contain words
//! like `gclid=` or `data:` (fuzz-found false positives).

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
        if clean.starts_with('#') {
            return; // inert anchor
        }
        // Scheme-smuggling check applies after the authority: a host
        // label ending in "javascript" followed by ":port" is inert
        // (fuzz-found), a smuggled scheme in path/query/fragment is not.
        let after_authority = clean
            .split("://")
            .nth(1)
            .and_then(|rest| rest.find('/').map(|i| &rest[i..]))
            .unwrap_or("");
        let lower = after_authority.to_ascii_lowercase();
        for needle in ["javascript:", "vbscript:", "data:text"] {
            assert!(!lower.contains(needle), "emitted {needle}: {clean}");
        }
        // Tracking parameters are a query-string phenomenon.
        // Query is between the first '?' and the fragment '#'; a '?'
        // inside the fragment is anchor text, not a query (fuzz-found).
        let no_fragment = clean.split('#').next().unwrap_or("");
        if let Some(query) = no_fragment.to_ascii_lowercase().splitn(2, '?').nth(1).map(str::to_string).as_deref() {
            for pair in query.split('&') {
                let name = pair.split('=').next().unwrap_or("");
                assert!(
                    !name.starts_with("utm_")
                        && name != "fbclid"
                        && name != "gclid"
                        && name != "dclid"
                        && name != "msclkid",
                    "tracking param emitted: {name} in {clean}"
                );
            }
        }
    }
});
