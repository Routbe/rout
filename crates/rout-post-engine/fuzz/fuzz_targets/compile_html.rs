#![no_main]
//! Fuzz target: arbitrary bytes as author HTML must never panic and
//! never emit an external request or active markup.

use libfuzzer_sys::fuzz_target;
use rout_post_engine::compile::{compile, LocalAsset};

fuzz_target!(|data: &[u8]| {
    let Ok(html) = std::str::from_utf8(data) else {
        return;
    };
    let assets = [LocalAsset {
        name: "hero.png".to_string(),
        content_type: "image/png".to_string(),
        bytes: vec![0x89, b'P', b'N', b'G'],
    }];
    if let Ok(edition) = compile(html, &assets) {
        let out = edition.html.to_ascii_lowercase();
        for needle in [
            "<script",
            "<form",
            "<iframe",
            "<svg",
            "javascript:",
            "src=\"http",
            "src=\"//",
            "url(",
            "@import",
        ] {
            assert!(!out.contains(needle), "emitted {needle}: {}", edition.html);
        }
        for img in out.split("<img").skip(1) {
            assert!(img.contains("src=\"cid:"), "non-cid img emitted: {img}");
        }
    }
});
