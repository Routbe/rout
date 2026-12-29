#![no_main]
//! Fuzz target: arbitrary bytes as author HTML must never panic and
//! never emit active markup, a non-CID image, an unsafe href, or CSS
//! that can fetch. Assertions inspect *tags* only: inert text may
//! contain words like `url(`, `src="//` or `href="x` (all fuzz-found
//! false positives), because text is escaped and cannot fetch.
//! In compiled output every literal '<' starts a real tag, since text
//! '<' is escaped to `&lt;`.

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
            "<script", "<form", "<iframe", "<svg", "<math", "<link", "<object", "<embed",
            "<input", "<button", "<video", "<audio",
        ] {
            assert!(!out.contains(needle), "emitted {needle}: {}", edition.html);
        }
        // Inspect each emitted tag.
        let mut rest = out.as_str();
        while let Some(open) = rest.find('<') {
            let tail = &rest[open..];
            let Some(close) = tail.find('>') else {
                panic!("unterminated tag in output: {}", edition.html);
            };
            let tag = &tail[..=close];
            if tag.starts_with("<img") {
                assert!(tag.contains("src=\"cid:"), "non-cid img emitted: {tag}");
            }
            if let Some(href) = attr_value(tag, "href") {
                assert!(
                    href.starts_with("https://")
                        || href.starts_with("http://")
                        || href.starts_with("mailto:")
                        || href.starts_with('#'),
                    "unsafe href emitted: {href}"
                );
            }
            if let Some(style) = attr_value(tag, "style") {
                assert!(
                    !style.contains("url(") && !style.contains("@import"),
                    "fetching CSS in style attribute: {style}"
                );
            }
            rest = &tail[close + 1..];
        }
        // Style element bodies may not fetch either.
        for segment in out.split("<style>").skip(1) {
            let value = segment.split("</style>").next().unwrap_or("");
            assert!(
                !value.contains("url(") && !value.contains("@import"),
                "fetching CSS in style element: {value}"
            );
        }
    }
});

fn attr_value<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let pat = format!(" {name}=\"");
    let start = tag.find(&pat)? + pat.len();
    let tail = &tag[start..];
    let end = tail.find('"')?;
    Some(&tail[..end])
}
