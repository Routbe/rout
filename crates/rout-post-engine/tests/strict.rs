//! Tier-S strictness suite: mXSS / foreign content, VML/MSO, CSS
//! escapes and fetch functions, IDN homographs, redirect and protocol
//! smuggling, plus differential idempotence with the independent
//! second scanner. Every claim has a hostile input proving it.

#![allow(clippy::cast_possible_truncation)]

use rout_post_engine::compile::{compile, LocalAsset};
use rout_post_engine::url::sanitize_link;
use rout_post_engine::verify::scan_compiled;

fn asset() -> LocalAsset {
    LocalAsset {
        name: "hero.png".to_string(),
        content_type: "image/png".to_string(),
        bytes: vec![0x89, b'P', b'N', b'G', 1, 2, 3, 4],
    }
}

fn clean(html: &str) -> String {
    let ed = compile(html, &[asset()]).expect("compile");
    let scan = scan_compiled(&ed.html);
    assert!(
        scan.is_clean(),
        "second scan must be clean for {html:?} -> {:?}: {:?}",
        ed.html,
        scan.violations
    );
    // Differential idempotence: recompiling compiled output with the
    // same assets is byte-identical, parts and hash included.
    let again = compile(&ed.html, &[asset()]).expect("recompile");
    assert_eq!(again.html, ed.html, "not idempotent for {html:?}");
    assert_eq!(again.text, ed.text, "text not idempotent for {html:?}");
    assert_eq!(again.parts, ed.parts, "parts not idempotent for {html:?}");
    assert_eq!(again.edition_hash_hex, ed.edition_hash_hex);
    ed.html
}

#[test]
fn mxss_foreign_content_never_emitted() {
    for html in [
        // Classic mXSS shapes: foreign content + integration points.
        r"<math><mtext><script>alert(1)</script></mtext></math><p>ok</p>",
        r"<form><math><mtext></form><form><mglyph><style></math><img src=x onerror=alert(1)>",
        r#"<svg><style><a id="</style><img src=x onerror=alert(1)>">"#,
        r#"<math><annotation-xml encoding="text/html"><script>alert(1)</script></annotation-xml></math><p>ok</p>"#,
        r#"<svg><foreignObject><div xmlns="http://www.w3.org/1999/xhtml"><img src="hero.png" onerror="x()"></div></foreignObject></svg>"#,
        r#"<noscript><p title="</noscript><img src=x onerror=alert(1)>">"#,
        r#"<title><a title="</title><img src=x onerror=alert(1)>">"#,
        r#"<textarea><a title="</textarea><img src=x onerror=alert(1)>">"#,
        r"<xmp><img src=x onerror=alert(1)></xmp><p>ok</p>",
        r#"<iframe srcdoc="<script>alert(1)</script>"></iframe><p>ok</p>"#,
        r#"<math><mi//xlink:href="data:x,<script>alert(4)</script>">"#,
        r"<svg><animate onbegin=alert(1) attributeName=x dur=1s></svg><p>ok</p>",
        r"<details open ontoggle=alert(1)><summary>x</summary></details>",
        r"<select><style><img src=x onerror=alert(1)></style></select>",
        r"<template><img src=x onerror=alert(1)></template><p>ok</p>",
        r#"<isindex formaction="javascript:alert(1)" type="image" src="x">"#,
        r#"<object data="data:text/html,<script>alert(1)</script>"></object>"#,
        r#"<embed src="data:text/html,<script>alert(1)</script>">"#,
        r#"<a href="https://example.com" ping="https://tracker.example/p">x</a>"#,
        r#"<body background="https://tracker.example/bg.png"><p>x</p>"#,
        r#"<table background="https://tracker.example/bg.png"><tr><td background="https://tracker.example/c.png">x</td></tr></table>"#,
        r#"<img src="hero.png" dynsrc="https://tracker.example/v.mp4" lowsrc="https://tracker.example/l.png" usemap="m" longdesc="https://tracker.example/d">"#,
        r#"<blockquote cite="https://tracker.example/q"><p>x</p></blockquote>"#,
        r#"<q cite="https://tracker.example/q">x</q>"#,
        r#"<video poster="https://tracker.example/p.jpg" src="https://tracker.example/v.mp4"></video>"#,
        r#"<audio src="https://tracker.example/a.mp3"></audio>"#,
        r#"<input type="image" src="https://tracker.example/b.png" formaction="https://tracker.example/go">"#,
        r#"<button formaction="javascript:alert(1)">go</button>"#,
        r#"<base href="https://tracker.example/">"#,
        r#"<meta http-equiv="refresh" content="0;url=https://tracker.example/">"#,
        r#"<link rel="dns-prefetch" href="//tracker.example">"#,
    ] {
        let out = clean(html);
        let lower = out.to_ascii_lowercase();
        for needle in [
            "tracker.example",
            "onerror",
            "onbegin",
            "ontoggle",
            "javascript:",
            "<script",
            "<svg",
            "<math",
            "<iframe",
            "<form",
            "srcdoc",
            "background=",
            "ping=",
            "poster=",
            "dynsrc",
            "formaction",
        ] {
            assert!(
                !lower.contains(needle),
                "{needle} leaked: {html:?} -> {out:?}"
            );
        }
    }
}

#[test]
fn vml_mso_cdata_doctype_bogus_markup_dropped() {
    for html in [
        r#"<!--[if mso]><v:shape><v:imagedata src="https://tracker.example/v.png"/></v:shape><![endif]--><p>ok</p>"#,
        r"<![if mso]><table><tr><td>OUTLOOK ONLY</td></tr></table><![endif]><p>ok</p>",
        r"<![if !mso]><p>revealed</p><![endif]>",
        r"<!--[if mso]><!--><p>revealed</p><!--<![endif]-->",
        r"<v:rect><v:textbox><p>inside vml</p></v:textbox></v:rect><p>ok</p>",
        r"<o:p>office</o:p><w:sdt><p>word</p></w:sdt><p>ok</p>",
        r"<![CDATA[<script>alert(1)</script><img src=x onerror=y>]]><p>ok</p>",
        r"<![CDATA[x > y]]><p>ok</p>",
        r#"<?xml version="1.0"?><?php echo 1; ?><p>ok</p>"#,
        r#"<!DOCTYPE html [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]><p>ok</p>"#,
        r"<!--><script>alert(1)</script><p>ok</p>",
        r"<!---><img src=x onerror=y><p>ok</p>",
        r"<!-- comment --!><img src=x onerror=y><p>ok</p>",
        r"</><p>ok</p></ x>",
        r#"<xml><o:SmartTagType name="x"></o:SmartTagType></xml><p>ok</p>"#,
    ] {
        let out = clean(html);
        for needle in [
            "tracker.example",
            "OUTLOOK ONLY",
            "inside vml",
            "v:shape",
            "CDATA",
            "ENTITY",
            "onerror",
            "<script",
        ] {
            assert!(
                !out.contains(needle),
                "{needle} leaked: {html:?} -> {out:?}"
            );
        }
    }
    assert!(clean(r"<![if !mso]><p>revealed</p><![endif]>").contains("revealed"));
    let ed = compile(
        r"<!--[if mso]><v:shape></v:shape><![endif]--><v:rect></v:rect><![CDATA[x]]><p>ok</p>",
        &[],
    )
    .unwrap();
    assert!(ed.report.mso_conditionals >= 1);
    assert!(ed.report.namespaced_elements >= 1);
    assert_eq!(ed.report.cdata_sections, 1);
}

#[test]
fn css_escapes_import_font_media_image_set_cursor_blocked() {
    for html in [
        r#"<style>@import "https://fonts.example/x.css"; p{color:red}</style><p>x</p>"#,
        r"<style>@\69mport url(https://fonts.example/x.css);</style><p>x</p>",
        r#"<style>\40import "https://fonts.example/x.css";</style><p>x</p>"#,
        r#"<style>@font-face{font-family:X;src:url(https://fonts.example/x.woff2) format("woff2")}</style><p>x</p>"#,
        r"<style>@media (max-width:600px){p{background:url(https://tracker.example/m.png)}}</style><p>x</p>",
        r"<style>@supports (display:grid){p{color:red}} @layer base{p{color:blue}} @container (min-width:1px){p{color:green}}</style><p>x</p>",
        r"<style>@keyframes pulse{from{opacity:0}to{opacity:1}} p{animation:pulse 1s}</style><p>x</p>",
        r#"<style>@charset "utf-8"; @namespace svg url(http://www.w3.org/2000/svg); p{color:red}</style><p>x</p>"#,
        r#"<p style="background-image:image-set(url(https://tracker.example/a.png) 1x);color:red">x</p>"#,
        r#"<p style="background-image:-webkit-image-set(url(https://tracker.example/a.png) 1x);color:red">x</p>"#,
        r#"<p style="cursor:url(https://tracker.example/c.cur),auto;color:red">x</p>"#,
        r#"<p style="cursor:u\72l(https://tracker.example/c.cur),pointer">x</p>"#,
        r#"<p style="list-style-image:url(https://tracker.example/b.png);color:red">x</p>"#,
        r#"<p style="list-style:square url(https://tracker.example/b.png)">x</p>"#,
        r#"<p style="content:url(https://tracker.example/c.png)">x</p>"#,
        r#"<p style="background:u\000072l(https://tracker.example/a.png)">x</p>"#,
        r#"<p style="background:url\28 https://tracker.example/a.png)">x</p>"#,
        r#"<p style="width:expression(alert(1));color:red">x</p>"#,
        r#"<p style="behavior:url(https://tracker.example/x.htc);color:red">x</p>"#,
        r#"<p style="-moz-binding:url(https://tracker.example/x.xml#x);color:red">x</p>"#,
        r#"<p style="color:var(--brand);--brand:red">x</p>"#,
        r#"<p style="font-family:attr(data-font);color:red">x</p>"#,
        r"<style>p:hover{color:red} a:visited{color:purple} p[data-x]{color:blue} p + p{color:green} *{margin:0} svg|a{color:red}</style><p>x</p>",
        r#"<style>.a{color:red} .b{background-image:image-set('https://tracker.example/a.png' 1x)}</style><p class="a">x</p>"#,
    ] {
        let out = clean(html);
        let lower = out.to_ascii_lowercase();
        for needle in [
            "tracker.example",
            "fonts.example",
            "url(",
            "image-set",
            "@import",
            "@font-face",
            "@media",
            "cursor",
            "expression",
            "behavior",
            "visited",
            "hover",
        ] {
            assert!(
                !lower.contains(needle),
                "{needle} leaked: {html:?} -> {out:?}"
            );
        }
    }
    // Inert CSS still survives: colour functions, calc, gradients in
    // background-color position are presentation-only.
    let out = clean(
        r#"<p style="color:rgb(10,20,30);width:calc(100% - 20px);font-family:'Segoe UI',sans-serif">x</p>"#,
    );
    assert!(out.contains("color:rgb(10,20,30)"), "{out}");
    assert!(out.contains("calc(100% - 20px)"), "{out}");
}

#[test]
fn css_hidden_content_spellings_blocked() {
    for style in [
        "display:none",
        "display : none",
        "display:\\6e one",
        "display:none!important",
        "display:none ! important",
        "visibility:hidden",
        "opacity:0",
        "opacity:0.0",
        "opacity:0%",
        "font-size:0px",
        "font-size:0.00em",
        "font-size:calc(0px)",
        "line-height:0",
        "color:transparent",
        "color:rgba(0,0,0,0)",
        "color:#0000",
        "color:#00000000",
        "width:0px",
        "width:1px",
        "height:0",
        "max-height:1px",
        "text-indent:-9999px",
        "letter-spacing:-100px",
        "position:absolute;left:-9999px",
        "clip-path:inset(100%)",
        "transform:scale(0)",
    ] {
        let out = clean(&format!(r#"<p style="{style};color:blue">x</p>"#));
        let lower = out.to_ascii_lowercase();
        for needle in [
            "display:none",
            "visibility:hidden",
            "opacity:0",
            "position:absolute",
            "scale(0",
        ] {
            assert!(
                !lower.contains(needle),
                "{needle} leaked for {style:?}: {out:?}"
            );
        }
    }
    // Tracking pixels hidden by inline style spellings or stylesheet rule.
    for html in [
        r#"<img src="hero.png" style="display : none">"#,
        r#"<img src="hero.png" style="opacity:0.0">"#,
        r#"<img src="hero.png" width="1" height="400">"#,
        r#"<img src="hero.png" width="600" height="1">"#,
        r#"<style>.pixel{display:none}</style><img src="hero.png" class="pixel">"#,
        r#"<style>#px{visibility:hidden}</style><img src="hero.png" id="px">"#,
        r#"<style>img.tracker{width:1px}</style><img src="hero.png" class="tracker">"#,
    ] {
        let out = clean(html);
        assert!(!out.contains("<img"), "pixel emitted: {html:?} -> {out:?}");
    }
    // A visible local image still becomes a CID part.
    let out = clean(r#"<img src="hero.png" alt="Hero" width="600" height="400">"#);
    assert!(out.contains("src=\"cid:"), "{out}");
}

#[test]
fn idn_homograph_and_lookalike_hosts_blocked() {
    for input in [
        "https://xn--80ak6aa92e.com/", // punycode homograph
        "https://xn--rout-2ya.be/",
        "https://r0ut.be/",
        "https://routbe.com/",
        "https://rout-be.example.com@evil.example/", // credentials
        "https://rout.be.evil.example/",
        "https://evil.example/rout.be",
        "https://routpost.eu.evil.example/",
        "https://routp0st.eu/",
        "https://de1planche.com/",
        "https://delplanchecom.example/",
        "https://\u{0430}pple.example/", // Cyrillic а host
        "https://ex\u{0430}mple.com/",
        "mailto:hello@xn--80ak6aa92e.com",
        "mailto:hello@r0ut.be",
    ] {
        // The /rout.be path case is a plain path on evil.example: it is
        // not a host lookalike and may survive; everything else drops.
        if input == "https://evil.example/rout.be" {
            continue;
        }
        assert!(sanitize_link(input).is_none(), "must drop {input:?}");
    }
    for input in [
        "https://rout.be/",
        "https://app.routpost.eu/login",
        "https://routpost.eu/archive",
        "https://delplanche.com/about",
        "https://example.com/page",
        "mailto:hello@routpost.eu",
    ] {
        assert!(sanitize_link(input).is_some(), "must keep {input:?}");
    }
}

#[test]
fn redirect_and_protocol_smuggling_blocked() {
    // Wrapper that cannot unwrap is dropped, never emitted as a hop.
    for input in [
        "https://t.co/abc123",
        "https://click.example.com/?url=javascript:alert(1)",
        "https://l.facebook.com/l.php?u=data:text/html;base64,PHNjcmlwdD4=",
        "https://example.com/redirect?url=%256a%2561vascript%253aalert(1)",
        "https://example.com/?redirect=https%3A%2F%2F127.0.0.1%2Fadmin",
        "javascript:alert(1)",
        "java\tscript:alert(1)",
        "java\nscript:alert(1)",
        "\u{0001}javascript:alert(1)",
        " javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox",
        "file:///etc/passwd",
        "blob:https://example.com/1234",
        "https:\\\\evil.example\\",
        "https:/\\evil.example/",
        "///evil.example/",
        "https://example.com//evil.example/",
        "https://example.com/%2fevil.example/",
        "https://example.com/%5cevil.example/",
        "https://127.0.0.1/admin",
        "https://127.1/admin",
        "https://2130706433/admin",
        "https://0x7f.0.0.1/admin",
        "https://0177.0.0.1/admin",
        "https://10.0.0.5/",
        "https://192.168.1.1/",
        "https://[::1]/",
        "https://[fe80::1]/",
        "https://[fd00::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://user:pass@example.com/",
        "https://example.com@evil.example/",
        "https://%65vil.example/",
        "https://evil_example.com/",
        "https://example.com./",
        "mailto:hello@example.com?subject=x",
        "mailto:hello world@example.com",
        "mailto:@example.com",
        "tel:+32000000000",
    ] {
        assert!(sanitize_link(input).is_none(), "must drop {input:?}");
    }
    // Entity-smuggled schemes are decoded by the compiler, then dropped.
    for html in [
        r#"<a href="&#106;avascript:alert(1)">x</a>"#,
        r#"<a href="&#106avascript:alert(1)">x</a>"#,
        r#"<a href="java&Tab;script:alert(1)">x</a>"#,
        r#"<a href="javascript&colon;alert(1)">x</a>"#,
        r#"<a href="&#x6a;&#x61;vascript:alert(1)">x</a>"#,
        r#"<a href=" https://example.com " onclick="x()">ok</a>"#,
    ] {
        let out = clean(html);
        assert!(
            !out.to_ascii_lowercase().contains("javascript"),
            "{html:?} -> {out:?}"
        );
        assert!(!out.contains("onclick"), "{html:?} -> {out:?}");
    }
    // Generic open-redirect and double-encoded wrappers unwrap.
    let (clean_url, report) = sanitize_link(
        "https://example.com/go?next=https%3A%2F%2Fdest.example%2Flanding%3Futm_source%3Dx",
    )
    .unwrap();
    assert_eq!(clean_url, "https://dest.example/landing");
    assert!(report.wrappers_unwrapped >= 1);
    let (clean_url, _) =
        sanitize_link("https://l.facebook.com/l.php?u=https%253A%252F%252Fexample.com%252Fstory")
            .unwrap();
    assert_eq!(clean_url, "https://example.com/story");
    // Protocol-relative open-redirect destinations unwrap to the
    // transparent final destination.
    let (clean_url, _) = sanitize_link("https://example.com/?next=//dest.example/phish").unwrap();
    assert_eq!(clean_url, "https://dest.example/phish");
    // Relative return paths are not wrappers.
    assert!(sanitize_link("https://example.com/login?next=/dashboard").is_some());
    // Public IP literal still works.
    // 2001:db8::/32 is documentation space, never a real destination
    // (red-team SSRF port; consistent with TEST-NET IPv4 rejection).
    assert!(sanitize_link("https://[2001:db8::1]/page").is_none());
    assert!(sanitize_link("https://[2606:4700:4700::1111]/page").is_some());
    assert!(sanitize_link("https://8.8.8.8/page").is_some());
}

#[test]
fn tracking_params_encoded_and_semicolon_blocked() {
    let (clean_url, report) = sanitize_link(
        "https://example.com/a?id=1;utm_source=x&fbclid=y&utm%5Fmedium=email&ref=newsletter&page=2",
    )
    .unwrap();
    assert_eq!(clean_url, "https://example.com/a?id=1&page=2");
    assert!(report.tracking_params_removed >= 4);
    let (clean_url, _) = sanitize_link("https://example.com/a#section:~:text=hello").unwrap();
    assert_eq!(clean_url, "https://example.com/a#section");
}

#[test]
fn attribute_and_bidi_smuggling_blocked() {
    for html in [
        r#"<a href="https://example.com" href="javascript:alert(1)">dup</a>"#,
        r"<a href=`https://example.com`>backtick</a>",
        r#"<p class="x&quot; onclick=&quot;alert(1)">x</p>"#,
        "<p>\u{202e}evil\u{202c} text</p>",
        "<a href=\"https://example.com\">rout\u{202e}eb.tuor</a>",
        r#"<p dir="evil" lang="x" align="expression">x</p>"#,
        r#"<p lang="nl-BE" dir="ltr" align="center">x</p>"#,
    ] {
        let out = clean(html);
        assert!(!out.contains("onclick"), "{html:?} -> {out:?}");
        assert!(!out.contains('\u{202e}'), "bidi override leaked: {out:?}");
        assert!(!out.to_ascii_lowercase().contains("javascript"), "{out:?}");
    }
    let ed = compile(
        r#"<a href="https://example.com" href="https://evil.example">dup</a>"#,
        &[],
    )
    .unwrap();
    assert_eq!(ed.report.duplicate_attributes, 1);
    assert!(ed.html.contains("https://example.com"));
}

#[test]
fn second_scanner_catches_dirty_html() {
    // The scanner is not a rubber stamp: hand-written dirty HTML fails.
    for html in [
        r#"<p onclick="x()">hi</p>"#,
        r"<script>alert(1)</script>",
        r#"<img src="https://tracker.example/p.png">"#,
        r#"<img src="cid:nothex@routpost.eu">"#,
        r#"<a href="https://t.co/abc" rel="noopener noreferrer">x</a>"#,
        r#"<a href="https://example.com/?utm_source=x" rel="noopener noreferrer">x</a>"#,
        r#"<p style="background:url(https://tracker.example/a.png)">x</p>"#,
        r"<style>@import url(https://fonts.example/x.css);</style>",
        r"<div><p>unclosed</div>",
        r"<!-- comment --><p>x</p>",
        r"<v:shape></v:shape>",
        r"<p class=x>unquoted</p>",
    ] {
        let scan = scan_compiled(html);
        assert!(!scan.is_clean(), "scanner must flag {html:?}");
    }
    let scan = scan_compiled(
        r#"<p>hi <a href="https://example.com/" rel="noopener noreferrer">x</a></p>"#,
    );
    assert!(scan.is_clean(), "{:?}", scan.violations);
    assert_eq!(scan.navigation_links, 1);
}

#[test]
fn differential_corpus_idempotent_and_clean() {
    // Deterministic mutation corpus over hostile fragments: every
    // output must second-scan clean and recompile byte-identically.
    let fragments = [
        "<p style=\"color:red\">text</p>",
        "<svg><math><mtext><script>x</script></mtext></math></svg>",
        "<!--[if mso]><v:shape><img src=https://t.example/p></v:shape><![endif]-->",
        "<style>@import url(https://f.example/x.css);p{cursor:url(x),auto;color:#111}</style>",
        "<a href=\"https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.com%2F%3Futm_source%3Dx\">l</a>",
        "<img src=\"hero.png\" alt=\"H\" width=\"600\">",
        "<img src=\"https://tracker.example/p.gif\" width=\"1\" height=\"1\">",
        "<form action=\"https://evil.example\"><input name=e></form>",
        "<p onclick=\"x()\" background=\"https://t.example/b.png\">y</p>",
        "<![CDATA[<script>alert(1)</script>]]>",
        "<math><annotation-xml encoding=\"text/html\"><style><img src=x onerror=y></style></annotation-xml></math>",
        "<a href=\"&#106;avascript:alert(1)\">x</a>",
        "<p style=\"background-image:image-set(url(https://t.example/a.png) 1x)\">z</p>",
        "plain &amp; text <b>bold</b>",
        "<div><span>unclosed",
        "</p></div>stray",
    ];
    let mut state: u64 = 0x5eed_2026_1230;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..20_000u32 {
        let mut html = String::new();
        let parts = 1 + (next() % 4) as usize;
        for _ in 0..parts {
            html.push_str(fragments[(next() as usize) % fragments.len()]);
        }
        // One random truncation / duplication mutation.
        match next() % 3 {
            0 => {
                let cut = (next() as usize) % (html.len() + 1);
                let mut cut = cut.min(html.len());
                while cut > 0 && !html.is_char_boundary(cut) {
                    cut -= 1;
                }
                html.truncate(cut);
            }
            1 => {
                let frag = fragments[(next() as usize) % fragments.len()];
                html.push_str(frag);
            }
            _ => {}
        }
        let ed = compile(&html, &[asset()]).unwrap_or_else(|e| panic!("round {round}: {e}"));
        let scan = scan_compiled(&ed.html);
        assert!(
            scan.is_clean(),
            "round {round} input {html:?} output {:?} violations {:?}",
            ed.html,
            scan.violations
        );
        let again = compile(&ed.html, &[asset()]).unwrap();
        assert_eq!(
            again.html, ed.html,
            "round {round} not idempotent: {html:?}"
        );
        assert_eq!(again.edition_hash_hex, ed.edition_hash_hex, "round {round}");
    }
}
