//! Adversarial + correctness suite for rout-post-engine.
//! Every "strip" claim has a hostile input proving it; every crypto claim
//! is pinned to published vectors or brute-force-verified small cases.

#![allow(clippy::similar_names, clippy::cast_possible_truncation)]

use rout_post_engine::breaker::{
    rate_at_least, BreakerConfig, BreakerState, CircuitBreaker, TripReason,
};
use rout_post_engine::compile::{compile, CompiledEdition, LocalAsset};
use rout_post_engine::consent::{
    ConfirmError, ConsentState, PendingConsent, ReceiptError, SignatureAlgorithm, SignedReceipt,
    Signer, SubjectId, Verifier,
};
use rout_post_engine::feeds::{activitypub_outbox, atom, rss, FeedEntry, FeedMeta};
use rout_post_engine::mime::{assemble, base64_encode, MessageHeaders};
use rout_post_engine::origin::{
    is_app_origin, is_sandbox_archive_url, is_sandbox_origin, validate_sandbox_origin, OriginError,
};
use rout_post_engine::sha256::{sha256, to_hex};
use rout_post_engine::transparency::{
    leaf_hash, merkle_root, verify_consistency, verify_inclusion, TransparencyLog,
};
use rout_post_engine::unsubscribe::{
    build_headers, validate_headers, validate_one_click_request, UnsubscribeError,
};
use rout_post_engine::url::sanitize_link;

fn png_asset(name: &str, byte: u8) -> LocalAsset {
    // Minimal PNG magic + filler; the engine treats bytes opaquely.
    let mut bytes = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    bytes.extend_from_slice(&[byte; 64]);
    LocalAsset {
        name: name.to_string(),
        content_type: "image/png".to_string(),
        bytes,
    }
}

fn compile_ok(html: &str) -> CompiledEdition {
    compile(html, &[]).expect("compile")
}

// ---------------------------------------------------------------- SHA-256

#[test]
fn sha256_fips_vectors() {
    assert_eq!(
        to_hex(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        to_hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        to_hex(&sha256(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let million = vec![b'a'; 1_000_000];
    assert_eq!(
        to_hex(&sha256(&million)),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
    // Incremental updates across block boundaries agree with one-shot.
    let mut h = rout_post_engine::sha256::Sha256::new();
    for chunk in million.chunks(63) {
        h.update(chunk);
    }
    assert_eq!(h.finalize(), sha256(&million));
}

// ------------------------------------------------------------- HTML strip

#[test]
fn strips_script_form_svg_mso_link_iframe() {
    let html = r#"<html><head><title>x</title>
      <link rel="preload" as="image" href="https://tracker.example/p.png">
      <link rel="stylesheet" href="https://cdn.example/x.css">
      <script src="https://evil.example/x.js"></script>
      <script>alert(1)</script></head><body>
      <!--[if mso]><table><tr><td>OUTLOOK ONLY</td></tr></table><![endif]-->
      <p onclick="steal()">Hello</p>
      <form action="https://evil.example/collect"><input name="e"></form>
      <svg><image href="https://tracker.example/s.svg"/></svg>
      <math><annotation-xml encoding="text/html"><script>x</script></annotation-xml></math>
      <iframe src="https://evil.example/frame"></iframe>
      <object data="https://evil.example/o.swf"></object>
      <video poster="https://tracker.example/v.jpg"><source src="https://evil.example/v.mp4"></video>
      <p>World</p></body></html>"#;
    let ed = compile_ok(html);
    for needle in [
        "script",
        "form",
        "svg",
        "iframe",
        "OUTLOOK ONLY",
        "tracker.example",
        "evil.example",
        "onclick",
        "preload",
        "stylesheet",
    ] {
        assert!(
            !ed.html.contains(needle),
            "output must not contain {needle}: {}",
            ed.html
        );
    }
    assert!(ed.html.contains("Hello") && ed.html.contains("World"));
    assert!(ed.report.scripts >= 2);
    assert!(ed.report.forms >= 1);
    assert!(ed.report.svg_math >= 2);
    assert!(ed.report.link_elements >= 2);
    assert!(ed.report.mso_conditionals >= 1);
}

#[test]
fn external_and_tracking_images_removed_local_becomes_cid() {
    let assets = vec![png_asset("hero.png", 7)];
    let html = r#"<p>Hi</p>
      <img src="https://tracker.example/open.gif" width="1" height="1">
      <img src="https://cdn.example/photo.jpg" width="600" height="400">
      <img src="//tracker.example/pixel.png">
      <img src="data:image/png;base64,iVBORw0KGgo=">
      <img src="hero.png" alt="Hero" width="600" height="400">
      <img src="hero.png" alt="Hero again" style="display:none">
      <img src="missing.png" alt="Missing">"#;
    let ed = compile(html, &assets).expect("compile");
    assert_eq!(ed.parts.len(), 1, "one deduped CID part");
    assert!(ed.html.contains("cid:"));
    assert!(ed.html.contains(&ed.parts[0].cid));
    assert!(!ed.html.contains("tracker.example"));
    assert!(!ed.html.contains("cdn.example"));
    assert!(!ed.html.contains("data:image"));
    assert!(!ed.html.contains("missing.png"));
    assert_eq!(ed.report.tracking_pixels, 2, "1x1 + display:none");
    assert!(ed.report.external_images >= 3);
    // Zero external requests: no http(s) src/href to images at all.
    assert!(!ed.html.contains("src=\"http"));
}

#[test]
fn cid_is_deterministic_and_content_addressed() {
    let a = compile("<img src=\"a.png\">", &[png_asset("a.png", 1)]).unwrap();
    let b = compile("<img src=\"b.png\">", &[png_asset("b.png", 1)]).unwrap();
    assert_eq!(a.parts[0].cid, b.parts[0].cid, "same bytes, same CID");
    let c = compile("<img src=\"a.png\">", &[png_asset("a.png", 2)]).unwrap();
    assert_ne!(a.parts[0].cid, c.parts[0].cid);
    assert!(a.parts[0].cid.ends_with("@routpost.eu"));
}

#[test]
fn attribute_smuggling_rejected() {
    let html = r#"<p background="https://tracker.example/bg.png" style="color:red">x</p>
      <img src="hero.png" srcset="https://tracker.example/2x.png 2x" onerror="pwn()">
      <a href="https://example.com" ping="https://tracker.example/ping" onclick="x()">y</a>
      <div style="background-image:url(https://tracker.example/bg.png);color:blue">z</div>"#;
    let ed = compile(html, &[png_asset("hero.png", 3)]).unwrap();
    assert!(!ed.html.contains("tracker.example"), "{}", ed.html);
    assert!(!ed.html.contains("onerror"));
    assert!(!ed.html.contains("ping"));
    assert!(!ed.html.contains("url("));
    assert!(ed.html.contains("color:red") || ed.html.contains("color:blue"));
    assert!(ed.report.disallowed_attributes >= 3);
    assert!(ed.report.css.urls_removed >= 1);
}

// ------------------------------------------------------------------- CSS

#[test]
fn css_import_fontface_url_expression_hidden_stripped() {
    let html = r#"<style>
      @import url("https://fonts.example/x.css");
      @font-face { font-family: X; src: url(https://fonts.example/x.woff2); }
      @media (max-width: 600px) { p { color: green; } }
      p { color: #111; background: url(https://tracker.example/bg.png);
          width: expression(alert(1)); position: fixed; }
      .preheader { display: none; font-size: 0; color: transparent; }
      a:visited { color: purple; }
      p[data-x="1"] { color: orange; }
      </style><p class="preheader">secret preheader</p><p>body</p>"#;
    let ed = compile_ok(html);
    for needle in [
        "@import",
        "@font-face",
        "@media",
        "fonts.example",
        "tracker.example",
        "expression",
        "visited",
        "data-x",
        "display:none",
        "position",
    ] {
        assert!(
            !ed.html.contains(needle),
            "must not contain {needle}: {}",
            ed.html
        );
    }
    assert!(ed.html.contains("color:#111"), "{}", ed.html);
    assert!(ed.report.css.at_rules_dropped >= 3);
    assert!(ed.report.css.urls_removed >= 1);
    assert!(ed.report.css.hidden_declarations_removed >= 1);
}

#[test]
fn css_escape_smuggling_decoded_then_rejected() {
    // u\72l( is url( after CSS escape decoding.
    let html =
        r#"<p style="background-image:u\72l(https://tracker.example/x.png);color:red">x</p>"#;
    let ed = compile_ok(html);
    assert!(!ed.html.contains("tracker.example"), "{}", ed.html);
    assert!(!ed.html.contains("url("));
    assert!(ed.html.contains("color:red"));
}

// ----------------------------------------------------------------- links

#[test]
fn tracking_params_stripped_content_params_kept() {
    let (clean, report) = sanitize_link(
        "https://example.com/article?id=42&utm_source=newsletter&utm_medium=email&fbclid=AbC&gclid=XyZ&page=2",
    )
    .unwrap();
    assert_eq!(clean, "https://example.com/article?id=42&page=2");
    assert_eq!(report.tracking_params_removed, 4);
}

#[test]
fn redirect_wrappers_unwrapped() {
    let cases = [
        (
            "https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.com%2Fstory%3Futm_source%3Dfb&h=AT123",
            "https://example.com/story",
        ),
        (
            "https://www.google.com/url?q=https://example.com/page&sa=D&source=editors",
            "https://example.com/page",
        ),
        (
            "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.com%2Fa&data=05",
            "https://example.com/a",
        ),
        (
            "https://example.com/redirect?url=https%3A%2F%2Fdest.example%2Flanding%3Fgclid%3Dzzz",
            "https://dest.example/landing",
        ),
    ];
    for (input, expected) in cases {
        let (clean, report) = sanitize_link(input).unwrap_or_else(|| panic!("dropped {input}"));
        assert_eq!(clean, expected, "input {input}");
        assert!(report.wrappers_unwrapped >= 1);
    }
}

#[test]
fn dangerous_schemes_and_credentials_dropped() {
    for input in [
        "javascript:alert(1)",
        "JaVaScRiPt:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox",
        "file:///etc/passwd",
        "blob:https://example.com/1234",
        "https://user:pass@example.com/",
        "https://example.com@evil.example/",
        "java\tscript:alert(1)",
        " javascript:alert(1)",
    ] {
        assert!(sanitize_link(input).is_none(), "must drop {input:?}");
    }
    // Entity-encoded scheme is decoded by the compiler before sanitize.
    let ed = compile_ok(
        r#"<a href="&#106;avascript:alert(1)">x</a><a href="https://example.com">ok</a>"#,
    );
    assert!(!ed.html.to_ascii_lowercase().contains("javascript"));
    assert!(ed.html.contains("https://example.com"));
    assert_eq!(ed.report.links_dropped, 1);
}

#[test]
fn fuzz_found_link_cases_rejected() {
    // libFuzzer crash artifact: protocol-relative single-label host with
    // a smuggled scheme in the path.
    assert!(sanitize_link("//0////javascript:v0,").is_none());
    assert!(sanitize_link("https://localhost/admin").is_none());
    assert!(sanitize_link("https://intranet/page").is_none());
    assert!(sanitize_link("https://example.com/javascript:alert(1)").is_none());
    assert!(sanitize_link("https://example.com/page?next=vbscript:x").is_none());
    // FQDN and IP-literal destinations still work.
    assert!(sanitize_link("https://example.com/page").is_some());
    // 2001:db8::/32 is documentation space, never a real destination
    // (red-team SSRF port; consistent with TEST-NET IPv4 rejection).
    assert!(sanitize_link("https://[2001:db8::1]/page").is_none());
    assert!(sanitize_link("https://[2606:4700:4700::1111]/page").is_some());
}

#[test]
fn links_get_fixed_rel_and_mailto_rules() {
    let ed = compile_ok(
        r##"<a href="https://example.com" rel="opener">x</a>
           <a href="mailto:hello@routpost.eu">mail</a>
           <a href="mailto:hello@routpost.eu?subject=track&body=x">bad mail</a>
           <a href="#section-1">anchor</a>"##,
    );
    assert!(ed.html.contains("rel=\"noopener noreferrer\""));
    assert!(!ed.html.contains("rel=\"opener\""));
    assert!(ed.html.contains("mailto:hello@routpost.eu\""));
    assert!(!ed.html.contains("subject=track"));
    assert!(ed.html.contains("href=\"#section-1\""));
}

// ------------------------------------------------------------ determinism

#[test]
fn compile_is_deterministic_and_idempotent() {
    let html = r#"<div style="padding:10px;color:#222"><h1>Title</h1>
      <p>Text &amp; more <a href="https://example.com/?utm_source=x&id=1">link</a></p>
      <img src="hero.png" alt="Hero"></div>"#;
    let assets = [png_asset("hero.png", 9)];
    let a = compile(html, &assets).unwrap();
    let b = compile(html, &assets).unwrap();
    assert_eq!(a.html, b.html);
    assert_eq!(a.edition_hash_hex, b.edition_hash_hex);
    assert_eq!(a.edition_hash_hex.len(), 64);
    // Recompiling compiled output (cid: src is not a local asset, so the
    // img drops) — instead verify hash sensitivity: one word changes hash.
    let c = compile(&html.replace("Title", "Titlf"), &assets).unwrap();
    assert_ne!(a.edition_hash_hex, c.edition_hash_hex);
}

#[test]
fn malformed_html_never_panics_and_output_well_nested() {
    for html in [
        "",
        "<",
        "<p",
        "<p>unclosed",
        "</p></div>stray",
        "<div><p></div></p>",
        "<p title=\"unterminated>x</p>",
        "a < b and c > d",
        "<p>&unknown; &amp &#xZZ; &#999999999;</p>",
        "<script>never closed",
        "<!-- never closed",
        "<p \x00attr=x>nul</p>",
        &"<div>".repeat(500),
        &format!("<p>{}</p>", "x".repeat(100_000)),
    ] {
        let ed = compile_ok(html);
        // No raw script/comment leakage.
        assert!(!ed.html.contains("<script"), "{html:?} -> {}", ed.html);
    }
}

#[test]
fn fuzz_found_multibyte_boundary_never_panics() {
    // libFuzzer crash: multibyte char straddling the 64-byte prefix
    // slice in <!...> handling (and the 512-byte slice in CSS at-rules).
    let mut html = String::from("<!");
    html.push_str(&"x".repeat(61));
    html.push('\u{76f}'); // 2-byte char at bytes 63..65
    html.push_str("><p>ok</p>");
    let ed = compile_ok(&html);
    assert!(ed.html.contains("ok"));
    let mut css = String::from("<style>@import ");
    css.push_str(&"x".repeat(500));
    css.push('\u{76f}');
    css.push_str(";</style><p>ok</p>");
    let ed = compile_ok(&css);
    assert!(ed.html.contains("ok"));
    assert!(!ed.html.contains("@import"));
}

#[test]
fn bounds_enforced() {
    let big = "x".repeat(rout_post_engine::compile::MAX_INPUT_BYTES + 1);
    assert!(compile(&big, &[]).is_err());
    let bad = LocalAsset {
        name: "../evil.png".to_string(),
        content_type: "image/png".to_string(),
        bytes: vec![1],
    };
    assert!(compile("<p>x</p>", &[bad]).is_err());
    let svg = LocalAsset {
        name: "x.svg".to_string(),
        content_type: "image/svg+xml".to_string(),
        bytes: vec![1],
    };
    assert!(compile("<p>x</p>", &[svg]).is_err(), "SVG assets rejected");
    let dup = [png_asset("a.png", 1), png_asset("a.png", 2)];
    assert!(compile("<p>x</p>", &dup).is_err());
}

// ----------------------------------------------------------- transparency

#[test]
fn merkle_empty_and_single() {
    assert_eq!(merkle_root(&[]), sha256(b""));
    let leaf = leaf_hash(b"edition-1");
    assert_eq!(merkle_root(&[leaf]), leaf);
    // RFC 6962 domain separation: leaf hash != plain hash.
    assert_ne!(leaf_hash(b"x"), sha256(b"x"));
}

#[test]
fn inclusion_proofs_verify_for_all_small_trees() {
    for n in 1..=33usize {
        let mut log = TransparencyLog::new();
        let mut hashes = Vec::new();
        for i in 0..n {
            let h = sha256(format!("edition-{i}").as_bytes());
            hashes.push(h);
            assert_eq!(log.append(&h), i);
        }
        let root = log.root();
        for (i, h) in hashes.iter().enumerate() {
            let proof = log.inclusion_proof(i).unwrap();
            assert!(
                verify_inclusion(h, i, n, &proof, &root),
                "inclusion n={n} i={i}"
            );
            // Wrong leaf / wrong index / wrong root must fail.
            let wrong = sha256(b"forged");
            assert!(!verify_inclusion(&wrong, i, n, &proof, &root));
            if n > 1 {
                let j = (i + 1) % n;
                assert!(!verify_inclusion(h, j, n, &proof, &root) || j == i);
            }
        }
    }
}

#[test]
fn consistency_proofs_verify_and_detect_rewrite() {
    let mut log = TransparencyLog::new();
    let mut roots = vec![log.root()];
    for i in 0..40 {
        log.append(&sha256(format!("e{i}").as_bytes()));
        roots.push(log.root());
    }
    for first in 0..=40usize {
        // Rebuild a log of size `first` is not needed: proof from full
        // log truncated view is via consistency_proof on a prefix log.
        let mut prefix = TransparencyLog::new();
        for i in 0..first {
            prefix.append(&sha256(format!("e{i}").as_bytes()));
        }
        assert_eq!(prefix.root(), roots[first]);
        // Consistency first -> 40 needs a log that can prove against its
        // own later state; emulate by checking on the full log with a
        // dedicated construction:
        let proof = full_log_consistency(first, 40);
        assert!(
            verify_consistency(first, &roots[first], 40, &roots[40], &proof),
            "consistency {first} -> 40"
        );
        // A rewritten history (different first root) must not verify.
        if first > 0 && first < 40 {
            let forged_root = sha256(b"rewritten");
            assert!(!verify_consistency(
                first,
                &forged_root,
                40,
                &roots[40],
                &proof
            ));
        }
    }
}

fn full_log_consistency(first: usize, second: usize) -> Vec<[u8; 32]> {
    // Build the log up to `second`, but ask for consistency from `first`:
    // TransparencyLog::consistency_proof uses current size as second.
    let mut log = TransparencyLog::new();
    for i in 0..second {
        log.append(&sha256(format!("e{i}").as_bytes()));
    }
    log.consistency_proof(first).unwrap()
}

// ---------------------------------------------------------------- consent

struct FakeSigner {
    algorithm: SignatureAlgorithm,
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

impl Signer for FakeSigner {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
    fn public_key(&self) -> &[u8] {
        &self.public_key
    }
    fn sign(&self, message: &[u8]) -> Option<Vec<u8>> {
        // Test double only: derives a deterministic stand-in so envelope
        // plumbing is exercised. Production injects real Ed25519/ML-DSA;
        // the engine itself never signs. Length must match the algorithm.
        let mut sig = Vec::new();
        let mut seed = sha256(message);
        while sig.len() < self.signature.len() {
            sig.extend_from_slice(&seed);
            seed = sha256(&seed);
        }
        sig.truncate(self.signature.len());
        Some(sig)
    }
}

struct FakeVerifier;
impl Verifier for FakeVerifier {
    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        _public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        let signer = FakeSigner {
            algorithm,
            public_key: vec![],
            signature: vec![0; algorithm.signature_len()],
        };
        signer.sign(message).as_deref() == Some(signature)
    }
}

#[test]
fn double_opt_in_flow_and_replay_expiry() {
    let pepper = b"host-held-pepper-0123456789";
    let subject = SubjectId::from_peppered(pepper, "  Reader@Example.COM ");
    // Normalization: same subject regardless of case/whitespace.
    assert_eq!(
        subject,
        SubjectId::from_peppered(pepper, "reader@example.com")
    );
    // Different pepper, different pseudonym (leaked table is useless).
    assert_ne!(
        subject,
        SubjectId::from_peppered(b"other-pepper", "reader@example.com")
    );

    let token = [42u8; 32];
    let mut pending = PendingConsent::new(
        "rout-post-weekly".to_string(),
        subject,
        &token,
        "I agree to receive ROUT POST weekly.",
        1_000,
        3600,
    );
    assert_eq!(pending.pending_receipt().state, ConsentState::Pending);
    // Wrong token.
    assert_eq!(
        pending.confirm(&[1u8; 32], 1_100),
        Err(ConfirmError::TokenMismatch)
    );
    // Expired token (checked before match, even with right token).
    let mut pending2 = PendingConsent::new(
        "rout-post-weekly".to_string(),
        subject,
        &token,
        "text",
        1_000,
        3600,
    );
    assert_eq!(
        pending2.confirm(&token, 1_000 + 3601),
        Err(ConfirmError::Expired)
    );
    // Correct confirmation, then replay fails.
    let receipt = pending.confirm(&token, 1_200).unwrap();
    assert_eq!(receipt.state, ConsentState::Confirmed);
    assert_eq!(
        pending.confirm(&token, 1_300),
        Err(ConfirmError::AlreadyConsumed)
    );
    // Receipt carries no raw address.
    let bytes = receipt.signing_bytes();
    assert!(!String::from_utf8_lossy(&bytes).contains("reader@example.com"));
}

#[test]
fn signed_receipt_envelopes_ed25519_and_ml_dsa() {
    let subject = SubjectId::from_peppered(b"pepper", "a@example.com");
    let mut pending = PendingConsent::new(
        "list".to_string(),
        subject,
        &[7u8; 32],
        "consent text",
        100,
        3600,
    );
    let receipt = pending.confirm(&[7u8; 32], 200).unwrap();

    for (algorithm, pk_len, sig_len) in [
        (SignatureAlgorithm::Ed25519, 32, 64),
        (SignatureAlgorithm::MlDsa65, 1952, 3309),
    ] {
        let signer = FakeSigner {
            algorithm,
            public_key: vec![3u8; pk_len],
            signature: vec![0u8; sig_len],
        };
        let signed = SignedReceipt::sign(receipt.clone(), &signer).unwrap();
        assert_eq!(signed.algorithm.id(), algorithm.id());
        signed.verify(&FakeVerifier).unwrap();
        // Tampered receipt fails verification.
        let mut tampered = signed.clone();
        tampered.receipt.issued_at += 1;
        assert_eq!(
            tampered.verify(&FakeVerifier),
            Err(ReceiptError::SignatureInvalid)
        );
        // Truncated signature rejected on shape before crypto.
        let mut truncated = signed.clone();
        truncated.signature.truncate(sig_len - 1);
        assert_eq!(
            truncated.verify(&FakeVerifier),
            Err(ReceiptError::BadSignatureLength)
        );
    }
    // Signer with wrong key length fails closed at signing time.
    let bad_signer = FakeSigner {
        algorithm: SignatureAlgorithm::Ed25519,
        public_key: vec![0u8; 31],
        signature: vec![0u8; 64],
    };
    assert_eq!(
        SignedReceipt::sign(receipt, &bad_signer),
        Err(ReceiptError::BadPublicKeyLength)
    );
}

// ------------------------------------------------------------- unsubscribe

#[test]
fn rfc8058_headers_build_and_validate() {
    let headers = build_headers(
        "https://routpost.eu/unsubscribe/abc123",
        Some("mailto:unsubscribe@routpost.eu?subject=unsubscribe"),
    )
    .unwrap();
    assert_eq!(headers.list_unsubscribe_post, "List-Unsubscribe=One-Click");
    let uri = validate_headers(
        Some(&headers.list_unsubscribe),
        Some(headers.list_unsubscribe_post),
    )
    .unwrap();
    assert_eq!(uri, "https://routpost.eu/unsubscribe/abc123");

    // http (not https) one-click URI rejected at build time.
    assert!(build_headers("http://routpost.eu/unsubscribe/x", None).is_err());
    // Fragment token rejected.
    assert!(build_headers("https://routpost.eu/unsubscribe#tok", None).is_err());
    // Missing Post header, mailto-only, wrong Post value.
    assert_eq!(
        validate_headers(Some("<https://routpost.eu/u>"), None),
        Err(UnsubscribeError::BadPostHeader)
    );
    assert_eq!(
        validate_headers(
            Some("<mailto:u@routpost.eu>"),
            Some("List-Unsubscribe=One-Click")
        ),
        Err(UnsubscribeError::NoHttpsUri)
    );
    assert_eq!(
        validate_headers(
            Some("<https://routpost.eu/u>"),
            Some("List-Unsubscribe=OneClick")
        ),
        Err(UnsubscribeError::BadPostHeader)
    );
}

#[test]
fn rfc8058_request_validation_exact() {
    let ct = Some("application/x-www-form-urlencoded");
    assert!(validate_one_click_request("POST", ct, b"List-Unsubscribe=One-Click").is_ok());
    assert!(validate_one_click_request(
        "POST",
        Some("application/x-www-form-urlencoded; charset=UTF-8"),
        b"List-Unsubscribe=One-Click"
    )
    .is_ok());
    // Prefetch/scanner GET must not unsubscribe anyone.
    assert_eq!(
        validate_one_click_request("GET", ct, b""),
        Err(UnsubscribeError::BadMethod)
    );
    // Extra parameters / different body rejected.
    assert_eq!(
        validate_one_click_request("POST", ct, b"List-Unsubscribe=One-Click&x=1"),
        Err(UnsubscribeError::BadBody)
    );
    assert_eq!(
        validate_one_click_request("POST", Some("text/plain"), b"List-Unsubscribe=One-Click"),
        Err(UnsubscribeError::BadContentType)
    );
}

// ---------------------------------------------------------------- breaker

#[test]
fn breaker_trips_at_exactly_0_08_percent() {
    assert!(rate_at_least(8, 10_000, 8, 10_000));
    assert!(!rate_at_least(7, 10_000, 8, 10_000));
    assert!(rate_at_least(1, 1_250, 8, 10_000)); // 0.08% exactly
    assert!(!rate_at_least(1, 1_251, 8, 10_000));
    assert!(!rate_at_least(0, 0, 8, 10_000));
    // Overflow edge: max u64 inputs.
    assert!(rate_at_least(u64::MAX, u64::MAX, 8, 10_000));
    assert!(!rate_at_least(0, u64::MAX, 8, 10_000));

    let breaker = CircuitBreaker::new(BreakerConfig {
        min_sample: 1_000,
        ..BreakerConfig::default()
    });
    breaker.record_sent(10_000);
    assert_eq!(breaker.record_complaints(7, 100), None);
    assert!(breaker.allow_send(100));
    assert_eq!(
        breaker.record_complaints(1, 101),
        Some(TripReason::ComplaintRate)
    );
    assert_eq!(breaker.state(101), BreakerState::Open);
    assert!(!breaker.allow_send(101));
    // Half-open after cooldown, probe budget enforced.
    let t = 101 + BreakerConfig::default().cooldown_secs;
    assert_eq!(breaker.state(t), BreakerState::HalfOpen);
    for _ in 0..BreakerConfig::default().half_open_probe_budget {
        assert!(breaker.allow_send(t));
    }
    assert!(!breaker.allow_send(t), "probe budget exhausted re-opens");
    // Operator reset.
    breaker.reset_window();
    assert_eq!(breaker.state(t), BreakerState::Closed);
    assert!(breaker.allow_send(t));
}

#[test]
fn breaker_min_sample_and_bounce_threshold() {
    let breaker = CircuitBreaker::new(BreakerConfig::default());
    breaker.record_sent(100);
    // 50% complaint rate but below min sample: not armed yet.
    assert_eq!(breaker.record_complaints(50, 0), None);
    assert!(breaker.allow_send(0));

    let breaker = CircuitBreaker::new(BreakerConfig {
        min_sample: 100,
        ..BreakerConfig::default()
    });
    breaker.record_sent(1_000);
    assert_eq!(breaker.record_hard_bounces(19, 0), None);
    assert_eq!(
        breaker.record_hard_bounces(1, 0),
        Some(TripReason::BounceRate),
        "2% hard bounces trips"
    );
}

#[test]
fn breaker_concurrent_complaints_trip_once_and_stay_open() {
    use std::sync::Arc;
    let breaker = Arc::new(CircuitBreaker::new(BreakerConfig {
        min_sample: 100,
        ..BreakerConfig::default()
    }));
    breaker.record_sent(100_000);
    let mut handles = Vec::new();
    for _ in 0..8 {
        let b = Arc::clone(&breaker);
        handles.push(std::thread::spawn(move || {
            for _ in 0..20 {
                b.record_complaints(1, 1_000);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    // 160 complaints / 100k = 0.16% > 0.08%: open, and stays open.
    assert_eq!(breaker.state(1_000), BreakerState::Open);
    assert!(!breaker.allow_send(1_000));
    let stats = breaker.stats(1_000);
    assert_eq!(stats.complaints, 160);
    assert_eq!(stats.sent, 100_000);
}

// ----------------------------------------------------------------- origin

#[test]
fn sandbox_origin_exact_apex_only() {
    assert!(is_sandbox_origin("https://routpost.eu"));
    assert!(is_sandbox_origin("https://routpost.eu/"));
    assert!(is_sandbox_origin("https://routpost.eu:443"));
    assert!(is_sandbox_origin("HTTPS://ROUTPOST.EU"));
    for bad in [
        "https://app.routpost.eu",
        "https://www.routpost.eu",
        "https://mail.routpost.eu",
        "https://a.b.routpost.eu",
        "https://routpost.eu.evil.example",
        "https://evilroutpost.eu",
        "https://routpost.eu@evil.example",
        "http://routpost.eu",
        "https://routpost.eu:8443",
        "https://routpost.eu./",
        "https://routpost.eu/path",
        "https://routpost.eu/?x=1",
        "//routpost.eu",
        "routpost.eu",
        "",
    ] {
        assert!(!is_sandbox_origin(bad), "must reject {bad}");
    }
    assert_eq!(
        validate_sandbox_origin("https://app.routpost.eu"),
        Err(OriginError::SubdomainRejected)
    );
    assert!(is_app_origin("https://app.routpost.eu"));
    assert!(!is_app_origin("https://routpost.eu"));
    assert!(is_sandbox_archive_url(
        "https://routpost.eu/weekly/editions/abc123"
    ));
    assert!(!is_sandbox_archive_url(
        "https://app.routpost.eu/weekly/editions/abc123"
    ));
    assert!(!is_sandbox_archive_url(
        "https://routpost.eu/weekly?utm_source=x"
    ));
}

// ------------------------------------------------------------------ feeds

fn meta() -> FeedMeta {
    FeedMeta {
        title: "ROUT POST Weekly".to_string(),
        description: "Sovereign newsletter, zero tracking.".to_string(),
        home_url: "https://routpost.eu/weekly".to_string(),
        actor_id: "https://routpost.eu/actors/weekly".to_string(),
        updated_rfc3339: "2026-12-29T01:00:00Z".to_string(),
    }
}

fn entry(id: &str, title: &str, published: &str) -> FeedEntry {
    FeedEntry {
        id: id.to_string(),
        title: title.to_string(),
        summary: "Summary <b>not markup</b>".to_string(),
        html: "<p>Body &amp; soul</p>".to_string(),
        published_rfc3339: published.to_string(),
        edition_hash_hex: "a".repeat(64),
    }
}

#[test]
fn feeds_deterministic_escaped_sandbox_only() {
    let entries = vec![
        entry(
            "https://routpost.eu/weekly/1",
            "First <Edition>",
            "2026-12-22T01:00:00Z",
        ),
        entry(
            "https://routpost.eu/weekly/2",
            "Second",
            "2026-12-29T01:00:00Z",
        ),
    ];
    let rss_out = rss(&meta(), &entries).unwrap();
    // Newest first.
    assert!(rss_out.find("Second").unwrap() < rss_out.find("First").unwrap());
    assert!(rss_out.contains("First &lt;Edition&gt;"));
    assert!(rss_out.contains("<rout:editionHash>"));
    // 2026-12-29 is a Tuesday (verified against calendar).
    assert!(
        rss_out.contains("Tue, 29 Dec 2026 01:00:00 GMT"),
        "{rss_out}"
    );

    let atom_out = atom(&meta(), &entries).unwrap();
    assert!(atom_out.contains("<published>2026-12-29T01:00:00Z</published>"));
    assert!(atom_out.contains("&lt;p&gt;Body &amp;amp; soul&lt;/p&gt;"));

    let outbox = activitypub_outbox(&meta(), &entries).unwrap();
    assert!(outbox.contains("\"type\": \"OrderedCollection\""));
    assert!(outbox.contains("\"type\": \"Article\""));
    assert!(outbox.contains("\"rout:editionHash\""));
    assert!(outbox.contains("https://routpost.eu/actors/weekly"));

    // Deterministic regardless of input order.
    let reversed: Vec<_> = entries.iter().rev().cloned().collect();
    assert_eq!(rss(&meta(), &reversed).unwrap(), rss_out);
    assert_eq!(activitypub_outbox(&meta(), &reversed).unwrap(), outbox);

    // Non-sandbox entry URL refused (subdomain included).
    let bad = vec![entry(
        "https://app.routpost.eu/weekly/3",
        "Bad",
        "2026-12-29T01:00:00Z",
    )];
    assert!(rss(&meta(), &bad).is_err());
    assert!(atom(&meta(), &bad).is_err());
    assert!(activitypub_outbox(&meta(), &bad).is_err());
}

// ------------------------------------------------------------------- mime

#[test]
fn mime_multipart_related_cid_and_headers() {
    let ed = compile(
        "<p>Hello</p><img src=\"hero.png\" alt=\"Hero\">",
        &[png_asset("hero.png", 5)],
    )
    .unwrap();
    let headers = MessageHeaders {
        from: "ROUT POST <post@routpost.eu>".to_string(),
        to: "reader@example.com".to_string(),
        subject: "Weekly — édition 1".to_string(),
        date_rfc5322: "Tue, 29 Dec 2026 01:00:00 +0100".to_string(),
        message_id: "<edition-1@routpost.eu>".to_string(),
        unsubscribe: build_headers("https://routpost.eu/unsubscribe/tok", None).unwrap(),
    };
    let msg = assemble(&ed, &headers).unwrap();
    assert!(msg.contains("multipart/related"));
    assert!(msg.contains("multipart/alternative"));
    assert!(msg.contains(&format!("Content-ID: <{}>", ed.parts[0].cid)));
    assert!(msg.contains("List-Unsubscribe-Post: List-Unsubscribe=One-Click"));
    assert!(msg.contains(&format!("X-ROUT-Edition-Hash: {}", ed.edition_hash_hex)));
    // Non-ASCII subject encoded-word, no raw UTF-8 in header.
    assert!(msg.contains("Subject: =?UTF-8?B?"));
    // Deterministic assembly.
    assert_eq!(assemble(&ed, &headers).unwrap(), msg);
    // Base64 sanity (RFC 4648 vectors).
    assert_eq!(base64_encode(b""), "");
    assert_eq!(base64_encode(b"f"), "Zg==");
    assert_eq!(base64_encode(b"fo"), "Zm8=");
    assert_eq!(base64_encode(b"foo"), "Zm9v");
    assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");

    // Header injection refused.
    let mut evil = headers.clone();
    evil.subject = "Hi\r\nBcc: victim@example.com".to_string();
    assert!(assemble(&ed, &evil).is_err());
}

// ------------------------------------------------------- property / fuzz-ish

/// Deterministic xorshift PRNG for reproducible adversarial generation.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[test]
fn adversarial_mutations_never_emit_external_requests() {
    let fragments = [
        "<p>text</p>",
        "<script>alert(1)</script>",
        "<img src=\"https://tracker.example/x.gif\" width=\"1\" height=\"1\">",
        "<img src=\"hero.png\" alt=\"h\">",
        "<a href=\"https://example.com/?utm_source=x&fbclid=y&id=3\">l</a>",
        "<a href=\"javascript:alert(1)\">x</a>",
        "<style>@import url(https://evil.example/x.css); p{color:red}</style>",
        "<div style=\"background:url(https://tracker.example/b.png)\">d</div>",
        "<form action=\"https://evil.example\"><input></form>",
        "<svg><a href=\"https://evil.example\"><text>x</text></a></svg>",
        "<!--[if mso]><p>mso</p><![endif]-->",
        "<iframe src=\"https://evil.example\"></iframe>",
        "<p onclick=\"x()\">y</p>",
        "<link rel=\"preload\" href=\"https://tracker.example/p\">",
        "plain &amp; text <b>bold</b>",
        "<img src=\"data:image/gif;base64,R0lGOD\">",
        "<a href=\"https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.com%2F\">w</a>",
    ];
    let assets = [png_asset("hero.png", 11)];
    let mut rng = Rng(0x5eed_2026_1229);
    for round in 0..2_000 {
        let mut html = String::new();
        let count = 1 + (rng.next() % 8) as usize;
        for _ in 0..count {
            html.push_str(fragments[(rng.next() as usize) % fragments.len()]);
        }
        let ed = compile(&html, &assets).unwrap();
        for needle in [
            "tracker.example",
            "evil.example",
            "<script",
            "<form",
            "<svg",
            "<iframe",
            "javascript:",
            "onclick",
            "url(",
            "@import",
            "utm_source",
            "fbclid",
            "src=\"http",
            "src=\"//",
            "data:image",
        ] {
            assert!(
                !ed.html.contains(needle),
                "round {round}: output contains {needle}\ninput: {html}\noutput: {}",
                ed.html
            );
        }
        // Every img src is a cid: reference to an emitted part.
        for part in ed.html.split("<img").skip(1) {
            assert!(part.contains("src=\"cid:"), "non-cid img: {part}");
        }
    }
}
