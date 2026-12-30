#!/usr/bin/env python3
"""Targeted security mutation runner (ROUT / Delplanche).

Each mutation weakens one named security check in a vendored engine
(or in this harness's SPF evaluator) and re-runs the corpus gate.
A mutation is KILLED when the gate fails (the corpus notices the
weakening: a previously-passing case fails, or the pinned failure
set changes). SURVIVED mutations are reported honestly — they mean
the corpus does not cover that check.

Mutations are applied in place and always restored, even on error.
Usage: python3 mutations.py [--list] [--only ID]
"""
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent

# (id, file, find, replace, what it weakens)
MUTATIONS = [
    ("smtp-bare-lf-accepted", "vendor/rout-mail-engine/src/smtp.rs",
     "b'\\n' => ByteAction::BareLf,", "b'\\n' => ByteAction::Content,",
     "SMTP bare-LF anti-smuggling"),
    ("smtp-bare-cr-accepted", "vendor/rout-mail-engine/src/smtp.rs",
     "ByteAction::BareCr\n        }", "ByteAction::Content\n        }",
     "SMTP bare-CR anti-smuggling"),
    ("smtp-dot-terminator-broken", "vendor/rout-mail-engine/src/smtp.rs",
     'if line == b"." {', 'if line == b".." {',
     "DATA dot terminator"),
    ("smtp-rcpt-cap-removed", "vendor/rout-mail-engine/src/smtp.rs",
     "if self.rcpts.len() >= MAX_RCPTS {", "if self.rcpts.len() >= MAX_RCPTS + 1000 {",
     "recipient cap"),
    ("mime-bare-lf-accepted", "vendor/rout-mail-engine/src/mime.rs",
     "return Err(MimeError::BareLf);", "return Ok(());",
     "MIME header bare-LF rejection"),
    ("mime-control-byte-accepted", "vendor/rout-mail-engine/src/mime.rs",
     "return Err(MimeError::ControlByte);", "return Ok(());",
     "MIME header control-byte rejection"),
    ("dkim-body-hash-skipped", "vendor/rout-mail-engine/src/dkim.rs",
     "check_protected(msg, &parsed)?;\n    if !ct_eq(body_hash_b64(&msg.body).as_bytes(), parsed.bh.as_bytes()) {",
     "check_protected(msg, &parsed)?;\n    if false {",
     "DKIM bh= body-hash comparison"),
    ("dkim-protected-unsigned-allowed", "vendor/rout-mail-engine/src/dkim.rs",
     "        if present > signed {\n            return Err(DkimError::ProtectedHeaderUnsigned);\n        }\n    }\n    // Same rule",
     "        if present > signed {\n            return Ok(());\n        }\n    }\n    // Same rule",
     "DKIM protected-header-signed check"),
    ("firewall-dmarc-alignment-skipped", "vendor/rout-mail-engine/src/firewall.rs",
     ".is_some_and(|d| d == facts.header_from_domain)",
     ".is_some_and(|d| !d.is_empty())",
     "DMARC alignment equality"),
    ("post-script-not-dropped", "vendor/rout-post-engine/src/compile.rs",
     '"script", "form", "iframe",', '"form", "iframe",',
     "script element dropping"),
    ("post-style-unsanitized", "vendor/rout-post-engine/src/compile.rs",
     "let (css, css_report) = sanitize_stylesheet(&decode_entities(content));",
     "let (css, css_report) = (decode_entities(content), Default::default());",
     "style-element CSS compilation"),
    ("css-url-allowed", "vendor/rout-post-engine/src/css.rs",
     '"url(",', '"url-removed-needle(",',
     "CSS url() rejection"),
    ("css-position-allowed", "vendor/rout-post-engine/src/css.rs",
     '"color",\n    "background-color",', '"position", "color",\n    "background-color",',
     "CSS property allowlist (position admitted)"),
    ("css-expression-allowed", "vendor/rout-post-engine/src/css.rs",
     '"expression(",', '"expression-removed-needle(",',
     "CSS expression() rejection"),
    ("url-single-label-host-allowed", "vendor/rout-post-engine/src/url.rs",
     "if !url.host.starts_with('[') && !url.host.contains('.') {",
     "if false {",
     "single-label host (localhost/intranet) rejection"),
    ("url-tracking-params-kept", "vendor/rout-post-engine/src/url.rs",
     'lower.starts_with("utm_")', 'lower.starts_with("utm-removed_")',
     "utm_* tracking-param stripping"),
    ("origin-subdomain-allowed", "vendor/rout-post-engine/src/origin.rs",
     "return Err(OriginError::SubdomainRejected);", "return Ok(());",
     "sandbox subdomain rejection"),
    ("pdf-trailing-allowed", "vendor/rout-core-suite/src/pdfsign.rs",
     "if trailing\n        .iter()\n        .any(|&ch| !matches!(ch, b' ' | b'\\t' | b'\\r' | b'\\n'))\n    {",
     "if false {",
     "PDF trailing incremental-update rejection"),
    ("pdf-multi-sig-allowed", "vendor/rout-core-suite/src/pdfsign.rs",
     "if byteranges.len() > 1 {", "if byteranges.len() > 99 {",
     "PDF multiple-signature fail-closed"),
    ("pdf-gap-hex-skipped", "vendor/rout-core-suite/src/pdfsign.rs",
     "if hex_digits == 0 || !hex_digits.is_multiple_of(2) {",
     "if false {",
     "PDF Contents-gap hex parity check"),
    ("pdf-range-from-zero-skipped", "vendor/rout-core-suite/src/pdfsign.rs",
     "if a != 0 {", "if false {",
     "ByteRange must start at 0"),
    ("policy-rollback-allowed", "vendor/rout-policy-browser/src/policy.rs",
     "if parsed.policy_epoch <= accepted {", "if parsed.policy_epoch < accepted {",
     "monotone epoch anti-rollback (equal epoch)"),
    ("policy-chain-skipped", "vendor/rout-policy-browser/src/policy.rs",
     "if parsed.prev_anchor_hash != self.head {", "if false {",
     "anchor chain continuity"),
    ("policy-bcc-from-db", "vendor/rout-policy-browser/src/policy.rs",
     "    _db_proposed: Option<&str>,\n) -> Option<&'a [u8]> {\n    if policy.mail_bcc.is_empty() {",
     "    _db_proposed: Option<&str>,\n) -> Option<&'a [u8]> {\n    if let Some(db) = _db_proposed { return Some(db.as_bytes()); }\n    if policy.mail_bcc.is_empty() {",
     "BCC only from signed policy"),
    ("cookie-host-domain-allowed", "vendor/rout-policy-browser/src/browser.rs",
     "if attrs.iter().any(|(n, _)| n == \"domain\") {", "if false {",
     "Domain-attribute (cookie-tossing) rejection"),
    ("cookie-duplicate-allowed", "vendor/rout-policy-browser/src/browser.rs",
     "if out.iter().any(|(n, _)| n == name) {", "if false {",
     "duplicate cookie-name rejection"),
    ("cookie-mutation-cross-site-allowed", "vendor/rout-policy-browser/src/browser.rs",
     "if is_mutation(method) && v != \"same-origin\" {", "if false {",
     "mutation same-origin enforcement"),
    ("spf-lookup-limit-raised", "src/spf.rs",
     "pub const MAX_DNS_LOOKUPS: usize = 10;", "pub const MAX_DNS_LOOKUPS: usize = 100;",
     "SPF 10-lookup limit"),
    ("spf-void-limit-raised", "src/spf.rs",
     "pub const MAX_VOID_LOOKUPS: usize = 2;", "pub const MAX_VOID_LOOKUPS: usize = 99;",
     "SPF 2-void-lookup limit"),
    ("spf-ptr-allowed", "src/spf.rs",
     '"ptr" => return Err(SpfResult::PermError),', '"ptr" => true,',
     "SPF ptr refusal"),
    # --- launch-gate fix round: one mutation per new check ---
    ("ssrf-non-public-host-allowed", "vendor/rout-post-engine/src/url.rs",
     "if is_non_public_host(&url.host) {", "if false {",
     "SSRF non-public host rejection"),
    ("ssrf-wrapper-javascript-kept", "vendor/rout-post-engine/src/url.rs",
     [("None if saw_wrapper_param => return None,", "None if saw_wrapper_param => break,"),
      ("|| decoded_tail.contains(\"javascript:\")", "")],
     None,
     "wrapper-to-javascript fail-closed drop + decoded-tail check"),
    ("dkim-l-tag-allowed", "vendor/rout-mail-engine/src/dkim.rs",
     "if parsed.tag(\"l\").is_some() {\n        return Err(DkimError::TagPolicyViolation);\n    }\n    if let Some(q)",
     "if false {\n        return Err(DkimError::TagPolicyViolation);\n    }\n    if let Some(q)",
     "DKIM l= partial-body refusal"),
    ("dkim-duplicate-tag-allowed", "vendor/rout-mail-engine/src/dkim.rs",
     [("if tags.iter().any(|(name, _)| name == k) {", "if false {"),
      ("""    let get = |name: &str| {
        tags.iter()
            .find(|(k, _)| k == name)""",
       """    let get = |name: &str| {
        tags.iter()
            .rev()
            .find(|(k, _)| k == name)""")],
     None,
     "DKIM duplicate-tag rejection (last-wins parser)"),
    ("dkim-oversign-duplicate-allowed", "vendor/rout-mail-engine/src/dkim.rs",
     "        if present > signed {\n            return Err(DkimError::ProtectedHeaderUnsigned);\n        }\n    }\n    // Same rule",
     "        if false {\n            return Err(DkimError::ProtectedHeaderUnsigned);\n        }\n    }\n    // Same rule",
     "DKIM oversigning duplicate-instance rejection"),
    ("dkim-temporal-ignored", "vendor/rout-mail-engine/src/dkim.rs",
     "return Err(DkimError::TemporalTagRequiresClock);", "return Ok(());",
     "DKIM t=/x= without clock refusal"),
    ("pdf-active-content-allowed", "vendor/rout-core-suite/src/pdfsign.rs",
     "if ACTIVE_CONTENT_NAMES.contains(&token.decoded.as_slice()) {", "if false {",
     "PDF active-content rejection"),
    ("pdf-encoded-byterange-allowed", "vendor/rout-core-suite/src/pdfsign.rs",
     ".filter(|t| t.decoded == b\"ByteRange\")", ".filter(|t| t.raw == b\"ByteRange\")",
     "PDF hex-encoded ByteRange counting"),
    ("cookie-duplicate-attr-allowed", "vendor/rout-policy-browser/src/browser.rs",
     "if attrs.iter().any(|(n, _)| *n == attr_name) {", "if false {",
     "Set-Cookie duplicate-attribute rejection"),
    ("cookie-plain-session-allowed", "vendor/rout-policy-browser/src/browser.rs",
     "if lower_name.contains(\"session\")", "if false && lower_name.contains(\"session\")",
     "plain/lowercase session-cookie prefix policy"),
    ("cookie-crlf-allowed", "vendor/rout-policy-browser/src/browser.rs",
     [("if value.bytes().any(|b| b < 0x20 || b == 0x7f) {", "if false {"),
      ("if !cookie_value.bytes().all(|b| {", "if false && !cookie_value.bytes().all(|b| {")],
     None,
     "Set-Cookie control-byte/CRLF + cookie-octet rejection"),
]


def run_gate() -> int:
    proc = subprocess.run(
        ["cargo", "test", "--offline", "-q", "--test", "corpus_gate"],
        cwd=ROOT, capture_output=True, text=True, timeout=600,
    )
    return proc.returncode


def main() -> int:
    if "--list" in sys.argv:
        for mid, _f, _a, _b, what in MUTATIONS:
            print(f"{mid}: {what}")
        print(f"total {len(MUTATIONS)}")
        return 0
    only = None
    if "--only" in sys.argv:
        only = sys.argv[sys.argv.index("--only") + 1]
    baseline = run_gate()
    print(f"baseline gate exit={baseline} (must be 0)")
    if baseline != 0:
        print("BASELINE RED: mutation results would be meaningless")
        return 2
    killed = survived = errored = 0
    for mid, rel, find, replace, what in MUTATIONS:
        if only and mid != only:
            continue
        path = ROOT / rel
        original = path.read_text()
        # find/replace are either one pair or a list of pairs, for
        # checks defended in depth by two layers: weakening only
        # one layer is (correctly) invisible to the corpus, so the
        # mutation removes the whole defence.
        pairs = find if isinstance(find, list) else [(find, replace)]
        bad = [(f, original.count(f)) for f, _ in pairs if original.count(f) != 1]
        if bad:
            print(f"ERROR {mid}: find-string counts {bad} in {rel}")
            errored += 1
            continue
        try:
            mutated = original
            for f, r in pairs:
                mutated = mutated.replace(f, r, 1)
            path.write_text(mutated)
            rc = run_gate()
        finally:
            path.write_text(original)
        if rc != 0:
            killed += 1
            print(f"KILLED   {mid} ({what})")
        else:
            survived += 1
            print(f"SURVIVED {mid} ({what})")
    total = killed + survived
    print(f"MUTATIONS: killed {killed}/{total} survived {survived} errored {errored}")
    if total:
        print(f"KILL RATE: {100.0 * killed / total:.1f}%")
    return 0 if errored == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
