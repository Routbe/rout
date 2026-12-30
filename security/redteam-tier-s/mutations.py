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
     "return Err(DkimError::ProtectedHeaderUnsigned);", "return Ok(());",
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
     "if trailing\n        .iter()\n        .any(|&ch| !matches!(ch, b' ' | b'\\t' | b'\\r' | b'\\n' | 0))\n    {",
     "if false {",
     "PDF trailing incremental-update rejection"),
    ("pdf-multi-sig-allowed", "vendor/rout-core-suite/src/pdfsign.rs",
     "if positions.len() > 1 {", "if positions.len() > 99 {",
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
     "|| attr_val(\"domain\").is_some())", "|| false)",
     "__Host- Domain-attribute rejection"),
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
        if original.count(find) != 1:
            print(f"ERROR {mid}: find-string occurs {original.count(find)}x in {rel}")
            errored += 1
            continue
        try:
            path.write_text(original.replace(find, replace, 1))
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
