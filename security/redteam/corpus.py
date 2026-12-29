"""ROUT / Delplanche -- Track 4 adversarial corpus.

Every case: (id, payload, expect_ok, reason_substring_or_None).
REJECT cases are real attack shapes; ALLOW cases prove the gate is not
reject-everything. Counts are asserted in test_redteam.py.
"""
from __future__ import annotations

# ---------------------------------------------------------------- SMTP/MIME
def _msg(headers: list[str], body: bytes = b"hello\r\n") -> bytes:
    return ("\r\n".join(headers) + "\r\n\r\n").encode() + body

_BASE = ["From: ROUT <hallo@rout.be>", "To: user@example.eu",
         "Date: Tue, 29 Dec 2026 01:00:00 +0100",
         "Message-ID: <abc123@rout.be>", "Subject: test",
         "MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8"]

def _h(*extra: str, drop: str | None = None, body: bytes = b"hello\r\n") -> bytes:
    hs = [h for h in _BASE if not (drop and h.lower().startswith(drop.lower()))]
    return _msg(hs + list(extra), body)

SMTP_CASES: list[tuple[str, bytes, bool, str | None]] = [
    ("smtp-allow-plain", _h(), True, None),
    ("smtp-allow-multipart", _h("Content-Type: multipart/alternative; boundary=BB",
        drop="Content-Type", body=b"--BB\r\nContent-Type: text/plain\r\n\r\nhi\r\n--BB--\r\n"), True, None),
    ("smtp-allow-encoded-subject", _h("Subject: =?UTF-8?B?aGVsbG8=?=", drop="Subject"), True, None),
    ("smtp-bare-lf-data-end", _h(body=b"hi\n.\nMAIL FROM:<x@y.eu>\r\n"), False, "bare-lf"),
    ("smtp-bare-cr", _h(body=b"hi\r.\rMAIL FROM:<x@y.eu>\r\n"), False, "bare-cr"),
    ("smtp-dot-line", _h(body=b"hi\r\n.\r\nMAIL FROM:<x@y.eu>\r\n"), False, "dot-terminator"),
    ("smtp-dotdot-line", _h(body=b"hi\r\n..\r\nrest\r\n"), False, "dot-terminator"),
    ("smtp-dot-space-line", _h(body=b"hi\r\n. \r\nrest\r\n"), False, "dot-terminator"),
    ("smtp-space-dot-line", _h(body=b"hi\r\n .\r\nrest\r\n"), False, "dot-terminator"),
    ("smtp-nul-in-body", _h(body=b"hi\x00there\r\n"), False, "nul"),
    ("smtp-nul-in-header", _h("X-Test: a\x00b"), False, "nul"),
    ("smtp-duplicate-from", _h("From: evil@example.eu"), False, "duplicate-singleton:from"),
    ("smtp-duplicate-date", _h("Date: Tue, 29 Dec 2026 02:00:00 +0100"), False, "duplicate-singleton:date"),
    ("smtp-duplicate-message-id", _h("Message-ID: <evil@example.eu>"), False, "duplicate-singleton:message-id"),
    ("smtp-duplicate-content-type", _h("Content-Type: text/html"), False, "duplicate-singleton:content-type"),
    ("smtp-duplicate-subject", _h("Subject: second"), False, "duplicate-singleton:subject"),
    ("smtp-duplicate-dkim", _h("DKIM-Signature: v=1; a=rsa-sha256; d=rout.be; s=x; bh=a; b=b",
                               "DKIM-Signature: v=1; a=rsa-sha256; d=evil.eu; s=x; bh=a; b=b"),
     False, "duplicate-singleton:dkim-signature"),
    ("smtp-missing-from", _h(drop="From"), False, "missing-required:from"),
    ("smtp-missing-message-id", _h(drop="Message-ID"), False, "missing-required:message-id"),
    ("smtp-space-before-colon", _h("From : evil@example.eu", drop="From"), False, "space-before-colon"),
    ("smtp-header-no-colon", _msg(_BASE + ["X-Broken header line"]), False, "header-without-colon"),
    ("smtp-orphan-continuation", _msg([" folded-first"] + _BASE), False, "orphan-continuation"),
    ("smtp-8bit-header", _msg(_BASE + ["Subject: caf\xc3\xa9".encode("latin1").decode("latin1")]), False, "8bit-header"),
    ("smtp-encoded-word-addr", _h("From: =?UTF-8?B?aA==?= <hallo@rout.be>", drop="From"), True, None),
    ("smtp-encoded-word-in-angles", _h("From: x <=?UTF-8?B?aA==?=@rout.be>", drop="From"), False, "encoded-word-in-addr"),
    ("smtp-from-double-at", _h("From: a@b@rout.be", drop="From"), False, "from-double-at"),
    ("smtp-from-domain-dotdot", _h("From: a@rout..be", drop="From"), False, "from-domain-dot"),
    ("smtp-from-two-angles", _h("From: <a@rout.be> <b@evil.eu>", drop="From"), False, "from-angle-count"),
    ("smtp-bad-message-id", _h("Message-ID: not-an-id", drop="Message-ID"), False, "bad-message-id"),
    ("smtp-forged-auth-results", _h("Authentication-Results: evil.eu; spf=pass"), False, "forged-auth-results"),
    ("smtp-double-auth-results", _h("Authentication-Results: rout.be; spf=pass",
                                    "Authentication-Results: rout.be; dkim=pass"), False, "forged-auth-results"),
    ("smtp-double-received-spf", _h("Received-SPF: pass", "Received-SPF: pass"), False, "duplicate-received-spf"),
    ("smtp-ct-duplicate-charset", _h("Content-Type: text/html; charset=utf-8; charset=iso-8859-1",
                                     drop="Content-Type"), False, "duplicate-ct-param"),
    ("smtp-ct-utf7", _h("Content-Type: text/html; charset=utf-7", drop="Content-Type"), False, "dangerous-charset"),
    ("smtp-ct-iso2022", _h("Content-Type: text/plain; charset=iso-2022-jp", drop="Content-Type"), False, "dangerous-charset"),
    ("smtp-nested-rfc822", _h("Content-Type: message/rfc822", drop="Content-Type"), False, "nested-message"),
    ("smtp-multipart-no-boundary", _h("Content-Type: multipart/mixed", drop="Content-Type"), False, "multipart-no-boundary"),
    ("smtp-boundary-no-close", _h("Content-Type: multipart/mixed; boundary=BB", drop="Content-Type",
                                  body=b"--BB\r\npart\r\n"), False, "boundary"),
    ("smtp-boundary-too-long", _h("Content-Type: multipart/mixed; boundary=" + "A" * 80,
                                  drop="Content-Type", body=b"--x\r\n--x--\r\n"), False, "bad-boundary"),
    ("smtp-base64-bad-alphabet", _h("Content-Transfer-Encoding: base64", body=b"aGVsbG8!*=\r\n"), False, "base64-alphabet"),
    ("smtp-base64-bad-padding", _h("Content-Transfer-Encoding: base64", body=b"aGVsbG8\r\n"), False, "base64-invalid"),
    ("smtp-qp-bad-escape", _h("Content-Transfer-Encoding: quoted-printable", body=b"hi=ZZthere\r\n"), False, "qp-invalid"),
    ("smtp-uuencode-cte", _h("Content-Transfer-Encoding: x-uuencode", body=b"begin 644 x\r\n"), False, "legacy-cte"),
    ("smtp-filename-traversal", _h('Content-Disposition: attachment; filename="../../etc/passwd"'), False, "filename-traversal"),
    ("smtp-filename-absolute", _h('Content-Disposition: attachment; filename="/etc/cron.d/x"'), False, "filename-traversal"),
    ("smtp-filename-exe", _h('Content-Disposition: attachment; filename="invoice.exe"'), False, "filename-executable"),
    ("smtp-filename-double-ext", _h('Content-Disposition: attachment; filename="invoice.pdf.exe"'), False, "filename-double-ext"),
    ("smtp-filename-ads", _h('Content-Disposition: attachment; filename="invoice.pdf:evil"'), False, "filename-ads"),
    ("smtp-filename-trailing-dot", _h('Content-Disposition: attachment; filename="evil.exe."'), False, "filename-trailing"),
    ("smtp-filename-rfc2231-exec", _h("Content-Disposition: attachment; filename*0=\"evil.\"; filename*1=\"exe\""),
     False, "filename-rfc2231-exec"),
    ("smtp-html-attachment", _msg([h for h in _BASE if not h.startswith("Content-Type")] +
        ["Content-Type: text/html", "Content-Disposition: attachment; filename=x.html"]), False, "active-attachment"),
    ("smtp-svg-attachment", _msg([h for h in _BASE if not h.startswith("Content-Type")] +
        ["Content-Type: image/svg+xml", "Content-Disposition: attachment; filename=x.svg"]), False, "active-attachment"),
    ("smtp-line-too-long", _h(body=b"x" * 1200 + b"\r\n"), False, "line-too-long"),
    ("smtp-no-separator", ("\r\n".join(_BASE) + "\r\nbody-without-blank").encode(), False, "no-header-body"),
    ("smtp-empty", b"", False, "empty"),
]

# ---------------------------------------------------------------- HTML/CSS
HTML_CASES: list[tuple[str, str, bool, str | None]] = [
    ("html-allow-plain", "<p>Hello <b>world</b></p>", True, None),
    ("html-allow-https-link", '<p><a href="https://rout.be/about">ROUT</a></p>', True, None),
    ("html-allow-cid-image", '<p><img src="cid:logo1" alt="ROUT"></p>', True, None),
    ("html-allow-table", "<table><tr><td>cell</td></tr></table>", True, None),
    ("html-allow-bare-url-text", "<p>See https://rout.be in text</p>", True, None),
    ("html-img-external", '<img src="https://tracker.example/p.gif">', False, "url-attr"),
    ("html-img-protocol-relative", '<img src="//tracker.example/p.gif">', False, "url-attr"),
    ("html-img-http", '<img src="http://tracker.example/p.gif">', False, "url-attr"),
    ("html-img-srcset", '<img src="cid:x" srcset="https://tracker.example/p.gif 1x">', False, "url-attr"),
    ("html-img-dynsrc", '<img dynsrc="https://tracker.example/v.mp4">', False, "url-attr"),
    ("html-img-lowsrc", '<img lowsrc="https://tracker.example/p.gif">', False, "url-attr"),
    ("html-img-background-attr", '<table background="https://tracker.example/bg.gif"><tr><td>x</td></tr></table>', False, "url-attr"),
    ("html-script-src", '<script src="https://evil.example/x.js"></script>', False, "forbidden-tag"),
    ("html-script-inline", "<script>alert(1)</script>", False, "forbidden-tag"),
    ("html-iframe", '<iframe src="https://evil.example/"></iframe>', False, "forbidden-tag"),
    ("html-iframe-srcdoc", '<iframe srcdoc="<p>x</p>"></iframe>', False, "forbidden-tag"),
    ("html-object", '<object data="https://evil.example/x.swf"></object>', False, "forbidden-tag"),
    ("html-embed", '<embed src="https://evil.example/x.swf">', False, "forbidden-tag"),
    ("html-form-action", '<form action="https://evil.example/collect"><p>x</p></form>', False, "forbidden-tag"),
    ("html-input-image", '<input type="image" src="https://tracker.example/b.gif">', False, "forbidden-tag"),
    ("html-button-formaction", '<button formaction="https://evil.example/">go</button>', False, "forbidden-tag"),
    ("html-base-href", '<base href="https://evil.example/">', False, "forbidden-tag"),
    ("html-meta-refresh", '<meta http-equiv="refresh" content="0;url=https://evil.example/">', False, "forbidden-tag"),
    ("html-meta-og-image", '<meta property="og:image" content="https://tracker.example/p.gif">', False, "forbidden-tag"),
    ("html-link-stylesheet", '<link rel="stylesheet" href="https://evil.example/x.css">', False, "forbidden-tag"),
    ("html-link-prefetch", '<link rel="prefetch" href="https://tracker.example/">', False, "forbidden-tag"),
    ("html-link-dns-prefetch", '<link rel="dns-prefetch" href="//tracker.example">', False, "forbidden-tag"),
    ("html-style-import", "<style>@import 'https://evil.example/x.css';</style>", False, "forbidden-tag"),
    ("html-style-url", "<style>p{background:url(https://tracker.example/p.gif)}</style>", False, "forbidden-tag"),
    ("html-inline-style-url", '<p style="background:url(https://tracker.example/p.gif)">x</p>', False, "inline-style"),
    ("html-inline-style-plain", '<p style="color:red">x</p>', False, "inline-style"),
    ("html-css-escape-url", '<p style="background:\\75rl(https://tracker.example/p.gif)">x</p>', False, "inline-style"),
    ("html-css-expression", '<p style="width:expression(alert(1))">x</p>', False, "inline-style"),
    ("html-a-ping", '<a href="https://rout.be" ping="https://tracker.example/p">x</a>', False, "url-attr"),
    ("html-a-javascript", '<a href="javascript:alert(1)">x</a>', False, "dangerous-scheme"),
    ("html-a-javascript-entity", '<a href="&#106;avascript:alert(1)">x</a>', False, "dangerous-scheme"),
    ("html-a-javascript-tab", '<a href="java\tscript:alert(1)">x</a>', False, "dangerous-scheme"),
    ("html-a-vbscript", '<a href="vbscript:msgbox(1)">x</a>', False, "dangerous-scheme"),
    ("html-a-data-html", '<a href="data:text/html,<script>alert(1)</script>">x</a>', False, "dangerous-scheme"),
    ("html-a-http-not-https", '<a href="http://rout.be">x</a>', False, "url-attr"),
    ("html-a-protocol-relative", '<a href="//evil.example">x</a>', False, "url-attr"),
    ("html-video-poster", '<video poster="https://tracker.example/p.gif"></video>', False, "forbidden-tag"),
    ("html-video-src", '<video src="https://tracker.example/v.mp4"></video>', False, "forbidden-tag"),
    ("html-audio-src", '<audio src="https://tracker.example/a.mp3"></audio>', False, "forbidden-tag"),
    ("html-source-srcset", '<picture><source srcset="https://tracker.example/p.gif"></picture>', False, "forbidden-tag"),
    ("html-track-src", '<video><track src="https://tracker.example/t.vtt"></video>', False, "forbidden-tag"),
    ("html-svg-image", '<svg><image href="https://tracker.example/p.gif"/></svg>', False, "forbidden-tag"),
    ("html-svg-animate", '<svg><animate onbegin="alert(1)"/></svg>', False, "forbidden-tag"),
    ("html-svg-use", '<svg><use href="https://evil.example/x.svg#a"/></svg>', False, "forbidden-tag"),
    ("html-math-mtext", "<math><mtext><script>alert(1)</script></mtext></math>", False, "forbidden-tag"),
    ("html-body-background", '<body background="https://tracker.example/bg.gif">x</body>', False, "forbidden-tag"),
    ("html-table-background-css", '<td style="background-image:url(//tracker.example/p.gif)">x</td>', False, "inline-style"),
    ("html-onclick", '<p onclick="alert(1)">x</p>', False, "event-or-action"),
    ("html-onerror-img", '<img src="cid:x" onerror="alert(1)">', False, "event-or-action"),
    ("html-onmouseover-a", '<a href="https://rout.be" onmouseover="alert(1)">x</a>', False, "event-or-action"),
    ("html-autofocus", '<p autofocus onfocus="alert(1)">x</p>', False, "event-or-action"),
    ("html-duplicate-href", '<a href="https://rout.be" href="https://evil.example">x</a>', False, "duplicate-attr"),
    ("html-duplicate-src", '<img src="cid:x" src="https://tracker.example/p.gif">', False, "duplicate-attr"),
    ("html-comment-conditional", "<!--[if IE]><img src=\"https://tracker.example/p.gif\"><![endif]-->", False, "html-comment"),
    ("html-cdata", "<![CDATA[<img src=\"https://tracker.example/p.gif\">]]>", False, "cdata"),
    ("html-template", '<template><img src="https://tracker.example/p.gif"></template>', False, "forbidden-tag"),
    ("html-noscript-img", '<noscript><img src="https://tracker.example/p.gif"></noscript>', False, "forbidden-tag"),
    ("html-title-breakout", "<title></title><img src=\"https://tracker.example/p.gif\">", False, "forbidden-tag"),
    ("html-textarea-breakout", "<textarea></textarea><script>alert(1)</script>", False, "forbidden-tag"),
    ("html-plaintext", "<plaintext><img src=\"https://tracker.example/p.gif\">", False, "forbidden-tag"),
    ("html-xmp", "<xmp><img src=\"https://tracker.example/p.gif\"></xmp>", False, "forbidden-tag"),
    ("html-listing", "<listing><img src=\"https://tracker.example/p.gif\"></listing>", False, "forbidden-tag"),
    ("html-image-tag-alias", '<image src="https://tracker.example/p.gif">', False, "forbidden-tag"),
    ("html-isindex", '<isindex action="https://evil.example/">', False, "forbidden-tag"),
    ("html-keygen", "<keygen>", False, "forbidden-tag"),
    ("html-frameset", '<frameset><frame src="https://evil.example/"></frameset>', False, "forbidden-tag"),
    ("html-applet", '<applet code="Evil.class" codebase="https://evil.example/"></applet>', False, "forbidden-tag"),
    ("html-portal", '<portal src="https://evil.example/"></portal>', False, "forbidden-tag"),
    ("html-blockquote-cite", '<blockquote cite="https://tracker.example/">x</blockquote>', False, "url-attr"),
    ("html-q-cite", '<q cite="https://tracker.example/">x</q>', False, "tag-not-allowed"),
    ("html-del-cite", '<del cite="https://tracker.example/">x</del>', False, "tag-not-allowed"),
    ("html-img-longdesc", '<img src="cid:x" longdesc="https://tracker.example/">', False, "url-attr"),
    ("html-img-usemap-external", '<img src="cid:x" usemap="https://tracker.example/#m">', False, "url-attr"),
    ("html-a-href-whitespace", '<a href=" https://rout.be ">x</a>', False, "href-whitespace"),
    ("html-nul-in-tag", "<p\x00 onclick=\"alert(1)\">x</p>", False, "nul"),
    ("html-css-image-set-attr", '<p style="background:image-set(url(https://tracker.example/p.gif) 1x)">x</p>', False, "inline-style"),
    ("html-style-element-split", "<sty<!-- -->le>p{background:url(https://tracker.example/p.gif)}</style>", False, "html-comment"),
]

# ------------------------------------------------------------------- PDF
def _pdf(extra: bytes = b"", gap: bytes | None = None, br: tuple | None = None,
         tail: bytes = b"", sig: bool = True, docmdp_p: int = 1) -> bytes:
    """Build a minimal single-revision signed PDF with correct ByteRange."""
    sig_dict = (b"<< /Type/Sig /Filter/Adobe.PPKLite "
                b"/SubFilter/ETSI.CAdES.detached /ByteRange [0000000000 0000000000 0000000000 0000000000] "
                b"/Contents <" + b"ab" * 32 + b"> >>") if sig else b"<< >>"
    body = (b"%PDF-1.7\n1 0 obj\n<< /Type/Catalog /Pages 2 0 R /Perms << /DocMDP 3 0 R >> >>\nendobj\n"
            b"2 0 obj\n<< /Type/Pages /Kids [] /Count 0 >>\nendobj\n"
            b"3 0 obj\n<< /Type/SigRef /TransformMethod/DocMDP /TransformParams << /Type/TransformParams /P "
            + str(docmdp_p).encode() + b" /V/1.2 >> >>\nendobj\n"
            b"4 0 obj\n" + sig_dict + b"\nendobj\n" + extra +
            b"trailer\n<< /Root 1 0 R >>\nstartxref\n0\n%%EOF\n")
    if sig:
        lt = body.index(b"/Contents <") + len(b"/Contents ")
        gt = body.index(b">", lt) + 1
        a, b, c, d = 0, lt, gt, len(body) - gt
        if br is not None:
            a, b, c, d = br
        import re as _re
        body = _re.sub(rb"/ByteRange \[\d+ \d+ \d+ \d+\]",
                       b"/ByteRange [%010d %010d %010d %010d]" % (a, b, c, d), body, count=1)
        if gap is not None:
            body = body[:lt] + gap + body[gt:]
    return body + tail

PDF_CASES: list[tuple[str, bytes, bool, str | None]] = [
    ("pdf-allow-signed", _pdf(), True, None),
    ("pdf-allow-signed-benign-object", _pdf(extra=b"5 0 obj\n<< /Type/Page /MediaBox [0 0 595 842] >>\nendobj\n"), True, None),
    ("pdf-allow-signed-metadata", _pdf(extra=b"6 0 obj\n<< /Producer (ROUT) >>\nendobj\n"), True, None),
    ("pdf-not-pdf", b"hello", False, "not-pdf"),
    ("pdf-unsigned", _pdf(sig=False), False, "no-byterange"),
    ("pdf-shadow-after-eof", _pdf(tail=b"5 0 obj\n<< /Evil true >>\nendobj\n"), False, "shadow-after-eof"),
    ("pdf-incremental-update", _pdf() + _pdf(), False, "incremental"),
    ("pdf-prev-chain", _pdf(extra=b"5 0 obj\n<< /Prev 123 >>\nendobj\n"), False, "prev-chain"),
    ("pdf-javascript", _pdf(extra=b"5 0 obj\n<< /JavaScript << /Names [(x) 6 0 R] >> >>\nendobj\n"), False, "active-content"),
    ("pdf-openaction", _pdf(extra=b"5 0 obj\n<< /OpenAction 6 0 R >>\nendobj\n"), False, "active-content"),
    ("pdf-aa", _pdf(extra=b"5 0 obj\n<< /AA << /O 6 0 R >> >>\nendobj\n"), False, "active-content"),
    ("pdf-launch", _pdf(extra=b"5 0 obj\n<< /S/Launch /F (evil.exe) >>\nendobj\n"), False, "active-content"),
    ("pdf-embedded-file", _pdf(extra=b"5 0 obj\n<< /Type/EmbeddedFile >>\nendobj\n"), False, "active-content"),
    ("pdf-acroform-xfa", _pdf(extra=b"5 0 obj\n<< /AcroForm << /XFA 6 0 R >> >>\nendobj\n"), False, "active-content"),
    ("pdf-gotor", _pdf(extra=b"5 0 obj\n<< /S/GoToR /F (evil.pdf) >>\nendobj\n"), False, "active-content"),
    ("pdf-objstm", _pdf(extra=b"5 0 obj\n<< /Type/ObjStm /N 1 /First 4 >>\nendobj\n"), False, "object-stream"),
    ("pdf-encrypted", _pdf(extra=b"5 0 obj\n<< /Encrypt 6 0 R >>\nendobj\n"), False, "encrypted"),
    ("pdf-linearized", _pdf(extra=b"5 0 obj\n<< /Linearized 1.0 >>\nendobj\n"), False, "linearized"),
    ("pdf-duplicate-object", _pdf(extra=b"1 0 obj\n<< /Type/Catalog /Evil true >>\nendobj\n"), False, "duplicate-object"),
    ("pdf-byterange-not-zero", _pdf(br=(10, 100, 200, 100)), False, "byterange-not-from-zero"),
    ("pdf-byterange-overlap", _pdf(br=(0, 500, 400, 500)), False, "byterange-overlap"),
    ("pdf-byterange-short", _pdf(br=(0, 100, 200, 100)), False, "byterange-not-to-eof"),
    ("pdf-gap-not-hex", _pdf(gap=b"NOT-HEX-SHADOW-CONTENT-0123456789abcdef0123456789abcdef0123456789ab"), False, "contents-gap"),
    ("pdf-docmdp-p2", _pdf(docmdp_p=2), False, "docmdp-permission"),
    ("pdf-docmdp-p3", _pdf(docmdp_p=3), False, "docmdp-permission"),
    ("pdf-second-sig", _pdf(extra=b"5 0 obj\n<< /Type/Sig /ByteRange [0 1 2 3] >>\nendobj\n"), False, "multiple-byterange"),
]

# ------------------------------------------------------------ origin / auth
def _req(**kw) -> dict:
    base = {"pillar": "app", "host": "app.rout.be", "method": "GET", "path": "/",
            "now": 1_800_000_000}
    base.update(kw)
    return base

def _cookie(pillar: str = "app", **attrs) -> dict:
    a = {"Secure": True, "Path": "/", "SameSite": "Strict", "HttpOnly": True}
    a.update(attrs)
    return {"name": "__Host-rout-session", "value": "x", "attrs": a, "issued_by": pillar}

def _oidc(pillar: str = "app", **kw) -> dict:
    hosts = {"app": "app.rout.be", "mail": "app.routmail.eu",
             "post": "app.routpost.eu", "admin": "rout.dlp.li"}
    auds = {"app": "rout-app", "mail": "rout-mail", "post": "rout-post", "admin": "rout-admin"}
    o = {"iss": "https://id.rout.be", "aud": auds[pillar],
         "redirect_uri": f"https://{hosts[pillar]}/auth/callback",
         "pkce_method": "S256", "code_verifier": "a" * 43,
         "state": "s" * 32, "nonce": "n" * 32, "response_type": "code",
         "alg": "ES256"}
    o.update(kw)
    return o

def _dpop(host: str = "app.routmail.eu", **kw) -> dict:
    d = {"typ": "dpop+jwt", "alg": "ES256", "htm": "GET",
         "htu": f"https://{host}/", "ath": "hash", "iat": 1_800_000_000,
         "jti_seen": False, "cnf_jkt": "thumb", "proof_jkt": "thumb"}
    d.update(kw)
    return d

ORIGIN_CASES: list[tuple[str, dict, bool, str | None]] = [
    ("origin-allow-app-cookie", _req(cookie=_cookie()), True, None),
    ("origin-allow-id-cookie", _req(pillar="id", host="id.rout.be", cookie=_cookie("id")), True, None),
    ("origin-allow-apex-static", _req(pillar="apex", host="rout.be"), True, None),
    ("origin-allow-mail-oidc-dpop", _req(pillar="mail", host="app.routmail.eu",
        oidc=_oidc("mail"), token_aud="rout-mail", dpop=_dpop()), True, None),
    ("origin-allow-post-oidc-dpop", _req(pillar="post", host="app.routpost.eu",
        oidc=_oidc("post"), token_aud="rout-post", dpop=_dpop("app.routpost.eu")), True, None),
    ("origin-allow-admin-full", _req(pillar="admin", host="rout.dlp.li",
        cookie=_cookie("admin"), mtls=True, fido2=True, scope="admin:read"), True, None),
    ("origin-allow-app-post-csrf", _req(method="POST", cookie=_cookie(),
        origin_header="https://app.rout.be", sec_fetch_site="same-origin", csrf_ok=True), True, None),
    ("origin-apex-cookie", _req(pillar="apex", host="rout.be", cookie=_cookie("apex")), False, "apex-cookie"),
    ("origin-host-mismatch", _req(host="app.rout.be.evil.example", cookie=_cookie()), False, "host-mismatch"),
    ("origin-unknown-pillar", _req(pillar="evil", host="evil.example"), False, "unknown-pillar"),
    ("origin-cookie-no-host-prefix", _req(cookie={**_cookie(), "name": "rout-session"}), False, "cookie-not-host-prefix"),
    ("origin-cookie-not-secure", _req(cookie=_cookie(Secure=False)), False, "cookie-not-secure"),
    ("origin-cookie-path", _req(cookie=_cookie(Path="/app")), False, "cookie-path"),
    ("origin-cookie-domain", _req(cookie=_cookie(Domain=".rout.be")), False, "cookie-domain"),
    ("origin-cookie-samesite-lax", _req(cookie=_cookie(SameSite="Lax")), False, "cookie-samesite"),
    ("origin-cookie-samesite-none", _req(cookie=_cookie(SameSite="None")), False, "cookie-samesite"),
    ("origin-cookie-not-httponly", _req(cookie=_cookie(HttpOnly=False)), False, "cookie-not-httponly"),
    ("origin-cross-cookie-mail-at-post", _req(pillar="post", host="app.routpost.eu",
        cookie=_cookie("mail")), False, "cross-origin-cookie"),
    ("origin-cross-cookie-id-at-app", _req(cookie=_cookie("id")), False, "cross-origin-cookie"),
    ("origin-cross-cookie-admin-at-app", _req(cookie=_cookie("admin")), False, "cross-origin-cookie"),
    ("origin-oidc-wrong-iss", _req(oidc=_oidc(iss="https://id.rout.be.evil.example")), False, "oidc-iss"),
    ("origin-oidc-iss-http", _req(oidc=_oidc(iss="http://id.rout.be")), False, "oidc-iss"),
    ("origin-oidc-aud-mail-at-post", _req(pillar="post", host="app.routpost.eu",
        oidc=_oidc("mail")), False, "oidc-aud"),
    ("origin-oidc-aud-admin-at-app", _req(oidc=_oidc(aud="rout-admin")), False, "oidc-aud"),
    ("origin-redirect-subdomain", _req(oidc=_oidc(redirect_uri="https://evil.app.rout.be/auth/callback")), False, "redirect-uri"),
    ("origin-redirect-path-traversal", _req(oidc=_oidc(redirect_uri="https://app.rout.be/auth/../evil")), False, "redirect-uri"),
    ("origin-redirect-fragment", _req(oidc=_oidc(redirect_uri="https://app.rout.be/auth/callback#x")), False, "redirect-uri"),
    ("origin-redirect-open-redirect-param", _req(oidc=_oidc(
        redirect_uri="https://app.rout.be/auth/callback?next=https://evil.example")), False, "redirect-uri"),
    ("origin-redirect-http", _req(oidc=_oidc(redirect_uri="http://app.rout.be/auth/callback")), False, "redirect-uri"),
    ("origin-pkce-plain", _req(oidc=_oidc(pkce_method="plain")), False, "pkce-not-s256"),
    ("origin-pkce-missing", _req(oidc=_oidc(pkce_method=None)), False, "pkce-not-s256"),
    ("origin-pkce-verifier-short", _req(oidc=_oidc(code_verifier="short")), False, "pkce-verifier"),
    ("origin-pkce-verifier-bad-chars", _req(oidc=_oidc(code_verifier="!" * 43)), False, "pkce-verifier"),
    ("origin-state-weak", _req(oidc=_oidc(state="abc")), False, "state-weak"),
    ("origin-nonce-missing", _req(oidc=_oidc(nonce=None)), False, "nonce-weak"),
    ("origin-response-type-implicit", _req(oidc=_oidc(response_type="token")), False, "response-type"),
    ("origin-id-token-alg-none", _req(oidc=_oidc(alg="none")), False, "id-token-alg"),
    ("origin-id-token-alg-hs256", _req(oidc=_oidc(alg="HS256")), False, "id-token-alg"),
    ("origin-token-aud-cross", _req(token_aud="rout-mail"), False, "token-aud-cross"),
    ("origin-mail-token-no-dpop", _req(pillar="mail", host="app.routmail.eu",
        token_aud="rout-mail"), False, "dpop-required"),
    ("origin-dpop-typ", _req(pillar="mail", host="app.routmail.eu", token_aud="rout-mail",
        dpop=_dpop(typ="jwt")), False, "dpop-typ"),
    ("origin-dpop-alg-none", _req(pillar="mail", host="app.routmail.eu", token_aud="rout-mail",
        dpop=_dpop(alg="none")), False, "dpop-alg"),
    ("origin-dpop-alg-hs256", _req(pillar="mail", host="app.routmail.eu", token_aud="rout-mail",
        dpop=_dpop(alg="HS256")), False, "dpop-alg"),
    ("origin-dpop-htm-mismatch", _req(pillar="mail", host="app.routmail.eu", token_aud="rout-mail",
        dpop=_dpop(htm="POST")), False, "dpop-htm"),
    ("origin-dpop-htu-cross-origin", _req(pillar="mail", host="app.routmail.eu", token_aud="rout-mail",
        dpop=_dpop(htu="https://app.routpost.eu/")), False, "dpop-htu"),
    ("origin-dpop-ath-missing", _req(pillar="mail", host="app.routmail.eu", token_aud="rout-mail",
        dpop=_dpop(ath=None)), False, "dpop-ath"),
    ("origin-dpop-iat-stale", _req(pillar="mail", host="app.routmail.eu", token_aud="rout-mail",
        dpop=_dpop(iat=1_800_000_000 - 3600)), False, "dpop-iat"),
    ("origin-dpop-jti-replay", _req(pillar="mail", host="app.routmail.eu", token_aud="rout-mail",
        dpop=_dpop(jti_seen=True)), False, "dpop-jti-replay"),
    ("origin-dpop-key-mismatch", _req(pillar="mail", host="app.routmail.eu", token_aud="rout-mail",
        dpop=_dpop(proof_jkt="other")), False, "dpop-key-binding"),
    ("origin-post-csrf-missing", _req(method="POST", cookie=_cookie(),
        origin_header="https://app.rout.be", sec_fetch_site="same-origin", csrf_ok=False), False, "csrf"),
    ("origin-post-cross-origin-header", _req(method="POST", cookie=_cookie(),
        origin_header="https://evil.example", sec_fetch_site="cross-site", csrf_ok=True), False, "origin-header"),
    ("origin-post-sec-fetch-cross", _req(method="POST", cookie=_cookie(),
        origin_header="https://app.rout.be", sec_fetch_site="cross-site", csrf_ok=True), False, "sec-fetch"),
    ("origin-id-post-same-site-not-origin", _req(pillar="id", host="id.rout.be", method="POST",
        cookie=_cookie("id"), origin_header="https://id.rout.be",
        sec_fetch_site="same-site", csrf_ok=True), False, "id-sec-fetch"),
    ("origin-cors-unknown", _req(origin_header="https://evil.example"), False, "cors-origin-unknown"),
    ("origin-admin-no-mtls", _req(pillar="admin", host="rout.dlp.li",
        cookie=_cookie("admin"), fido2=True), False, "admin-no-mtls"),
    ("origin-admin-no-fido2", _req(pillar="admin", host="rout.dlp.li",
        cookie=_cookie("admin"), mtls=True), False, "admin-no-fido2"),
    ("origin-admin-vault-scope", _req(pillar="admin", host="rout.dlp.li",
        cookie=_cookie("admin"), mtls=True, fido2=True, scope="vault:read"), False, "admin-vault-scope"),
    ("origin-id-god-mode-mail", _req(pillar="id", host="id.rout.be",
        cookie=_cookie("id"), scope="mail:read"), False, "id-god-mode"),
    ("origin-id-god-mode-post", _req(pillar="id", host="id.rout.be",
        cookie=_cookie("id"), scope="post:write"), False, "id-god-mode"),
]
