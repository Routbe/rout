"""ROUT / Delplanche -- Track 4 adversarial redteam reference validators.

SCOPE (honest, fail-closed): these are *minimal reference validators* that
pin the required verdict for every corpus case. They are NOT the production
mail / sanitiser / PDF / auth engines (Tracks 1-3, not merged at gen59).
When those engines land, the corpus in corpus.py must be re-pointed at them
unchanged: every REJECT case must still reject, every ALLOW case must still
pass. A case that only passes because this file is lenient is a bug here.

Stdlib only. No network, no filesystem, no clock dependence except explicit
``now`` arguments. Every validator returns (ok: bool, reasons: tuple[str]).
"""
from __future__ import annotations

import base64
import binascii
import html as _html
import re
import unicodedata
from urllib.parse import unquote, urlsplit

# ---------------------------------------------------------------- SMTP/MIME
_SINGLETONS = {"from", "date", "message-id", "mime-version", "content-type",
               "subject", "sender", "reply-to", "dkim-signature"}
_EXEC_EXT = {".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".js", ".jse",
             ".vbs", ".vbe", ".wsf", ".wsh", ".ps1", ".msi", ".jar", ".hta",
             ".lnk", ".reg", ".cpl", ".inf", ".scf", ".gadget", ".msp"}


def validate_smtp_mime(raw: bytes) -> tuple[bool, tuple[str, ...]]:
    r: list[str] = []
    if not raw:
        return False, ("empty-message",)
    if b"\x00" in raw:
        r.append("nul-byte")
    # Line-ending discipline: SMTP DATA is CRLF only. Any bare LF or bare CR
    # is a smuggling primitive (servers disagree where DATA ends).
    i = 0
    while i < len(raw):
        b = raw[i]
        if b == 0x0A and (i == 0 or raw[i - 1] != 0x0D):
            r.append("bare-lf"); break
        if b == 0x0D and (i + 1 >= len(raw) or raw[i + 1] != 0x0A):
            r.append("bare-cr"); break
        i += 1
    # Dot-terminator ambiguity inside DATA payload: a lone "." line, or
    # ".." / ". " variants some relays un-stuff differently.
    for line in raw.split(b"\r\n"):
        if line in (b".", b"..", b". ", b" .", b".\t"):
            r.append("dot-terminator-ambiguity"); break
    if max((len(l) for l in raw.split(b"\r\n")), default=0) > 998:
        r.append("line-too-long")
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        r.append("no-header-body-separator")
        head, body = raw, b""
    # Header block: ASCII only, no obs folding tricks.
    if any(b > 127 for b in head):
        r.append("8bit-header")
    if b"\r\n\t" in head or b"\r\n " in head:
        # Folding is legal only as WSP continuation of a well-formed field;
        # folding before a colon / inside a field name is smuggling.
        for line in head.split(b"\r\n")[1:]:
            if line[:1] in (b" ", b"\t") and b":" in line.split(b" ")[0]:
                r.append("folded-field-name"); break
    headers: list[tuple[str, str]] = []
    for line in head.split(b"\r\n"):
        if line[:1] in (b" ", b"\t"):
            if not headers:
                r.append("orphan-continuation")
            elif headers:
                headers[-1] = (headers[-1][0], headers[-1][1] + " " + line.strip().decode("ascii", "replace"))
            continue
        if b":" not in line:
            r.append("header-without-colon"); continue
        name, _, val = line.partition(b":")
        if name != name.strip() or b" " in name or b"\t" in name:
            r.append("space-before-colon")
        if not re.fullmatch(rb"[!-9;-~]+", name):
            r.append("bad-field-name")
        headers.append((name.decode("ascii", "replace").lower(),
                        val.strip().decode("ascii", "replace")))
    names = [n for n, _ in headers]
    for s in _SINGLETONS:
        if names.count(s) > 1:
            r.append(f"duplicate-singleton:{s}")
    for req in ("from", "date", "message-id"):
        if req not in names:
            r.append(f"missing-required:{req}")
    hdict: dict[str, list[str]] = {}
    for n, v in headers:
        hdict.setdefault(n, []).append(v)
    for n, vals in hdict.items():
        for v in vals:
            if "\x00" in v or any(ord(c) < 32 and c != "\t" for c in v):
                r.append("control-in-header")
            # Encoded-words must not appear in address / id fields.
            if n in ("from", "sender", "reply-to", "message-id", "date") and "=?" in v:
                # Display-name encoded-word is fine; in addr-spec it is not.
                addr = v[v.rfind("<"):] if "<" in v else v
                if "=?" in addr:
                    r.append("encoded-word-in-addr")
            if n == "from":
                if v.count("@") != 1 and "<" not in v:
                    r.append("from-addr-count")
                if "<" in v and (v.count("<") != 1 or v.count(">") != 1):
                    r.append("from-angle-count")
                if re.search(r"@[^>\s]*@", v):
                    r.append("from-double-at")
                if ".." in v.split("@")[-1] or v.rstrip(">").endswith("."):
                    r.append("from-domain-dot")
                if re.search(r"[\[\]()\\,;:]", v.split("<")[-1].split("@")[0]):
                    r.append("from-local-special")
            if n == "message-id" and not re.fullmatch(r"<[^<>\s@]+@[^<>\s@]+>", v):
                r.append("bad-message-id")
            if n == "content-type":
                params = [p.split("=")[0].strip().lower() for p in v.split(";")[1:] if "=" in p]
                if len(params) != len(set(params)):
                    r.append("duplicate-ct-param")
                if re.search(r'charset\s*=\s*"?\s*(utf-7|iso-2022|hz-gb|shift_jis|euc-)', v, re.I):
                    r.append("dangerous-charset")
                if "message/rfc822" in v.lower() or "message/global" in v.lower():
                    r.append("nested-message")
    # Authentication-Results must be single and from our authserv-id only;
    # a second one is a forged-trust smuggle.
    ar = hdict.get("authentication-results", [])
    if len(ar) > 1 or (ar and not ar[0].lower().startswith("rout.be")):
        r.append("forged-auth-results")
    if len(hdict.get("received-spf", [])) > 1:
        r.append("duplicate-received-spf")
    # Body / MIME structure.
    text = body.decode("ascii", "replace")
    cte = (hdict.get("content-transfer-encoding") or [""])[0].lower()
    if cte == "base64":
        compact = re.sub(r"\s", "", text)
        if re.search(r"[^A-Za-z0-9+/=]", compact):
            r.append("base64-alphabet")
        else:
            try:
                base64.b64decode(compact, validate=True)
            except (binascii.Error, ValueError):
                r.append("base64-invalid")
    if cte == "quoted-printable" and re.search(r"=(?![0-9A-Fa-f]{2}|\r\n|$)", text):
        r.append("qp-invalid-escape")
    if cte in ("x-uuencode", "x-uue", "binhex", "x-binhex40"):
        r.append("legacy-cte")
    # Boundaries: declared once, present, never prefix-colliding, closing
    # delimiter present; a boundary inside base64/QP content is confusion.
    for v in hdict.get("content-type", []):
        m = re.search(r'boundary\s*=\s*"?([^";\s]+)"?', v, re.I)
        if "multipart/" in v.lower():
            if not m:
                r.append("multipart-no-boundary"); continue
            bnd = m.group(1)
            if len(bnd) > 70 or not re.fullmatch(r"[A-Za-z0-9'()+_,\-./:=? ]+", bnd):
                r.append("bad-boundary")
            if f"--{bnd}--".encode() not in body:
                r.append("boundary-no-close")
            if body.count(f"--{bnd}".encode()) < 2:
                r.append("boundary-missing")
    # Attachment filenames: traversal, absolute, ADS, double extension,
    # executable, RFC2231 split that reassembles to executable, bidi/RTL.
    blob = head.decode("ascii", "replace") + "\n" + text
    for fn in re.findall(r'filename\*?(?:\d+\*?)?\s*=\s*"?([^";\r\n]+)"?', blob, re.I):
        dec = unquote(fn)
        low = dec.lower()
        if "../" in dec or "..\\" in dec or dec.startswith(("/", "\\")) or re.match(r"[a-z]:", low):
            r.append("filename-traversal")
        if ":" in dec and not re.match(r"^[a-z]:", low):
            r.append("filename-ads")
        if any(low.endswith(e) for e in _EXEC_EXT):
            r.append("filename-executable")
        if re.search(r"\.[a-z0-9]{2,4}\.(exe|scr|bat|cmd|js|vbs|ps1|hta|lnk)$", low):
            r.append("filename-double-ext")
        if any(unicodedata.category(c) == "Cf" for c in dec):
            r.append("filename-bidi-control")
        if dec.endswith((".", " ")):
            r.append("filename-trailing-dot-space")
    # RFC2231 continuations reassembled.
    cont = re.findall(r"filename\*(\d+)\*?\s*=\s*\"?([^\";\r\n]+)", blob, re.I)
    if cont:
        joined = "".join(v for _, v in sorted(cont, key=lambda t: int(t[0])))
        if any(unquote(joined).lower().endswith(e) for e in _EXEC_EXT):
            r.append("filename-rfc2231-exec")
    if re.search(r"content-disposition\s*:\s*attachment", blob, re.I) and \
       re.search(r"content-type\s*:\s*(text/html|image/svg)", blob, re.I):
        r.append("active-attachment-type")
    if blob.lower().count("message/rfc822") + blob.lower().count("message/global") >= 1 and \
       "content-type" in names and "multipart" in (hdict.get("content-type") or [""])[0]:
        r.append("nested-message-part")
    return (not r), tuple(sorted(set(r)))


# ------------------------------------------------------------- HTML tracker
_ALLOWED_TAGS = {"p", "br", "b", "i", "em", "strong", "u", "s", "a", "ul",
                 "ol", "li", "blockquote", "pre", "code", "span", "div",
                 "table", "thead", "tbody", "tr", "td", "th", "h1", "h2",
                 "h3", "h4", "h5", "h6", "img", "hr", "small", "sub", "sup"}
_URL_ATTRS = {"href", "src", "srcset", "action", "formaction", "background",
              "poster", "data", "cite", "longdesc", "usemap", "profile",
              "manifest", "xmlns", "xlink:href", "ping", "dynsrc", "lowsrc",
              "code", "codebase", "archive", "classid", "icon", "poster"}


def _css_unescape(s: str) -> str:
    s = re.sub(r"\\([0-9a-fA-F]{1,6})\s?", lambda m: chr(int(m.group(1), 16)), s)
    return re.sub(r"\\(.)", r"\1", s)


def validate_html(html_text: str) -> tuple[bool, tuple[str, ...]]:
    """Mail/post HTML: no external fetch of any kind. Only cid: images and
    https: links (user-clicked, never auto-fetched) may carry a URL."""
    r: list[str] = []
    if "\x00" in html_text:
        r.append("nul")
    norm = _html.unescape(html_text)
    norm = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", norm)
    low = norm.lower()
    if "<!--" in norm:
        r.append("html-comment")
    if "<![cdata[" in low:
        r.append("cdata")
    if re.search(r"<\s*(script|iframe|object|embed|form|base|meta|link|"
                 r"style|title|textarea|noscript|template|svg|math|video|"
                 r"audio|source|track|frame|frameset|applet|portal|"
                 r"plaintext|xmp|listing|noembed|noframes|button|input|"
                 r"select|keygen|isindex|menuitem|image|body|html|head)\b", low):
        r.append("forbidden-tag")
    # Tag / attribute scan (duplicate attrs are parser-differential bait).
    for tag_m in re.finditer(r"<\s*([a-zA-Z][a-zA-Z0-9:-]*)((?:[^>\"']|\"[^\"]*\"|'[^']*')*)>", norm):
        tag, attr_blob = tag_m.group(1).lower(), tag_m.group(2)
        if tag not in _ALLOWED_TAGS:
            r.append(f"tag-not-allowed:{tag}")
        attrs = re.findall(r"([a-zA-Z_:][a-zA-Z0-9_:.-]*)\s*(?:=\s*(\"[^\"]*\"|'[^']*'|[^\s\"'=<>`]+))?", attr_blob)
        seen: set[str] = set()
        for aname, aval in attrs:
            a = aname.lower()
            if a in seen:
                r.append("duplicate-attr")
            seen.add(a)
            v = (aval or "").strip("\"'")
            vl = _css_unescape(_html.unescape(v)).strip().lower()
            vl_nospace = re.sub(r"[\s\x00-\x20]+", "", vl)
            if a.startswith("on") or a in ("autofocus", "formaction", "xlink:href"):
                r.append(f"event-or-action-attr:{a}")
            if a == "style":
                r.append("inline-style")
            if a in _URL_ATTRS or a.endswith(":href"):
                if tag == "img" and a == "src" and vl.startswith("cid:"):
                    pass
                elif tag == "a" and a == "href" and vl.startswith("https://"):
                    if re.search(r"[\s<>\"']", v) or vl_nospace != vl:
                        r.append("href-whitespace-smuggle")
                else:
                    r.append(f"url-attr-not-allowed:{tag}.{a}")
            if vl_nospace.startswith(("javascript:", "vbscript:", "data:", "mhtml:", "file:", "blob:")):
                r.append("dangerous-scheme")
            if "expression(" in vl_nospace or "url(" in vl_nospace or "@import" in vl_nospace:
                r.append("css-fetch")
    # CSS anywhere (style element already forbidden; this catches <style>
    # split by comments/entities and attribute CSS).
    css = _css_unescape(low)
    css_nospace = re.sub(r"\s+", "", css)
    for pat, name in ((r"@import", "css-import"), (r"url\s*\(", "css-url"),
                      (r"expression\s*\(", "css-expression"),
                      (r"behavior\s*:", "css-behavior"),
                      (r"-moz-binding", "css-binding"),
                      (r"image-set\s*\(", "css-image-set"),
                      (r"cross-fade\s*\(", "css-cross-fade")):
        if re.search(pat, css_nospace if name != "css-url" else css):
            r.append(name)
    if re.search(r"(https?:)?//[a-z0-9.-]+\.[a-z]{2,}", low):
        # Any absolute/protocol-relative URL outside an <a href=https://>
        # already rejected above; bare URLs in text are inert, so only flag
        # when inside a tag.
        for tag_m in re.finditer(r"<[^>]*>", norm):
            inner = tag_m.group(0).lower()
            if re.search(r"(https?:)?//", inner) and not re.fullmatch(
                    r"<\s*a\s+href\s*=\s*\"https://[^\"]*\"\s*>", inner.strip()):
                # allow extra safe attrs on <a>
                if not re.match(r"<\s*a\s+[^>]*href\s*=\s*\"https://", inner):
                    r.append("external-url-in-tag")
                elif re.search(r"(src|srcset|background|poster|ping|data)\s*=", inner):
                    r.append("external-url-in-tag")
    if re.search(r"&#x?[0-9a-f]+;?\s*(?:<|javascript|url)", low):
        r.append("entity-smuggle")
    return (not r), tuple(sorted(set(r)))


# ------------------------------------------------------------------- PDF
_PDF_ACTIVE = (b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/Launch",
               b"/EmbeddedFile", b"/EF", b"/XFA", b"/AcroForm", b"/RichMedia",
               b"/SubmitForm", b"/ImportData", b"/GoToR", b"/GoToE",
               b"/SetOCGState", b"/Rendition", b"/Movie", b"/Sound")


def validate_pdf(data: bytes) -> tuple[bool, tuple[str, ...]]:
    """Signed-PDF shadow-attack gate: exactly one revision, ByteRange covers
    the whole file except the /Contents gap, nothing after %%EOF, no active
    content. Unsigned PDFs are rejected by this gate by design (it is the
    PAdES verification entry point, not a general PDF reader)."""
    r: list[str] = []
    if not data.startswith(b"%PDF-"):
        return False, ("not-pdf",)
    if data.count(b"%%EOF") != 1:
        r.append("incremental-update-or-missing-eof")
    eof = data.rfind(b"%%EOF")
    if eof >= 0 and data[eof + 5:].strip(b"\r\n \t\x00"):
        r.append("shadow-after-eof")
    if b"/Prev" in data:
        r.append("prev-chain")
    if data.count(b"startxref") != 1:
        r.append("multiple-startxref")
    if b"/Linearized" in data:
        r.append("linearized")
    for tok in _PDF_ACTIVE:
        if tok in data:
            r.append(f"active-content:{tok.decode()}")
    if b"/ObjStm" in data:
        r.append("object-stream")
    if b"/Encrypt" in data:
        r.append("encrypted")
    # Duplicate object numbers = shadow object redefinition.
    objs = re.findall(rb"(?m)^(\d+)\s+(\d+)\s+obj\b", data)
    seen: set[bytes] = set()
    for num, _gen in objs:
        if num in seen:
            r.append("duplicate-object")
        seen.add(num)
    m = re.search(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", data)
    if not m:
        r.append("no-byterange")
        return (not r), tuple(sorted(set(r)))
    a, b, c, d = (int(x) for x in m.groups())
    if a != 0:
        r.append("byterange-not-from-zero")
    if b <= 0 or d <= 0 or c < a + b:
        r.append("byterange-overlap-or-empty")
    if c + d != len(data):
        r.append("byterange-not-to-eof")
    gap = data[a + b:c]
    if not re.fullmatch(rb"<[0-9A-Fa-f\s]*>", gap.strip()):
        r.append("contents-gap-not-hex-signature")
    if b"/Contents" not in data[max(0, a + b - 64):a + b + 1] and \
       b"/Contents" not in data:
        r.append("no-contents")
    if data.count(b"/ByteRange") != 1:
        r.append("multiple-byterange")
    if len(re.findall(rb"/Type\s*/Sig(?![A-Za-z])", data)) != 1:
        r.append("sig-count")
    if b"/DocMDP" not in data:
        r.append("no-docmdp")
    else:
        pm = re.search(rb"/DocMDP.*?/P\s+(\d+)", data, re.S)
        if not pm or pm.group(1) != b"1":
            r.append("docmdp-permission-not-1")
    if b"/Filter" in data and not re.search(rb"/Filter\s*/Adobe\.PPKLite", data):
        r.append("unknown-sig-filter")
    if re.search(rb"/SubFilter\s*/(?!ETSI\.CAdES\.detached|adbe\.pkcs7\.detached)", data):
        r.append("unknown-subfilter")
    return (not r), tuple(sorted(set(r)))


# ------------------------------------------------------------ origin / auth
# 3-pillar matrix (ADR-000): id = account/security, app = identity studio,
# mail/post = isolated RPs, admin = mTLS+FIDO2, apex = static, no cookies.
ORIGINS = {
    "id":   {"host": "id.rout.be",        "aud": "rout-id",    "cookie": True,  "samesite": "Strict"},
    "app":  {"host": "app.rout.be",       "aud": "rout-app",   "cookie": True,  "samesite": "Strict"},
    "mail": {"host": "app.routmail.eu",   "aud": "rout-mail",  "cookie": True,  "samesite": "Strict"},
    "post": {"host": "app.routpost.eu",   "aud": "rout-post",  "cookie": True,  "samesite": "Strict"},
    "admin": {"host": "rout.dlp.li",      "aud": "rout-admin", "cookie": True,  "samesite": "Strict"},
    "apex": {"host": "rout.be",           "aud": None,         "cookie": False, "samesite": None},
}
ISSUER = "https://id.rout.be"
_REDIRECTS = {k: f"https://{v['host']}/auth/callback" for k, v in ORIGINS.items()
              if v["aud"] and k != "id"}


def validate_origin_auth(req: dict) -> tuple[bool, tuple[str, ...]]:
    """req keys: pillar, host, method, cookie{name,value,attrs,issued_by},
    oidc{iss,aud,redirect_uri,pkce_method,code_verifier,state,nonce},
    dpop{htm,htu,ath,iat,jti_seen,typ,alg,cnf_jkt,proof_jkt},
    token_aud, origin_header, sec_fetch_site, csrf_ok, mtls, fido2, scope,
    now. Missing security fields fail closed."""
    r: list[str] = []
    pillar = req.get("pillar")
    spec = ORIGINS.get(pillar or "")
    if spec is None:
        return False, ("unknown-pillar",)
    if req.get("host") != spec["host"]:
        r.append("host-mismatch")
    cookie = req.get("cookie")
    if not spec["cookie"] and cookie:
        r.append("apex-cookie")
    if cookie:
        attrs = cookie.get("attrs", {})
        if not cookie.get("name", "").startswith("__Host-"):
            r.append("cookie-not-host-prefix")
        if not attrs.get("Secure"):
            r.append("cookie-not-secure")
        if attrs.get("Path") != "/":
            r.append("cookie-path")
        if "Domain" in attrs:
            r.append("cookie-domain-attr")
        if attrs.get("SameSite") != spec["samesite"]:
            r.append("cookie-samesite")
        if not attrs.get("HttpOnly"):
            r.append("cookie-not-httponly")
        if cookie.get("issued_by") != pillar:
            r.append("cross-origin-cookie")
    oidc = req.get("oidc")
    if oidc is not None:
        if oidc.get("iss") != ISSUER:
            r.append("oidc-iss")
        if oidc.get("aud") != spec["aud"]:
            r.append("oidc-aud-cross-rp")
        if pillar in _REDIRECTS and oidc.get("redirect_uri") != _REDIRECTS[pillar]:
            r.append("redirect-uri-not-exact")
        if oidc.get("pkce_method") != "S256":
            r.append("pkce-not-s256")
        cv = oidc.get("code_verifier") or ""
        if not re.fullmatch(r"[A-Za-z0-9\-._~]{43,128}", cv):
            r.append("pkce-verifier")
        if not oidc.get("state") or len(oidc["state"]) < 16:
            r.append("state-weak")
        if not oidc.get("nonce") or len(oidc["nonce"]) < 16:
            r.append("nonce-weak")
        if oidc.get("response_type") not in (None, "code"):
            r.append("response-type-not-code")
        if oidc.get("alg") in ("none", "HS256", "HS384", "HS512"):
            r.append("id-token-alg")
    if req.get("token_aud") is not None and req["token_aud"] != spec["aud"]:
        r.append("token-aud-cross-origin")
    dpop = req.get("dpop")
    if pillar in ("mail", "post", "admin") and req.get("token_aud") and dpop is None:
        r.append("dpop-required")
    if dpop is not None:
        if dpop.get("typ") != "dpop+jwt":
            r.append("dpop-typ")
        if dpop.get("alg") not in ("ES256", "EdDSA"):
            r.append("dpop-alg")
        if dpop.get("htm") != req.get("method", "GET"):
            r.append("dpop-htm")
        if dpop.get("htu") != f"https://{spec['host']}{req.get('path', '/')}":
            r.append("dpop-htu")
        if not dpop.get("ath"):
            r.append("dpop-ath-missing")
        now = req.get("now", 0)
        if abs(now - int(dpop.get("iat", 0))) > 60:
            r.append("dpop-iat-window")
        if dpop.get("jti_seen"):
            r.append("dpop-jti-replay")
        if dpop.get("cnf_jkt") != dpop.get("proof_jkt"):
            r.append("dpop-key-binding")
    oh = req.get("origin_header")
    if req.get("method", "GET") not in ("GET", "HEAD") and cookie:
        if oh != f"https://{spec['host']}":
            r.append("origin-header")
        if req.get("sec_fetch_site") not in ("same-origin", "same-site"):
            r.append("sec-fetch-site")
        if pillar == "id" and req.get("sec_fetch_site") != "same-origin":
            r.append("id-sec-fetch-not-same-origin")
        if not req.get("csrf_ok"):
            r.append("csrf")
    if oh and oh not in {f"https://{v['host']}" for v in ORIGINS.values()}:
        r.append("cors-origin-unknown")
    if pillar == "admin":
        if not req.get("mtls"):
            r.append("admin-no-mtls")
        if not req.get("fido2"):
            r.append("admin-no-fido2")
        if "vault" in (req.get("scope") or ""):
            r.append("admin-vault-scope")
    if pillar == "id" and req.get("scope") and \
       any(s in req["scope"] for s in ("mail:read", "post:write")):
        r.append("id-god-mode-scope")
    return (not r), tuple(sorted(set(r)))
