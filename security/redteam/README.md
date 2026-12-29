# ROUT redteam corpus — Track 4

Attribution: ROUT / Delplanche.

Adversarial, executable, fail-closed corpus. Self-contained: Python 3
stdlib only, no network, no secrets, no production code touched.

## Scope — read this first

`validators.py` contains **minimal reference validators**, not the
production engines. The production mail, HTML-sanitiser, PDF/PAdES and
auth engines live in Tracks 1–3 and are not merged at gen59 (frozen).
This corpus pins the required verdict for every attack shape so that,
when those engines land, the corpus is re-pointed at them **unchanged**:
every REJECT case must still reject for a stated reason, every ALLOW
case must still pass. Nothing here claims production is already safe
against these attacks; it claims the gate that will prove it exists,
runs, and is sensitive (mutation negatives included).

## Suites (222 cases)

| Suite | Reject | Allow | Covers |
|---|---|---|---|
| SMTP/MIME | 51 | 4 | DATA dot-terminator smuggling (bare LF/CR, `.`/`..`/`. `/` .`), NUL, duplicate singletons, forged Authentication-Results, encoded-word addr, boundary confusion, base64/QP smuggling, dangerous charsets, nested message/rfc822, filename traversal/ADS/double-ext/RFC 2231/bidi, active attachments |
| HTML/CSS tracker | 77 | 5 | External fetch via img/srcset/dynsrc/background, script/iframe/object/embed/form/base/meta-refresh/link-prefetch, CSS `@import`/`url()`/expression/escapes/image-set, SVG/MathML, template/noscript/title/textarea/plaintext breakouts, duplicate attrs, entity/tab scheme smuggling, event attrs, `ping`, cite/longdesc/usemap |
| PDF shadow/ByteRange | 23 | 3 | Incremental updates, `/Prev` chains, shadow content after `%%EOF`, duplicate (shadow) objects, ByteRange not-from-zero/overlap/not-to-EOF, non-hex Contents gap, second signature, DocMDP P≠1, JavaScript/OpenAction/AA/Launch/EmbeddedFile/XFA/AcroForm/GoToR, object streams, encryption, linearization |
| Origin/auth matrix | 52 | 7 | id/app/mail/post/admin/apex isolation, `__Host-` cookie rules (Secure, Path=/, no Domain, SameSite=Strict, HttpOnly), cross-origin cookie/token-aud, OIDC iss/aud/redirect-exact/PKCE-S256/state/nonce/alg, DPoP typ/alg/htm/htu/ath/iat/jti-replay/key-binding, CSRF + Origin + Sec-Fetch-Site, admin mTLS+FIDO2 and no vault scope, id no god-mode mail/post scope, apex no cookies |

HTML policy: no external fetch of any kind. Only `cid:` images and
user-clicked `https://` links may carry a URL; inline `style` is
rejected outright. PDF policy: this is the PAdES verification entry
point — unsigned or multi-revision PDFs reject by design.

## Run

```sh
python3 security/redteam/run.py
python3 -m unittest discover -s security/redteam -v
```

CI: `.github/workflows/security-redteam.yml` (path-filtered to this
folder + itself). Exit code is non-zero on any verdict or reason
mismatch; counts below the suite minimums fail the gate.
