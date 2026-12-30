# rout-post-engine

ROUT POST anti-tracking engine. ROUT / Delplanche. MPL-2.0.

The deterministic core of ROUT POST: a newsletter edition is *compiled*,
not templated, and tracking is a compile error.

## What it does

| Module | Guarantee |
|---|---|
| `compile` | Author HTML + local assets → canonical edition, **zero external requests**. Images become `cid:` `multipart/related` parts; tracking pixels, scripts, forms, SVG/MathML, MSO conditionals, `<link>` preload/stylesheet, event handlers and `srcset`/`background`/`ping` are stripped and counted in a removal report. |
| `css` | Allowlist CSS compiler: `@import`/`@font-face`/`@media` dropped, `url()`/`expression()`/escapes decoded-then-rejected, hidden-content declarations (`display:none`, `font-size:0`, transparent, …) removed. |
| `url` | Link sanitizer: `utm_*`/`fbclid`/`gclid`/… stripped, redirect wrappers (Facebook/Google/Outlook SafeLinks/Mailchimp/…) unwrapped to the destination, dangerous schemes and credential URLs dropped, fixed `rel="noopener noreferrer"`. |
| `compile::edition_hash` | Canonical SHA-256 over HTML + text + sorted CID parts (domain-separated, length-prefixed). |
| `transparency` | RFC 6962 Merkle log of edition hashes: inclusion + consistency proofs, append-only verifiable. |
| `consent` | GDPR double opt-in: peppered subject hashes (no raw address, no IP, no user-agent), single-use expiring tokens stored only as hashes, signed consent receipts with Ed25519 / ML-DSA-65 envelopes. Signature crypto is injected by the host (`Signer`/`Verifier` traits); this crate defines canonical bytes and validates envelope shape. |
| `unsubscribe` | RFC 8058 one-click: header generation + exact request validation (POST + form content-type + exact body), so scanners/prefetchers cannot unsubscribe anyone. |
| `breaker` | Spam/bounce circuit breaker: sending halts at a complaint rate of **0.08 %** (8/10,000), hard bounces at 2 %, integer-only arithmetic, atomic counters, cooldown + half-open probe budget. Threshold predicate is Kani-proved. |
| `feeds` | RSS 2.0, Atom and ActivityPub outbox from the same editions, edition hash attached, deterministic ordering/escaping. |
| `origin` | Sandbox-origin validator: archive origin is exactly `https://routpost.eu`; **every subdomain is rejected** for archive serving. `app.routpost.eu` is a separate trust zone with its own validator. |
| `mime` | Deterministic `multipart/related` assembly (boundaries from the edition hash, CID parts sorted, RFC 8058 headers, header-injection rejected). |
| `sha256` | In-crate FIPS 180-4 SHA-256, pinned to NIST vectors. Zero dependencies overall. |
| `verify` | Independent second scanner: compiled output must re-scan clean (zero external fetches, scripts/active elements, event handlers, CSS fetches; CID images only) and recompile byte-identically with the same assets. |

## Invariants

- `#![forbid(unsafe_code)]`, **zero dependencies**, no I/O, no network,
  no clock, no RNG. Time, tokens, peppers and keys are host-supplied;
  identical input compiles to identical bytes everywhere.
- Fail closed: unrecognized markup/CSS/URLs are dropped and counted,
  never passed through. Foreign content, namespaced VML/MSO elements,
  CDATA, doctypes with internal subsets and bogus comments are dropped
  as whole subtrees; CSS values pass a function allowlist (no `url`,
  `image-set`, `cursor` fetch, `@import`/`@font-face`/`@media`);
  IDN/punycode and ROUT/Delplanche lookalike hosts, private/reserved
  IP literals and unwrappable redirect wrappers are dropped links.
- Bounds: input ≤ 2 MiB, ≤ 128 assets, asset ≤ 5 MiB, nesting ≤ 64,
  URL ≤ 4 KiB.

## Verify

```sh
cargo test                 # adversarial corpus + Tier-S strict suite (mXSS/VML/MSO/CSS/IDN/redirect)
cargo clippy --all-targets -- -D warnings
cargo run --release --example differential_fuzz -- 2000000
                           # differential idempotence fuzz: second-scan clean + byte-identical recompile
cargo kani                 # breaker threshold + origin proofs (needs cargo-kani)
cargo +nightly fuzz run differential   # optional, in fuzz/
```

This crate is intentionally detached (`[workspace]` in its manifest):
it builds and tests standalone without touching the repository root or
CI wiring. Wiring it into a workspace/host binary is a separate,
explicitly approved step. Production remains frozen; this is Draft-only
work.
