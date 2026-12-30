# Track A — routmail Tier-SSS site/WASM/SEO (ROUT / Delplanche)

gen59 frozen · 0 live/DNS/cloud mutations · 0 merges · main untouched ·
PQ-day PRs untouched. Stacked Draft on #370 only.

## #370 verified (live API, 2026-12-30)
- PR #370 open Draft, `draft/launch-gate-routmail-eu-v2` @
  `b11d7edfc65c50a516a0a464e070a18c89147275`, base main `e4f4c754…`,
  297 files (204 site), title claims 32-page site + validator 98/98.
- CI on head: 37 checks, 35 success, 2 failure (Supply chain,
  cargo-vet ratchet) — pre-existing, not touched by this track.
- Copy reused honestly: Zero-Disk, 4 tiers, Native-Only Lock, honest
  threat model, pre-launch status. One correction: #370 Inspector
  PADME(100)=112 used a coarser bucket; Tier-SSS uses standard PADME
  (100→104, 1025→1088) and documents the change on docs.rout.be.

## PQ WASM (real, lazy)
Rust `wasm32-unknown-unknown`, 94,504 B,
sha256 `31c0a625e1cd047e9d2123c3ff6130e93f6052df2a27a2211467b2f3d42c59d3`,
**0 imports**. X25519 + ML-KEM-768 → HKDF-SHA256 (transcript salt,
hybrid AND) → XChaCha20-Poly1305, AAD=1157 B header, PADME padding,
fail-closed (magic/version/length/PADME/trailing/non-contributory/AEAD).
Randomness explicit from `crypto.getRandomValues` (88 B); kernel
deterministic given inputs. Pinned envelope vector sha256
`4592abfe…ee1981`. Fetched only on first Inspector click, SRI page,
ephemeral demo keys, production keys native-only.
- `cargo test --release`: **7/7 PASS** (PADME vectors+20k sweep,
  roundtrip 0..16 KiB, pinned hash, tamper 14 positions+truncation+
  trailing, wrong-half hybrid AND, length hiding, oversize/bad EK).
- Node smoke on dist wasm: imports 0, pub 1216 B, envelope 1221 B,
  roundtrip true, tamper code -4, PADME 104/1088/17408.
- Browser drive: keygen→encrypt (1237 B = 1157+64+16)→decrypt ✓→
  tamper rejected code -4. CLS during demo 0.

## Site / SEO
- routmail.eu dist: 36 HTML (9 pages × en/nl/fr/de) + 36 .md twins;
  docs.rout.be dist: 16 HTML + 16 .md. Total dist 404 files with
  .br/.gz, 2.3 MB; reproducible double-build byte-identical.
- JSON-LD every page anchored `@id https://rout.be/#org`
  (Organization/WebSite/WebPage/BreadcrumbList), canonical, hreflang
  ×4 + x-default, OG/Twitter, hashed assets + SRI, font preload.
- Compare matrix 10 rows × 4 languages, archetypes not named
  competitors, ROUT column = design target, pre-launch loss stated.
- llms.txt origin disambiguation + anti-invention rules, llms-full.txt,
  sitemap.xml xhtml:link ×5 per URL, lastmod `2026-12-30` from
  `git log content/content.py` (provenance-flagged), robots.txt with
  AI-crawler allows.
- security.txt RFC 9116 both origins; clearsign tooling fail-closed
  (exit 2 without owner key, no signature fabricated) — **BLOCKED on
  owner ceremony**, status `pre-fase0-unsigned`.
- Custom theme toggle (switch, CSS `:has` JS-off + localStorage
  enhancement, transform knob), mobile nav wraps, overflowX false.
- Validator: **832/832 PASS**. MANIFEST routmail
  `55a2452a…b68df9`, docs `3c5a33f7…47da3d9`.
- Screenshots 37 (9 pages × 1440/390 × light/dark + PQ demo),
  **max CLS = 0**, overflowX 0/36, dark bg rgb(16,17,20) verified.
  measurements.json sha256 `22ab9cb2…5076`.

## Honest gaps
- architecture/security/legal/privacy/docs bodies EN-canonical;
  titles/leads/nav/compare/inspector fully 4-lang. Stated in llms.txt.
- Not deployed; Caddy/CSP fragment is a fragment (hash
  `sha256-CsMK+9LHkr1Nzo6AJvMBRrkaHH7xfRdDkUatOlf+aSo=`), untested live.
- WASM 94.5 KB is the ML-KEM cost; lazy-load keeps it off first paint.
- security.txt clearsignature + artifact signing: owner Fase-0 gate.
