# Block1A launch-gate — routmail.eu site + recon (ROUT / Delplanche)

gen59 frozen, 0 live mutations, 0 merges, PQ PRs untouched. No GitHub push.

## Recon (recon/recon.json + recon.md, 2026-12-30)
- dig UDP REFUSED by sandbox resolver (exact output logged); DNS via Cloudflare DoH.
- routmail.eu NS ns11/ns12.infomaniak.ch (TTL 3600 ⚠>300), A 128.65.195.180 (300), no AAAA,
  MX 5 mta-gw.infomaniak.ch (3600 ⚠), SPF -all, DMARC p=reject, no CAA, DS+DNSKEY present, AD=true (DNSSEC validating).
  www A same (300), no AAAA/MX/TXT/CAA. Most TTLs 3600 ⚠>300 (flagged per record).
- Registrar UNVERIFIED: rdap.org 403, rdap.eurid.eu empty/blocked, RIPE 400. Not inferred from NS.
- rout.be 200, signup https://rout.be/auth/sign-in (200, "Sign in or sign up"),
  JSON-LD @ids #website/#org/#founder/#app/#source (person name redacted per attribution rule),
  MX 5 mta-gw.infomaniak.ch → hallo@rout.be usable in security.txt.
- Live routmail.eu = Infomaniak placeholder "Welcome to routmail.eu" (Apache). Not deployed by us.

## Dist (dist/routmail-eu, 124 files, 436,288 B)
24 pages (EN root x-default, /nl/ /fr/ /de/ × home/legal/privacy/inspector/404/50x),
honest JS copy 4 langs, post-dark #6B94D6 (6.37:1) → #8FB0E8 (8.9:1) in CSS + tokens,
zero-JS dark toggle (:has), print/forced-colors/reduced-motion, OG 1200×630 PIL + BIMI rabbit,
favicon set, manifest, security.txt (Expires 2027-06-30, hallo@rout.be),
security-status.json artifact_signing=pre-fase0-unsigned, llms/robots/sitemap/hreflang,
0 data: URIs, 0 external requests, SRI sha384, .br/.gz precompress, MANIFEST.sha256,
provenance.json, verify-live.sh, reproducible double-build identical, dist tar.zst.

## WASM inspector (real, not fake)
Rust wasm32-unknown-unknown, 3,941 B, 0 imports, check_crlf (CRLF smuggling mask) + padme_bucket.
cargo test 6/6, node smoke mask=1/PADME(100)=112, browser proof via local http:
"mask 1: bare LF · PADME bucket(100) = 112". CI workflow .github/workflows/wasm.yml included anyway.

## Validator / screenshots
tools/validate.py 43/43 PASS. Screenshots: 16 (home/legal/404/inspector × 1440/390 × light/dark,
overflowX false, correct paper/obsidian) + OG, in screenshots/ with measurements.json.
Note: SRI stylesheet is blocked under file:// (opaque origin); screenshots taken over local http, as deployed.

## Task B upgrade (2026-12-30) — 10/10 pass, still 0 live mutations
- 32 pages: EN root x-default, /nl/ /fr/ /de/ x home/architecture/security/legal/privacy/inspector/404/50x.
  Architecture: Zero-Disk Rust SMTP, 4-tier model, role split routmail.eu vs app.routmail.eu vs rout.be,
  message path, honest pre-launch status. Security: ROUT-POLICY-V2, Native-Only Lock, honest threat
  model (protects / does not), 12-row RFC matrix labelled design-target/modelled, never live.
  Sitemap 24 canonical URLs + hreflang, nav/hreflang/llms/llms-full updated, security.txt Policy -> /security.html.
- Design: archive grid 1px #D8D3C8/#23262A, 0px radius, numbered mono indices 01//, serif display
  (tracking -0.025em, lh 1.06, italic seal-red accent), sans body, mono tnum/slashed-zero for
  addresses/hashes/RFC. Wordmark rabbit + rout ink #121314/#F2EFE9 + mail seal-red #B3261E/#E04F45
  + .eu stone #5E5B54. Hero: two straight archive cards, Tier 1 alex.vermeer@routmail.eu with
  Prussian-blue (#1B365D) circle stamp ROUT·EU·VERIFIED over Tier 2 kestrel4827@u.routmail.eu,
  Tier 3/4 note. Self-hosted WOFF2 (real subsets pinned in site/fonts/, hashes in provenance):
  Noto Serif 400/italic/600, Noto Sans 400/700, DejaVu Sans Mono 400/700 = 7 files, 79,028 B total.
  Zero-JS dark toggle, print, forced-colors, reduced-motion kept.
- Inspector: 5 clickable scenarios (DMARC+pinning PASS 250, pinning mismatch 550, default-deny
  sender-not-allowlisted (OFF) 550, bare-LF 550 5.5.2 mask 1, reverse-alias HMAC) + E2EE ledger
  toggle (CSS :has, JS-off usable; server PADME ciphertext 74B->80B vs device plaintext).
  Real Rust WASM: scenario state machine + SHA-256/HMAC-SHA256 (FIPS/RFC 4231 vectors) +
  check_crlf + padme + ledger length in wasm/src/lib.rs; JS is DOM glue only, 0 network beyond
  same-origin SRI-checked wasm fetch. cargo test 11/11. All scenario cards fully readable JS-off.
- WASM: 6,385 B, 0 imports, sha256 be0b7c1a3b89ebaa15ed75f4bc6351cb9920724aecbb4933a65c89af03dcdbbd,
  SRI sha384-kB1OAcnisUb/YB+Na77VUWJvuCwPC9//9KwLiUJ7ZQYkZZUG7D78FRLIRZZyp8Qp.
  Alias HMAC a99a9654b9e5fd90e515d6c8d4dcd5db48ec6622de403a1516cc74a2f5287985 (public demo key).
- Dist: 158 files, 705,884 B, MANIFEST 157 entries sha256 abcc11ad6cf6178eadc570968913a48fe24269606f2d7669f07cb2a08d24f8c5,
  double-build identical, .br/.gz precompress, SRI css/js/wasm, tar.zst 458,485 B
  sha256 d776e9a7fc1c74ab25ebfe6a6b7b8f1399ecc03819e20b5f1ab6ebddd2f0e2a7.
- Validator tools/validate.py 98/98 PASS. Screenshots: 24 HD (home/architecture/security/inspector/
  legal/404 x desktop1440/mobile390 x light/dark, deviceScaleFactor 2) + OG 1200x630 +
  architecture-print.pdf (63,058 B) in screenshots/ with measurements.json: overflowX false on all 24,
  CLS max 0.0139 (most 0), correct paper/obsidian. Chromium WASM proof: all 5 verdicts live,
  ledger 80, device view toggles, CRLF mask 1 / PADME(100)=112.
- Not done / honest gaps: not deployed, no live SMTP (design model only), artifact unsigned
  pre-Fase-0, edge/ and redteam-fix/ untouched, no GitHub push.
