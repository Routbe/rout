# Deepening 7 — shadow build proof + real logo/BIMI/inspector — ROUT / Delplanche

Production gen59 frozen. 0 deploys, 0 merges, 0 live/token/DNS mutations.
PRs #339, #343, #345–#354 untouched. Draft only, isolated new paths.
Source tree: local clone at `e4f4c7549e90b3401235ecc25a6b4047540c3d47`
(2026-12-27, #344), clean before and after. Draft heads are off-limits,
so this is the latest tree available without touching them — stated, not
hidden.

## WP3 — shadow workspace build proof: separation PASS, standalone build FAIL (exact blockers)

Physically assembled in `/tmp/rout-deep7/shadow/` from the 48h WP3
classifier inventory (`wp3-shadow/shadow_build_proof.py`, `result.json`):

| tree | files | bytes | foreign-bucket files |
|---|---|---|---|
| rout-os | 2676 | 15,729,728 | **0** |
| rout-admin | 126 | 791,930 | **0** |

- **os → admin: 7 imports, not 0.** 1 production
  (`src/lib/badge-claims.server.ts -> src/lib/admin-assert.server.ts`)
  + 6 in admin test files. So "os contains 0 admin bytes" is **FAIL**
  at import level; needle scan: 17 os files contain `/admin/`,
  3 contain `adminAccessDecision`, 3 contain `rout-admin` (strings,
  not admin code — the only admin code reachable is via that 1 import).
- **admin → public/os: 326 imports** (324 → rout-os, 2 → rout-web-public:
  `ShowcaseAdminPanel.tsx -> PhoneShowcase.tsx`,
  `admin-access.server.ts -> legal-name.ts`). "admin 0 public imports"
  is **FAIL** today; drain batches are in the 48h WP3 playbook.
- Other os cross-imports: connectors 222, tcb 158, ops 133,
  web-public 113, mail 23, post 3, delete-review 3.
- `tsc --noEmit` per isolated tree (real typescript from a partial
  `bun install`: 396 packages ok, 463 failed; only external module
  missing is `lucide-react`): rout-os exit 2, 1417 errors, of which
  1267× TS2307 missing module (911 internal cross-tree, 356 lucide);
  rout-admin exit 2, 548 errors, 518× TS2307 (471 internal, 45 lucide,
  2 node types). Remaining errors are downstream of the missing modules.
- Bundler probe (`bun build`): rout-os entry `src/router.tsx` fails on
  `./routeTree.gen` (generated file classified delete-review — it must
  be regenerated per tree at cut); rout-admin synthetic route entry
  fails on `@/components/layout/AppLayout`, `@/lib/app-domains`,
  `@/components/ui/button`, `lucide-react`, `@tanstack/router-core`.
- Verdict: **physical separation proven; standalone build BLOCKED** by
  the exact imports above. No theatre: this is the measured state at
  e4f4c754, consistent with Golf 5 (shared→admin 1, admin→public ~181
  on #349 zone definitions; different metric, same direction).

## WP2 — real logo, BIMI, archive-paper sites, inspector: PASS (isolated)

- Real ROUT rabbit from `public/logo.svg`
  (sha256 `6838b3be…6ee3`, 32,531 B) converted to RFC 9495 BIMI SVG
  Tiny PS (`wp2-brand-sites/build_bimi.py`): geometry preserved,
  coordinates rescaled 20480→2048 with rounding from absolute points
  (no accumulation), solid archive-paper background, ink symbol,
  accent square for mail `#B3261E` / post `#1B365D`, no
  script/image/use/text/gradient/animation/external reference.
  `rout.svg` 24,663 B, `rout-mail.svg`/`rout-post.svg` 24,733 B —
  all < 32 KB. Placeholder gone. VMC/CMC + DNS remain owner gates;
  nothing live changed.
- Sites (`wp2-brand-sites/sites/`, 56 pages): real logo in every
  header (all languages, dark-mode inverted), archive-paper tokens
  verified, `border-radius:0` everywhere, 0 external requests.
  **Found and fixed:** dark-mode link contrast in the bundle failed
  WCAG (mail red 3.0:1, post blue 1.62:1 on obsidian); isolated sites
  now use signal `#E04F45` (5.01:1) and post-dark `#8FB0E8` (8.9:1).
  Token file has no post-dark accent — gap named for rout-spec.
- Live Packet / ZK Inspector (`en/inspector.html` per site, vanilla
  inline JS, CSP `default-src 'none'`, noscript fallback, aria-live,
  reduced-motion honoured, 44px targets): 5 scenarios each
  (mail: passkey, magic link, tombstone, DMARC+BIMI, sealed envelope;
  post: signed opt-in, CID anti-tracking, RFC 8058, breaker, sealed
  campaign), step/play/reset, server-view toggle hiding plaintext,
  real in-browser SHA-256. Ledger toggle on mail `ledger.html` /
  post `breaker.html` with noscript fallback. JS exists on exactly
  those 4 pages; the en index 0-JS claim was re-scoped honestly
  (other languages still carry the old claim — copy debt, named).
- Validator `wp2-brand-sites/validate.py`: **23/23 PASS**, including
  5 negative BIMI mutations (script/external/no-title/wrong-profile/
  text) all rejected.
- Headless Chromium (CDP, `shots.mjs`): 17 screenshots
  (mail/post index+inspector × desktop1440/mobile390 × light/dark +
  scenario-5 server view + BIMI marks). All 16 measurements:
  **overflowX false, CLS 0**, button height 44px, correct
  paper/obsidian backgrounds. Interaction proof: scenario 5 +
  server view hides plaintext row, SHA-256 computed
  (`37724773…`), ledger toggle expands (`aria-expanded=true`).

## Honest limits

- WP3 build proof is at e4f4c754, not at Golf draft heads (off-limits).
- `lucide-react` missing from the partial install inflates tsc counts
  by exactly the stated amounts; internal cross-tree counts are exact.
- Inspector is a labelled simulation; SHA-256 is real, envelopes are not.
- BIMI display still needs DMARC enforcement + VMC/CMC + DNS — owner GO.
- Inspector/ledger JS is en-only; nl/fr/de inspector pages not built.
