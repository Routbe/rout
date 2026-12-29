# rout-web-public — static apex sites for routmail.eu / routpost.eu

**DRAFT, NOT LIVE.** Production stays frozen on gen59. Nothing here changes
DNS, a host, a mailbox or a sending path. Both domains remain in phase 1
(defensive: null MX, SPF `-all`, strict DMARC — see the routmail/routpost
blueprint PR). These sites are the phase 2 public face, built and proven in
CI long before any edge serves them, and serving them needs its own
explicit akkoord per domain.

Per ADR-000 this folder is the in-monorepo staging form of the future
`rout-web-public` repository (static, cookie/secret-free product sites,
attribution only **ROUT / Delplanche**, no private name). It is physically
separate from the privileged `rout-mail` / `rout-post` backends: no auth,
no session, no API, no secret ever enters this tree.

## What is here

- `design-tokens.json` — monochrome brutalism tokens, the single source
  for CSS: black/white/gray only (equal RGB channels), radius `0`, no
  gradients, shadows, blur, animation or webfonts (system stacks only).
- `content/ui.json` — languages (en/nl/fr/de), site/page registry, UI
  strings and the hard non-claims per site and language.
- `content/<site>.<lang>.json` — page content: routmail.eu 7 pages,
  routpost.eu 6 pages, each in 4 languages (52 pages). Every page carries
  a localised inline-SVG flow diagram and the non-claims box.
- `tools/build.py` — deterministic stdlib-only builder (no clock, no
  randomness, no network). Renders `public/` plus `MANIFEST.sha256`.
- `tools/validate.py` — seven fail-closed validators (below).
- `tools/test_validate.py` — negative mutation tests; each validator must
  prove it can fail.
- `public/` — committed generated output, so reviewers see exactly what
  would be served. CI rebuilds and diffs: any drift fails.
- `docs/DEPLOYMENT.md` — required edge headers and the phase gates.

Per domain the output contains the 4-language pages with reciprocal
hreflang + canonical, one shared `assets/site.css`, `brand/bimi.svg`
(SVG Tiny P/S, monochrome ROUT symbol), `brand/lockup.svg`
(ROUT // MAIL / ROUT // POST), `favicon.svg`, `llms.txt` (hard
non-claims), generated `llms-full.txt`, `sitemap.xml` with hreflang
alternates, `robots.txt`, `.well-known/security-status.json` and
`.well-known/graph.jsonld`. JSON-LD on every page is a linked `@graph`:
Organization ROUT (`https://rout.be/#organization`) with parent
Delplanche, the WebSite, the WebPage and breadcrumbs. No Person node.

## Invariants (validator-enforced)

1. **Structure** — exact page sets (7 + 6) × 4 languages, field parity.
2. **Tokens** — monochrome only, radius 0, CSS byte-equals the token render.
3. **HTML** — 0 executable JavaScript (JSON-LD only), 0 external requests,
   0 forms/iframes/images/trackers, complete hreflang, draft banner.
4. **Budget** — gzip(HTML + CSS) < 40 KB per page (measured max ≈ 4 KB).
5. **Metadata** — JSON-LD graph shape, sitemap/hreflang completeness,
   BIMI Tiny P/S profile, robots.
6. **Claims** — hard non-claims present in `llms.txt` and on every page,
   banned marketing claims absent everywhere, `llms-full.txt` and
   `security-status.json` generated with zero drift, status stays
   `draft-not-live`.
7. **Reproducibility** — double build bit-identical, `MANIFEST.sha256`
   exact and sorted, committed `public/` equals a fresh build.

## Run locally

```text
python3 tools/build.py
python3 tools/validate.py
python3 -m unittest discover -s tools -p 'test_*.py'
```

## Honest limits

- Content describes a design. Wording is deliberately non-live ("designed
  to", phase gates, non-claims box on every page); validator 6 bans the
  usual launch vocabulary in all four languages.
- BIMI here is the artwork only. A BIMI DNS record, VMC/CMC certificate
  and DMARC enforcement proof belong to the mail phase gates, not here.
- Headers, TLS, HSTS and the phase 1 → phase 2 edge switch are deployment
  concerns documented in `docs/DEPLOYMENT.md`; this PR applies none of it.
