# Track D — routpost + split (Tier-SSS, 2026-12-30) — ROUT / Delplanche

Production gen59 frozen: 0 merges, 0 deploys, 0 live/DNS/token mutations.
PQ-day PRs untouched. Basis Blok B #372 (routpost site) + #377 (split
batch 0 + OSSA ADR); this track is the vervolg, stacked Draft on #377.

## routpost.eu 32pp — re-verified + SEO/GEO fixed
Rebuilt from source: 32 pages (EN x-default, /nl/ /fr/ /de/), 158 files,
628,527 B, double-build identical, manifest sha256
1b681846bc94644d8d9b86921c7b6b3bae93c6aac8cbe2890dc33c562e07327a.
CID WASM 23,147 B sha256 92176eb3…827d24 (unchanged), cargo test 8/8,
scenario masks 35/128/93. Validator 73/73 PASS.
New SEO/GEO audit (`routpost/seo_geo_audit.py`, 268 checks: canonical,
hreflang x5+x-default, JSON-LD @graph parse, OG/Twitter, description
length, 0 external, 0 data:, unique titles, sitemap 24, robots/llms/
security.txt/manifest/SRI/provenance) initially 258/268: 9 descriptions
>200 chars, 2 duplicate titles across locales. Fixed in builder
(locale-suffixed titles, sentence-boundary meta cut), rebuilt:
**268/268 PASS**, validator still 73/73. HD screenshots: 24 PNG at
deviceScaleFactor 2 (desktop 2880x1800, mobile 780x1688) + OG 1200x630
+ print PDF, overflowX false on all, CLS max 0.0014 (measurements.json;
meta-only change, no visual delta, shots remain valid).
Honest gaps: not deployed, no DNS changed, sending not open, unsigned
pre-Fase-0, RFC matrix design-target/modelled only.

## Split-drain batch 1 — os->admin real production edges 3 -> 0
- `platform-features.server.ts`: audit-write port injected by admin
  caller (`admin-platform.functions.ts` passes `writeAudit`); os imports
  no admin module. Behaviour identical (same entry, same catch).
- `feature-blocks.server.ts` (new, os read model): `isFeatureBlocked`
  SQL verbatim from admin-access; admin-access re-exports it;
  `studio-profile.server.ts` imports the read model, not admin.
- `contact-triage.server.ts` -> `contact-triage-admin.server.ts`
  (staff-only re-bucket, deleted old path); caller + test repointed.
Recount (static+dynamic, `split/recount_edges.py`):
os->admin **29 -> 27** = 19 classifier mis-buckets + 7 admin tests +
1 allowed lazy shell + **0 real production edges**.
admin->os+web 430 -> 431 (+1 feature-blocks re-export; stated, not
rounded — direction is correct, drain batches 2+ remove it).
Tests: vitest contact-triage + admin-import-boundary +
admin-permission-isolation **18/18 PASS**. Full tsc UNVERIFIED locally
(VM heap, as batch 0); Draft CI is the gate. Standalone admin build
remains FAIL until batches 2-7; not claimed.

## Sender Attestation ADR
OSSA Draft ADR carried forward + addendum: closed wire format
(`OSSA-Attestation` header, unknown fields rejected), canonical signed
bytes, 7 negative-test gates, delegation split post/mail/auth.
Draft, unnumbered, authorizes nothing.

## Clean-room exports v0.1 standalone (`exports/`, each verify.py PASS)
- `rout-spec-v0.1`: 0 code, DTO contracts (audit port, feature-block
  read, OSSA, CID mask) + manifest.
- `rout-web-public-v0.1`: routpost builder + CID WASM source +
  validator + SEO/GEO audit; routmail-dist asset dependency stated.
- `rout-ops-v0.1`: gates (all BLOCKED) + defensive DNS design target.
No repos created (ADR-000 0-empty-repos; bootstrap/v0.1 until owner
hardware-signs main after Fase 0).
