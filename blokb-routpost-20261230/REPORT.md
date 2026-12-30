# Blok B track 3 Golf 1B — routpost.eu site (ROUT / Delplanche)

Production frozen, 0 live DNS/cloud/deploy, PQ-day PRs untouched.
Basis: routmail builder/dist (launch-gate-20261230) + routpost content basis
(rout-48h-20261229 wp2-spec-web). Post-engine Draft #359 not touched.

## Dist (site/dist/routpost-eu, 158 files, 631,716 B)
32 pages: EN root x-default, /nl/ /fr/ /de/ x home/architecture/security/
legal/privacy/inspector/404/50x. Prussian ink-blue #1B365D light (10.56:1 on
Archiefpapier #F2EFE9) / #8FB0E8 dark (8.90:1 on Obsidiaan #0B0C0D), archive
grid #D8D3C8/#23262A, 0px radius everywhere (square stamp), serif display
tracking -0.025em lh 1.06 italic Prussian accent, mono tnum/slashed-zero,
zero-JS dark toggle (:has), print/forced-colors/reduced-motion, real rabbit
logo + BIMI (tiny-ps, retitled ROUT Post) + fonts/icons reused from routmail
dist with source SHA-256 in provenance.json, OG 1200x630, favicon set,
manifest (theme #1B365D), security.txt (Expires 2027-06-30, contact
hallo@rout.be, Policy /security.html; routpost.eu Null MX RFC 7505 defensive
design target stated on legal pages), security-status.json
pre-launch/pre-fase0-unsigned/deployed=false, llms/robots/sitemap (24 URLs)/
hreflang, 0 data: URIs, 0 external requests, SRI sha384 css/js, .br/.gz
precompress, MANIFEST.sha256 (157 entries), verify-live.sh (not run),
reproducible double-build identical, dist tar.zst.

Architecture: consent ledger (signed GDPR double opt-in, RFC 8058, permanent
suppression), CID compiler, role split routpost.eu static Null MX /
app.routpost.eu isolated OIDC+PKCE+DPoP / rout.be identity, web archives on
separate eTLD+1 sandbox, complaint breaker <0.08%. Security: ROUT-POLICY-V2,
Native-Only Lock, protects / does-not-protect, 8-row RFC/BIMI matrix labelled
design-target/modelled, never live.

## CID compiler WASM (real, not fake)
Rust wasm32-unknown-unknown, 23,147 B, 0 imports,
sha256 92176eb336cc5d3fdd82dcb6008620834b2ba53b74007f3fa5cce845ca827d24.
Real transform: remote <img> rewritten to cid:routpost-N@routpost.eu (alt
kept), tracking pixels removed, <script> blocks removed, on*= handlers and
javascript: URLs stripped/blocked, remote CSS (@import/url(http)) dropped,
form/iframe/meta-refresh dropped, utm_*/mc_eid/mc_cid/fbclid/gclid/msclkid/
_hsenc/vero_id parameters stripped keeping real params, cid: parts kept,
oversize input refused fail-closed (mask 256, no output). Findings mask +
8 counters. cargo test 8/8. JS is DOM glue only; WASM fetched same-origin and
SHA-384-verified before instantiation (fail-closed).
Scenario verdicts embedded JS-off in all 4 Inspector pages are computed by
running the same WASM under node at build time: tracked mask 35, clean cid:
mask 128, hostile mask 93. Chromium proof: compile-default + all 3 samples
reproduce masks 35/128/93 with identical compiled output.

## Validator / screenshots
tools/validate.py 73/73 PASS. Screenshots: 24 (home/architecture/security/
inspector/legal/404 x desktop1440/mobile390 x light/dark, deviceScaleFactor 2)
+ OG + architecture-print.pdf in site/screenshots/ with measurements.json:
overflowX false on all 24, CLS max 0.0014, correct paper/obsidian.

## Honest gaps
Not deployed, no DNS changed, sending not open, artifact unsigned pre-Fase-0,
RFC matrix is design-target/modelled only. WASM is 23,147 B (larger than the
routmail kernel; it is a full HTML transformer, buffers fixed 64KiB in /
128KiB out). Dist not in the Draft PR (source + MANIFEST/provenance only);
rebuild is reproducible via site/tools/build.py.
