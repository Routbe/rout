# ROUT // MAIL Tier-SSS site (routmail.eu + docs.rout.be)

ROUT / Delplanche · MPL-2.0 · **pre-launch, not deployed, no signup.**

Stacked on PR #370 (`draft/launch-gate-routmail-eu-v2`): the 32-page
archive-paper site, verified copy, honest pre-launch status. Tier-SSS adds:

- **Real PQ WASM demo** (`wasm/`): X25519 + ML-KEM-768 (FIPS 203) →
  HKDF-SHA256 → XChaCha20-Poly1305, PADME length hiding, fail-closed
  parsing, 0 imports, lazy-loaded on first Inspector use only.
  Randomness is supplied explicitly by `crypto.getRandomValues`;
  demo keys are ephemeral, production keys are native-only.
- **CLS-0 gate** (`tools/screenshots.mjs --gate`): headless Chromium,
  desktop 1440 + mobile 390, light + dark, custom theme toggle
  (CSS `:has` + localStorage enhancement, no cookie).
- **SEO/identity**: JSON-LD graph anchored at `https://rout.be/#org`
  on every page (validator-enforced), canonical + hreflang en/nl/fr/de
  + x-default, OG/Twitter, content-hashed assets with SRI.
- **.md twins** for every page, **llms.txt** origin disambiguation
  (routmail.eu vs app.routmail.eu vs rout.be vs routpost.eu),
  llms-full.txt, **xhtml sitemap** with git-derived lastmod, robots.txt
  with explicit AI-crawler allows.
- **Compare matrix** in 4 languages: archetypes, not named competitors;
  ROUT column labelled design target, pre-launch loss stated.
- **security.txt** (RFC 9116) + fail-closed owner clearsign tooling
  (`tools/clearsign-security-txt.sh`); unsigned until that ceremony.
- **docs.rout.be** static dist: PQ envelope spec, security.txt,
  publishing rules. Same generator, same validator.

## Build

```sh
./tools/build.sh        # cargo test + wasm + site + validate + node smoke
node tools/screenshots.mjs --gate   # CLS-0 + PQ demo drive + screenshots
```

Outputs: `dist/routmail-eu/` (36 pages + 36 .md twins),
`dist/docs-rout-be/` (16 + 16), each with MANIFEST.sha256,
provenance.json, .br/.gz precompression. Double-build is byte-identical.

Honest gaps: architecture/security/legal/privacy/docs section bodies are
EN-canonical (titles/leads/nav/compare translated; stated in llms.txt).
Artifact signing pre-Fase-0 unsigned. Nothing here is live.
