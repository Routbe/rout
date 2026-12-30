# Blok B track 3 — routpost.eu static site (ROUT / Delplanche)

Isolated Golf 1B bundle. Production frozen (gen59): 0 live DNS/cloud/deploy,
PQ-day PRs untouched. Nothing here is deployed; routpost.eu sending is not open.

## Build / validate / screenshots
```sh
python3 site/tools/build.py      # rebuilds Rust->WASM, dist, double-build check, tar.zst
python3 site/tools/validate.py   # 73 checks, exit 1 on FAIL
python3 -m http.server 8792 --directory site/dist/routpost-eu &
node site/tools/screenshots.mjs  # 24 shots + Chromium WASM proof + print PDF
cd site/wasm && cargo test       # CID compiler kernel, 8 tests
```

32 pages (EN root x-default, /nl/ /fr/ /de/ x home/architecture/security/
legal/privacy/inspector/404/50x), Prussian ink-blue #1B365D light / #8FB0E8
dark, Archiefpapier/Obsidiaan, 0px radius, real rabbit logo/BIMI reused from
the routmail.eu dist (source hashes in dist provenance.json).
Attribution: ROUT / Delplanche only.
