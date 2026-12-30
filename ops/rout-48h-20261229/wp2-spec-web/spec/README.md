# rout-spec v0.1.0

Attribution: ROUT / Delplanche. Licence intent: CC0 for prose,
MPL-2.0 for schemas, per ADR-000 (final licence files land with the
repository cut; this bundle is the content, not the repository).

This directory contains **0 executable code**. Generators and
validators live outside `spec/` in `tools/`.

## Contents

- `tokens/design-tokens.json` — archive paper and obsidian palettes,
  0 radius, 1px grid, serif/sans/mono stacks, tabular slashed-zero
  numerals, declared contrast pairs.
- `brand/` — BIMI SVG Tiny P/S marks (placeholder geometric rabbit;
  no logo source was available, nothing fetched or copied).
- `contracts/origins.json` — origin matrix: id, app, dev, docs,
  apexes, app.mail, app.post, admin. No God-Mode.
- `contracts/mail/` — tiers, RFC conformance matrix, delivery status,
  domain policy and append-only ledger schemas.
- `contracts/post/` — campaign, signed consent and suppression
  schemas, plus the sending policy (RFC 8058, 0.08% breaker).
- `contracts/dev/` — OpenAPI 3.1 contract draft and the Ed25519
  webhook signing contract (test vector BLOCKED, no key exists yet).
- `MANIFEST.sha256` — SHA-256 of every other file in this bundle.

Release tarball: built deterministically by `tools/build_release.py`
(sorted entries, fixed mtime/owner/mode, gzip mtime 0) and proven by
building twice and comparing hashes.
