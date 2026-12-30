# node-forge / bun audit diagnosis (read-only)

Attribution: ROUT / Delplanche. Date: 2026-12-30.
Boundary: read-only. No change to `main`, `package.json`, or `bun.lock`.
Production gen59 frozen; patch plan is post-PQ-day, separate akkoord.

## Evidence (Routbe/rout main e4f4c7549e90b3401235ecc25a6b4047540c3d47)

- `bun.lock` blob e670ce6c95a402b05e8b383e90b47870243c520c, 260945 bytes,
  sha256 73aad78a57aea9acc936ad4e8c31cf8edc3be16f12ab17ca3734af3463b2af0b.
- `package.json` blob 05066002cdc7bfeb5713e7b51ea8bdce11c45684, 5821 bytes,
  sha256 17041bed81ef5d4fc82fdf1d1d540a9ba0ca29bc6f35166d99c6e6a07fa40559.
- Direct dependency, not transitive: `package.json:103`
  `"node-forge": "^1.4.4"` and `package.json:86`
  `"@types/node-forge": "^1.3.14"`, both under `dependencies`
  (the types package is not in devDependencies).
- `bun.lock:75` workspace range `^1.4.4`; `bun.lock:1517` resolved
  `node-forge@1.4.4` with integrity sha512. `bun.lock:829`
  `@types/node-forge@1.3.14`.
- No other package in `bun.lock` depends on `node-forge`
  (only the workspace entry and its own resolution match). Removing or
  bumping it cannot break a transitive consumer in the lockfile.
- Code usage: GitHub code search for `node-forge` in Routbe/rout returned
  total_count 0 but incomplete_results true — UNVERIFIED, not proof of
  zero usage. Verify with a full local grep on the PQ-day checkout before
  deciding remove-vs-bump.

## Why bun audit is red

`bun audit` (bun 1.4.4, local copy of main package.json + bun.lock) could
not complete here: `POST https://registry.npmjs.org/-/npm/v1/security/advisories/bulk - 403`.
BLOCKED for the live audit endpoint from this machine; diagnosis below is
from the GitHub Advisory Database API instead
(`GET /advisories?ecosystem=npm&affects=node-forge@1.4.4`, 2026-12-30).

23 unique advisories affect node-forge 1.4.4: 10 high, 7 medium, 6 low.
First patched versions: 1.4.5 (16 advisories), 1.4.6 (3), 1.5.0 (4).
Full list: `node-forge-advisories.json` beside this file. Examples:

- CVE-2026-161164 (high, GHSA-q5xr-2c22-5qfr): certificates changeable
  without invalidating signature via misplaced `=` in base64; <= 1.4.5,
  fixed 1.4.6.
- CVE-2026-161312 (medium, GHSA-c2f4-jhh5-6jxf): prototype pollution in
  forge.form.serialize(); <= 1.4.4, fixed 1.4.5.
- CVE-2026-161290/161288/161318/161319/161320 (high): name-constraints and
  basicConstraints bypasses in verifyCertificateChain(); fixed 1.4.5.
- CVE-2026-159117 (high): forge.http host-name check ignores
  subjectAltName; fixed 1.5.0.

`GET /advisories?ecosystem=npm&affects=node-forge@1.5.0` returned 0
advisories on 2026-12-30. The declared range `^1.4.4` already allows
1.5.0, so no range widening is needed.

## Minimal safe patch plan (post-PQ-day, own akkoord + generation)

1. On a fresh Draft branch from then-current main: `bun update node-forge`
   (lockfile-only if it resolves >= 1.5.0), or pin `"node-forge": "^1.5.0"`
   in package.json + `bun install --lockfile-only`. Prefer the explicit
   pin so a future lockfile regeneration cannot fall back below 1.5.0.
2. Move `@types/node-forge` to devDependencies in the same PR only if the
   usage grep shows type-only usage; otherwise leave it (one topic per PR
   is cleaner: bump first, hygiene second).
3. If the full usage grep proves zero imports, prefer removal of both
   `node-forge` and `@types/node-forge` over bumping — smaller TCB.
   Removal needs the same CI proof; do not assume zero usage from the
   incomplete code search.
4. Proof gates: `bun audit` green in CI (registry reachable there),
   full test suite, typecheck, build; negative check that
   `grep node-forge bun.lock` shows only >= 1.5.0 (or nothing).
5. Merge/deploy only on explicit akkoord, own generation, never bundled
   with auth/migration changes. Until then gen59 stays frozen and this
   remains a known, documented exposure in a direct dependency — the
   advisories mostly need attacker-controlled certificates/ASN.1/PKCS#12
   reaching forge parsers, which is exactly why usage verification in
   step 3 matters.
