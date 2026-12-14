# Pinnacle compliance gate

One invariant list, fail-closed, three enforcement points (CI fixtures,
staging verifier, continuous production check). A red gate blocks
promotion/cutover; an exception needs Jona's explicit akkoord with an
expiry date recorded next to the check. No check passes on a
placeholder, an unset variable or a skipped probe: an unobserved
surface is a failure, not a pass. Requirement source: Phase 5 edge
spec (`docs/edge-dual-stack-tls-compliance.md` in the infra staging
files) and the browser-hardening design (`BROWSER-HARDENING.md`).

## Implementation

- `src/lib/compliance-gate.ts` — pure evaluator. Judges an observation,
  never touches the network, so fixtures prove every rule.
- `src/lib/compliance-gate.test.ts` — fixtures: pinnacle-good (all
  pass), today's production shape (passes `current` with warnings,
  fails `pinnacle`), headers missing on the 404, unobserved surfaces,
  unsafe CSP / Trusted Types default policy, COEP report-only on
  `/auth`, security.txt expiry/canonical/signature, health schema.
- `scripts/compliance-gate.ts` — read-only CLI:
  `bun scripts/compliance-gate.ts [--base https://rout.be]
  [--profile current|pinnacle|admin] [--json] [--proxy http://host:3128]`.
  Exit 1 on any failure; warnings print, never pass silently.

## What is checked

- Headers on **every** required path whatever the status code
  (`/`, `/auth/login`, `/api/health`, `/.well-known/security.txt`,
  `/.well-known/openid-configuration`, and a nonexistent path that
  must answer 404): strict CSP (nonce + `'strict-dynamic'`, no
  unsafe-inline/eval in script-src, `object-src 'none'`,
  `base-uri 'self'`, frame-ancestors self/none), Trusted Types
  enforced with named policies only and no default policy, COOP
  same-origin, CORP, COEP require-corp (enforced on auth/secure
  already in `current`; everywhere in `pinnacle`), HSTS >= 1 year +
  includeSubDomains + preload, nosniff, no-referrer, X-Frame-Options,
  Permissions-Policy (WebAuthn self-only, camera/microphone off).
- `security.txt` (RFC 9116): Contact, Expires in the future and
  <= 1 year out, Canonical matching the host, Policy, and in
  `pinnacle` a PGP clearsignature + Encryption field.
- Health schema: exactly `status` (operational|degraded),
  `latency_ms` (non-negative number), `schema` (4-digit migration
  level); extra fields fail — the probe must not leak.
- TLS: TLS 1.3, leaf key (pinnacle: ECDSA P-384), leaf lifetime
  (pinnacle: <= 6 days, shortlived profile + ARI), SAN covers the
  host, X25519MLKEM768 negotiated when a capable probe proves it
  (openssl >= 3.5 group probe; an incapable probe warns/fails, it
  never passes). Observations through a CONNECT proxy are marked
  `viaProxy`: leaf/group then describe the proxy, not the origin,
  and cannot satisfy `pinnacle`.
- DNS (DoH, validating resolver): A **and** AAAA (native dual-stack,
  no IPv4-only fallback), DNSSEC AD + DS present, CAA pinned with
  `accounturi=` + `validationmethods=dns-01` (pinnacle).

## Profiles

- `current`: what production must satisfy today. Known pinnacle gaps
  are warnings: COEP report-only on public pages, unsigned
  security.txt, non-P-384/long-lived leaf, unproven PQ group, no
  AAAA, unpinned CAA.
- `pinnacle`: the Phase 5 end state. Every warning above is a
  failure. Staging sign-off and cutover require `pinnacle` green on
  eu-staging/edge over IPv4 **and** IPv6 separately; external scores
  (internet.nl) are a cross-check, never the only evidence.
- `admin`: the admin host (`--base https://rout.dlp.li --profile
  admin`). The same header set on every required path, with COEP
  `require-corp` **enforced on every response** (report-only anywhere
  fails), CORP same-origin only, and `X-Robots-Tag: noindex, nofollow,
  noarchive` on every response. The public checks invert:
  `admin:sign-in-redirect` (`/`, `/auth/login` and unknown paths
  answer an unauthenticated 302 to the same-host sign-in),
  `admin:no-health-leak`, `admin:no-security-txt` and
  `admin:no-public-metadata` (health schema, an RFC 9116 profile and
  OIDC metadata must not leak unauthenticated; the public
  security.txt/OIDC surfaces are judged on the public host under
  `current`/`pinnacle`). TLS/DNS gaps warn exactly as in `current`.
  0 fails is achievable and required — this profile has no tolerated
  failures, and unobserved surfaces fail closed as everywhere.

## Live snapshot 2026-12-13 (read-only, from the nightshift VM)

`--profile current` against https://rout.be: **pass=6 warn=12
fail=0**. Headers already carry the #67 set on 200s and the 404;
`/auth/login` enforces COEP; health schema exact; DNSSEC validated
(AD + DS present). Warnings, i.e. the honest gap list: COEP
report-only outside auth, security.txt unsigned, no AAAA, CAA
present (`issue`/`issuewild` letsencrypt.org + iodef) but not
account/method-pinned, PQ group unproven (local openssl 3.0 cannot
offer X25519MLKEM768), and TLS leaf observations came through the
VM's CONNECT proxy (issuer is the sandbox egress CA), so leaf
key/lifetime are **not origin proof** in this run. `--profile
pinnacle` fails with exactly those gaps as failures. Re-run from an
unproxied host with openssl >= 3.5 before quoting leaf/PQ state.
