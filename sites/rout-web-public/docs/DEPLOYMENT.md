# Deployment contract — rout-web-public apexes (not applied)

Nothing in this document is live. It is the contract a future edge change
must satisfy, per domain, each with its own explicit akkoord. Until then
the phase 1 defensive edge stays authoritative (308 strip to rout.be,
`X-Robots-Tag: noindex`, only the well-known files served).

## Serving shape

- Serve `public/routmail.eu/` on routmail.eu and `public/routpost.eu/` on
  routpost.eu as pure static files. No application server, no database,
  no session, no secret in the serving path.
- Apex + www only. `app.routmail.eu` / `app.routpost.eu` are separate
  control-plane origins (OIDC + PKCE + DPoP) and must never share cookies,
  storage or headers with these apexes.
- Verify the served tree against `MANIFEST.sha256` before and after the
  switch; a mismatch aborts the switch.

## Required response headers (every response, including errors)

```text
Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
Referrer-Policy: no-referrer
X-Content-Type-Options: nosniff
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()
Cache-Control: public, max-age=3600, stale-while-revalidate=86400
```

- **No `Set-Cookie` header, ever.** The sites are cookie-free by
  construction (validator 3); the edge must not add one.
- No `Server` version banner, no IP logging (phase 1 rule carries over),
  no analytics or error-reporting beacons.
- `/.well-known/security-status.json` and `/llms.txt` keep
  `Content-Type: application/json` / `text/plain; charset=utf-8`.
- Phase 1 keeps `X-Robots-Tag: noindex, nofollow, noarchive`. Removing it
  is part of the phase 2 akkoord, never a side effect of deploying files.

## Phase gates before first serve

1. Phase 1 defensive DNS proven live for the domain (null MX, SPF `-all`,
   DMARC `p=reject` strict, wildcard DKIM revoked, DNSSEC, pinned CAA).
2. This folder's validators green on the exact commit being served, and
   `MANIFEST.sha256` of the served tree byte-equal to that commit.
3. Header proof against the staging edge, including error responses and
   the no-`Set-Cookie` rule, before DNS points at it.
4. Explicit akkoord for that domain's switch. The other domain is a
   separate decision; routmail and routpost never switch as a bundle.
5. Rollback is re-pointing the edge to the phase 1 strip config; because
   the sites hold no state, rollback loses nothing.
