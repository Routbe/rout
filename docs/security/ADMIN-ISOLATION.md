# Admin isolation (rout.dlp.li)

One codebase, two pinned builds. Isolation is enforced at build time,
at the server edge, and in the Vercel Build Output routes — never by
hiding links in the UI.

## The two builds

| | public (`VITE_APP_MODE=public`) | admin (`VITE_APP_MODE=admin`) |
| --- | --- | --- |
| Project / origin | `rout` / rout.be (+ wildcards) | `admin` / rout.dlp.li only |
| Admin routes | excluded from the build (`routeFileIgnorePattern`), hard 404 at the edge | built |
| Public pages | built | excluded from the build; GET/HEAD redirects to the admin sign-in, other methods hard 404 |
| Cron routes | built; `vercel.json` schedules cleanup-assets daily | excluded from the build, hard 404 at the edge, and crons disabled on the Vercel project |
| Hosts answered | any except rout.dlp.li | rout.dlp.li exactly; every other host (including `*.vercel.app`) is a hard 421 |
| X-Robots-Tag | per path/status | `noindex, nofollow, noarchive` on every response, redirects and errors included |
| COEP | `require-corp` enforced on auth/login/secure, report-only elsewhere (public embeds) | `require-corp` enforced on **every** response, 302 sign-in redirects included; no report-only anywhere (the admin host embeds nothing third-party) |

A Vercel build without a pinned `VITE_APP_MODE` (or with an `APP_MODE`
that disagrees) fails in `scripts/check-release-env.ts`. Unset mode
("all") exists for local development only.

## Where it is enforced

- `src/lib/app-mode-routes.ts` — route-file patterns for the router
  generator, wired in `vite.config.ts`; unit-tested against the real
  filenames in `src/routes`, and proven per build by the CI
  "App-mode builds" job (generated route tree assertions).
- `src/lib/app-mode.ts` — pure host/mode decisions (`hostAllowed`,
  `serverModeDecision`, `isCronPath`). The host comes from the request
  URL only; `x-forwarded-host` never widens the allowlist.
- `src/server.ts` — the edge gate runs before fetch-metadata, origin
  redirects, auth and every handler: 421 wrong host, 404 refused
  surface, 302 sign-in redirect for GET/HEAD outside the portal.
- `src/lib/seo/response-edge.ts` — admin mode stamps
  `X-Robots-Tag: noindex, nofollow, noarchive` on every response and
  overrides any route-level tag; it likewise forces
  `Cross-Origin-Embedder-Policy: require-corp` (enforced, via
  `adminMode` in `src/lib/security-headers.ts`) on every admin
  response and strips any report-only variant or weaker route-level
  value. The rest of the browser-hardening headers (strict CSP with
  nonce + strict-dynamic, Trusted Types, COOP, frame-ancestors) apply
  unchanged, and public mode keeps report-only COEP outside
  auth/login/secure.
- `scripts/nitro-target.ts` — static assets bypass the app handler on
  Vercel, so an admin build also emits Build Output routes: a terminal
  421 for any host other than rout.dlp.li, then the robots stamp with
  `continue: true` for the allowed host. Both routes also carry the
  enforced COEP value, so static assets and the 421 itself are covered.

The admin sign-in keeps exactly what it needs: `/auth/*` sign-in views,
`/api/auth/*`, provider status, session logout, the proof-of-work
challenge + first-party worker, the CSP report endpoint, health and
`/api/healthz`. No social/OAuth identity-provider flows, no
registration, no cron, no `/api/readyz`.

## Vercel project rules

- The admin project must have **crons disabled** (Settings → Cron Jobs
  → Disable Cron Jobs; API: `PATCH /v1/projects/{id}/crons` with
  `{"enabled": false}`). `vercel.json` is shared with the public
  project, so every admin deployment re-registers the cleanup cron
  definition; the project-level disable persists across deployments
  and rollbacks, and the admin build 404s the endpoint regardless.
- No preview deployments for the admin project: a preview host would
  only ever answer 421, and preview env copies widen the secret blast
  radius for nothing.
- Deployment protection (SSO) stays on for everything except the
  custom domain, as today.
- Minimal env: mode pins, `DATABASE_URL`, auth/session secrets
  (admin-specific values, not copies of the public project's),
  `BETTER_AUTH_URL`, `OWNER_EMAILS`, `ALTCHA_HMAC_KEY` (proof-of-work),
  and only the provider keys an admin surface demonstrably calls.
  Vault/PSP key material and storage credentials do not belong on the
  admin deployment unless a named admin route requires them.
