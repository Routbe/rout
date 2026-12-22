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

## Bundle leak gate and import boundary

Route exclusion alone did not keep admin code out of the public bundle:
the shared root route's lazy admin shell shipped as a public client
chunk, and mixed `.functions.ts` files (a public handler sharing a file
with admin handlers, imported by a public page) registered admin server
functions on rout.be. Measured on the real public `dist/` before the
fix: 112 admin markers across client assets and the server bundle.

Two gates now hold the boundary, as the incremental step toward the
ADR-14 `apps/public|id|admin` split (the marker registry and the
admin-only module list are the future package boundary):

- `scripts/check-bundle-leak.ts` scans the built `dist/` of both pinned
  builds in CI ("App-mode builds") for admin route segments, component
  names, portal UI strings and admin server-function names (public
  build) and cron markers (admin build). It fails closed on any hit and
  on a missing/empty bundle. CI plants a marker into the real `dist/`
  and asserts the gate rejects it, so the gate cannot pass vacuously.
- `src/test/admin-import-boundary.test.ts` fails at the import that
  crosses the boundary: no public module imports an admin-only module
  (named exceptions: `admin-assert.server.ts`, `admin-access.server.ts`,
  `auth/owner-admin.server.ts`, `db/admin.server.ts` — assertions and
  clients, no admin operations), and no admin module imports a public
  page/route module.

Separation rules that follow from this:

- A `.functions.ts` file imported by a public page contains only
  public/member handlers. Admin handlers live in `*-admin.functions.ts`
  (or `admin-*.functions.ts`); the one public-safe role probe is
  `role-probe.functions.ts` (`amIAdmin`).
- In a public build, `vite.config.ts` resolves the admin shell to an
  empty stub; constant-folding the root route's ternary is not relied on.
- The dev e-mail preview route is excluded from pinned public builds
  (it imports the admin test-mail sender); local "all" mode keeps it.
- Admin operations (`admin.server.ts`) are never imported by public
  handlers; shared assertions live in `admin-assert.server.ts`.

Remaining shared surface, by design: the auth/session stack, the
service-role DB client, owner/bootstrap role resolution, and the
~600 modules both builds legitimately share (UI kit, i18n, profile
rendering). The admin build still contains shared member components;
only cron/public-page exclusion is gated there.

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
