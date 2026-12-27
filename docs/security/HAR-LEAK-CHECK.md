# HAR leak check — fragment-key pages

Pages that read key material from the URL fragment must never let that
key reach the network, a `Referer` header, the console, or
`localStorage`:

| Page | Fragment | Key |
| --- | --- | --- |
| `/sign/<id>` | `#k=<key>` | ROUT Sign document key (`keyFromFragment`) |
| `/w/<slug>/ask` | `#token=<token>` | workspace-ask reply token (`wsAskTokenFromHash`) |
| `/studio/workspaces/claim` | `#rvh1_<vault>_<secret>` | zero-knowledge handoff secret (`parseHandoffCode`) |

`.github/workflows/har-leak.yml` builds the self-host target, starts
it without a database, and runs `scripts/har-leak-check.mjs`.
Playwright (the `playwright-core` already locked in `worker/`, driving
the runner's Chrome) records a full HAR per page with a fresh canary
key in the fragment. The gate fails on any canary hit in request
URLs/query strings, request/response headers (incl. `Referer`),
request bodies, console messages, page errors, `localStorage`,
Performance entries (navigation/resource/mark/measure names),
IndexedDB (database/store names, keys and values, including
byte-array values), CacheStorage (cache names, request URLs,
response headers and bodies), `history.state`, or `window.name`.
Planted-canary negative controls run first — one in a synthetic
HAR entry, one planted into every browser surface above (as text
and as IndexedDB bytes) in a throwaway context on the real
origin — so a blind or unreadable surface fails instead of
passing. Surface reads are size-capped and truncation fails
closed. HAR files are scanned and deleted in-process and are
never uploaded as artifacts.

Redirect-hop (the PerformanceNavigationTiming fix): Chrome keeps the
initial URL — fragment included — in the navigation timing entry for
the life of the document, even after `replaceState` strips the
address bar, so a fragment read by the app document stays readable
by any later same-origin script. A browser document navigation to
the three pages above therefore first receives a minimal landing
shim from `src/server.ts` (inline nonce script only, zero app
bundle, `Referrer-Policy: no-referrer`; `src/lib/fragment-hop.ts`).
The shim stashes the fragment one-shot in `sessionStorage` under a
pathname-scoped key and `location.replace()`s to the same URL plus
`?rout-hop=1` — no extra history entry — so the app document's
navigation entry, history and Referer never carry the fragment. The
clean route takes the value exactly once (`removeItem` immediately,
then memory/component state only) and strips the hop marker. The
gate asserts this per leg from the HAR: shim document before the
clean document, `no-referrer` on the shim, zero `/assets/` requests
before the clean document, history growth of exactly the initial
navigation, a fragment-free navigation entry, and a final URL with
neither canary nor hop marker. `sessionStorage` fails on every leg,
`/sign` included: it re-stashes only when the visitor explicitly
clicks through to sign-in, never on page load.

Known, deliberately reported (not failed) behaviour:

- The shim is served only on real browser document navigations
  (`Sec-Fetch-Dest: document` / `Sec-Fetch-Mode: navigate`).
  Crawlers and API clients keep receiving the rendered app (OG
  tags, canonical, JSON-LD), and a browser too old to send
  Sec-Fetch headers likewise gets the app directly and keeps the
  old `replaceState` behaviour — its navigation entry can still
  retain the fragment. That residual is accepted for crawler
  correctness, not hidden.
- If `sessionStorage` is unavailable in the shim, the hop still
  happens and the secret is lost; the visitor reopens the original
  link. Keeping the fragment in the app document instead would
  reopen the navigation-entry leak.
- The vault secret held in memory by the auth gate survives an
  in-document sign-in return, not a full reload — the same as the
  fragment did before the hop.
- The vault claim runs twice. Unauthenticated, it proves the
  sign-in redirect and page load carry no secret. Authenticated, it
  runs against an ephemeral seeded fixture
  (`src/lib/ci-har-fixture.server.ts`): a per-run random session
  token and vault secret generated in the workflow, zero production
  credentials, no database. The enclave derives the real claim
  proof, the fixture verifies it and returns a payload sealed with
  the real `sealVaultPayload`, and the leg asserts the decrypted
  workspace summary renders — a redirect or failed open cannot pass.
  The workflow passes `--require-authenticated-vault`, so the leg
  fails there instead of reporting NOT RUN if the fixture is absent.
- The fixture is compile-time fenced, not env-gated: `vite.config.ts`
  resolves it to an inert stub in every build not explicitly started
  as a CI fixture build (`ROUT_CI_HAR_FIXTURE=1`, refused outside
  `CI=true`). The workflow proves the fence on the real `dist`
  output — fixture marker absent from a normal build, present in
  the fixture build — before running the gate against the latter.
- Adversarial API negatives replay the real claim code
  unauthenticated, with a wrong session token, with a tampered
  secret (wrong claim proof) and against another vault id. The
  decrypted summary must never render, the page must settle on an
  alert or the sign-in route (a blank crash is not a refusal), and
  every canary surface must stay clean.
- Cross-tenant / RLS negatives at the SQL layer live in
  `scripts/pg18/cross-tenant.ts` (one definition, two runners):
  tenant A attacks tenant B's seeded rows as `rout_app` with the
  exact per-request context the app sets, plus anonymous
  (no-context) cases, forged inserts, workspace self-join and
  plant/move-into-another-workspace attempts, and the revoked
  `ephemeral_vaults` / `vault_enclave` tables. Positive controls
  (A sees A's own rows) run in the same suite. The cases run on a
  full PGlite replay in every test pass
  (`src/test/pg18-role-split-replay.test.ts`) and on real
  PostgreSQL 18 in `scripts/pg18/replay-and-probe.ts`.
- Honest scope: the fixture replaces the Better Auth session
  lookup, the `public.users` bridge and the
  `rout_ephemeral_vault_*` SQL functions. It proves the fragment
  secret's path through an authenticated claim page (wire, Referer,
  console, storage, Performance/IndexedDB/CacheStorage/
  `history.state`/`window.name`, final URL), the real enclave
  decrypt, and the API refusals above; it does not prove session
  resolution or vault SQL. The SQL negatives prove table-level
  RLS for the seeded surfaces on a replayed schema, not every
  `SECURITY DEFINER` function (that sweep is
  `src/test/rls-non-interference.test.ts`, replayed to 0275) and
  not production data. Known-open F6 (duplicate-key oracle) and
  F9 (`rout_resolve_account` e-mail) are not asserted closed.
  Residual canary gaps: a secret imported as a non-extractable
  `CryptoKey` in IndexedDB is not text-scannable (only its
  type/algorithm are read), worker/service-worker globals and
  other origins' storage are out of scope, and Performance
  entries are read at settle time, not observed continuously.
