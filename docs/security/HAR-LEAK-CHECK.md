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
request bodies, console messages, page errors, or `localStorage`.
A planted-canary negative control runs first, so a blind scanner
cannot pass. HAR files are scanned and deleted in-process and are
never uploaded as artifacts.

Known, deliberately reported (not failed) behaviour:

- `/sign/<id>` stashes the fragment in `sessionStorage`
  (`rout.sign.k.<id>`) so it survives the sign-in detour, then strips
  it from the URL. The gate counts this separately.
- `/w/<slug>/ask` strips its fragment after reading the reply token
  (token lives in component state; the copy-link action rebuilds the
  return link from state). The gate now fails if any page leaves the
  canary in the final URL or in `sessionStorage` (except `/sign`,
  above).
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
- Honest scope: the fixture replaces the Better Auth session
  lookup, the `public.users` bridge and the
  `rout_ephemeral_vault_*` SQL functions. It proves the fragment
  secret's path through an authenticated claim page (wire, Referer,
  console, storage, final URL) and the real enclave decrypt; it
  does not prove session resolution, RLS or vault SQL, which keep
  their own gates.
