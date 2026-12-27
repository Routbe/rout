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
- The vault-claim leg runs unauthenticated in CI, so it proves the
  sign-in redirect and page load carry no secret. An authenticated
  leg exists in the script (`HAR_VAULT_STORAGE_STATE` +
  `HAR_VAULT_CLAIM_CODE`): with a seeded member storageState and a
  seeded `rvh1_` claim code it HAR-scans the full decrypt flow. CI
  has no seeded member/database fixture yet, so that leg reports
  NOT RUN there — never passed — until the fixture lands.
