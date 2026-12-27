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
- `/w/<slug>/ask` does not strip its fragment from the address bar.
  That is history/shoulder-surfing exposure, not a network leak; the
  gate reports it on every run until the page strips it.
- The vault-claim leg runs unauthenticated, so it proves the sign-in
  redirect and page load carry no secret. The authenticated decrypt
  flow (claim proof derivation, ciphertext fetch, commit) still needs
  a seeded member + database fixture to be HAR-proven end to end.
