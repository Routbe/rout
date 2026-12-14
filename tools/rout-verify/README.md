# rout-verify

External, read-only verifier for ROUT. Small enough to audit in one
sitting, fail-closed everywhere: an unobserved surface is a failure,
a known gap is a warning that always prints, and nothing passes on a
placeholder.

```sh
cargo run --release --locked -- live --json
cargo run --release --locked -- verify-graph graph.json --trusted-key <ed25519-pubkey-hex>
```

Exit codes: `0` no failures, `1` failures present, `2` usage/IO
error before judgement.

## `live`

Observes the public host (`rout.be`) and the admin host
(`rout.dlp.li`) from outside and judges them against
`docs/security/COMPLIANCE-GATE.md` and `docs/security/ADMIN-ISOLATION.md`:

- **DNS** (DNS-over-HTTPS JSON, default `cloudflare-dns.com`):
  A/AAAA, DNSSEC (DS at the zone apex + resolver AD bit — the AD bit
  is the resolver's validation, not self-validation, and the report
  says so), CAA (present, account/method pinning judged), DANE TLSA
  at `_443._tcp.<host>` (absent = known-gap warning; present but not
  matching the leaf/SPKI = failure).
- **TLS** (rustls, webpki roots): version, SAN coverage, leaf
  validity window, issuer. With `--ca-bundle`/`SSL_CERT_FILE` extra
  roots are trusted (sandbox egress proxies intercept TLS) and leaf
  observations are labelled **not origin proof** (warning), never a
  pass. Re-run unproxied for origin evidence.
- **Headers** on every required path whatever the status: strict CSP
  (nonce + `strict-dynamic`, no unsafe script, named Trusted Types
  policies only, no default policy), HSTS, COOP/CORP, nosniff,
  no-referrer, Permissions-Policy, COEP (enforced everywhere on
  admin — report-only anywhere fails there; report-only on public
  paths is the known warning), `X-Robots-Tag: noindex, nofollow,
  noarchive` on every admin response.
- **Admin isolation**: `/admin`, `/api/admin`, `/api/admin/users`
  must 404 on the public host; every unauthenticated admin path
  (including `/api/health`, `security.txt`, OIDC discovery and an
  unknown path) must 302 to the same-host sign-in. With
  `--alias-host <deployment-alias>` the alias must answer a hard
  421; without it that check warns as unobserved instead of passing.
- Health schema is exact (extra fields fail); `security.txt` needs
  Contact/Expires/Canonical, unsigned is a warning.

Only GETs and CONNECTs are made; redirects are never followed;
responses are capped. `--proxy`/`HTTPS_PROXY` selects a CONNECT
proxy; proxy credentials are never printed or put in JSON.

## `verify-graph`

Verifies an Assurance Graph + provenance document, schema
`rout.assurance-graph/v1` (full contract in
`docs/security/ROUT-VERIFY.md`): unique nodes with SHA-256 digests,
subject bound to a node, edges to known nodes and acyclic,
provenance materials bound to node digests, and Ed25519
attestations over a domain-separated digest of the canonical JSON
(sorted keys, integers only) of everything except the attestations.
A valid signature from an untrusted key fails closed unless
`--trusted-key` allowlists it or `--allow-untrusted` is given
explicitly (then it warns, never passes silently).

## Assurance of this tool itself

- `#![forbid(unsafe_code)]` in all own code, including tests and the
  fixture example. Transitive crypto (`ring` via rustls) contains
  unsafe/asm; that is stated, not hidden. Dependencies are exact-
  pinned with a committed `Cargo.lock`; toolchain pinned to 1.95.0
  like the wasm crates.
- Pure parsers (DER TLV, certificate time, HTTP head, chunked body,
  hex/base64, canonical JSON, graph rules) are unit- and property-
  tested with a deterministic RNG; malformed input is always an
  error, never a panic.
- Kani proofs (`#[cfg(kani)]`) cover totality of the
  allocation-free parsers that face untrusted bytes (DER TLV,
  certificate time, digest shape). Allocation-heavy proofs
  (hex/base64 round-trips) did not finish in CI — CBMC modelling
  String/Vec growth killed the runner — so those are
  property-tested instead; that bound is stated, not hidden. CI runs them in a separate job
  (`.github/workflows/rout-verify.yml`) against the pure core
  (`--no-default-features`, zero dependencies) so the model checker
  never has to build ring/rustls; the HTTP parser carries a Kani
  proof too but is property-tested in CI, since it sits behind the
  network feature. If the Kani job ever becomes infeasible, the
  property tests are the fallback and the gap must be reported,
  not silently dropped.
- The fixture graph is signed with a fixed, public test key
  (`examples/make_test_fixture.rs`) so it is reproducible. That key
  must never sign anything real.
