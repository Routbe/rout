# rout-verify + Assurance Graph schema v1

`tools/rout-verify/` is the external verifier: it observes ROUT from
outside (the way an auditor or attacker would) and verifies
Assurance Graph documents cryptographically. It complements the
TypeScript compliance gate (`COMPLIANCE-GATE.md`), which judges the
same header/TLS/DNS invariants from inside the app toolchain;
rout-verify is the independent implementation, so a bug or a blind
spot in one does not silently pass in the other.

Track 4A's reproducible-build/assurance design was not yet merged
when this landed (2026-12-14), so the schema below is defined
standalone here. 4A should adopt it as-is or supersede it with an
explicit `v2`; silently drifting from it would break verification of
already-signed graphs.

## Assurance Graph schema `rout.assurance-graph/v1`

```json
{
  "schema": "rout.assurance-graph/v1",
  "subject": { "id": "rout-be-release", "digest_sha256": "<64 lowercase hex>" },
  "nodes": [
    { "id": "rout-be-release", "kind": "artifact", "digest_sha256": "..." },
    { "id": "source-tree", "kind": "source", "digest_sha256": "..." },
    { "id": "sbom", "kind": "sbom", "digest_sha256": "..." }
  ],
  "edges": [
    { "from": "rout-be-release", "to": "source-tree", "relation": "built-from" }
  ],
  "provenance": {
    "builder_id": "https://rout.be/builders/<name>",
    "build_type": "https://rout.be/build-types/<name>/v1",
    "materials": [
      { "uri": "git+https://github.com/Routbe/rout", "digest_sha256": "..." }
    ]
  },
  "attestations": [
    {
      "signer_id": "<human/role label>",
      "public_key_ed25519_hex": "<32 bytes hex>",
      "signature_ed25519_hex": "<64 bytes hex>",
      "signed_digest_sha256": "<64 lowercase hex>"
    }
  ]
}
```

Rules the verifier enforces, all fail-closed:

- `schema` matches exactly; no version guessing.
- Node ids are unique and non-empty; every digest is exactly 64
  lowercase hex characters (uppercase is rejected so one digest
  never has two spellings).
- `subject` is one of the nodes, with the same digest.
- Every edge endpoint is a known node, relations are non-empty,
  there are no self-loops and the graph is acyclic.
- `provenance.builder_id` is non-empty and every material digest is
  bound to a graph node digest — unbound provenance fails.
- At least one attestation. Each attestation's
  `signed_digest_sha256` must equal the recomputed digest, and the
  Ed25519 signature must verify strictly (`verify_strict`, no
  malleable encodings) over the signed payload below.
- Trust is explicit: a valid signature from a key that is not in
  the `--trusted-key` allowlist fails, unless `--allow-untrusted`
  is passed, in which case it is a warning. Integrity is not
  authority.

## Signed payload (canonical form)

```
payload = "rout.assurance-graph/v1\n" || canonical_json(document without "attestations")
signed_digest_sha256 = sha256_hex(payload)
signature = Ed25519_sign(payload)
```

Canonical JSON: object keys sorted lexicographically, no
whitespace, strings JSON-escaped, arrays in order, integers only —
floats are rejected so a digest never depends on float formatting.
Any signer (Track 4A included) must reproduce these bytes exactly;
`tools/rout-verify/tests/fixtures/valid-graph.json` plus
`examples/make_test_fixture.rs` (fixed public test key, never for
real signing) are the interop fixture.

## Live checks

`rout-verify live` judges rout.be and rout.dlp.li on DNSSEC/CAA/
DANE, TLS, headers and admin isolation; see
`tools/rout-verify/README.md` for the check list and the honest
limits (resolver-AD is not self-validation; a leaf seen through a
TLS-intercepting proxy is not origin proof; the 421 alias check
needs `--alias-host`). Known gaps warn, they never pass: no AAAA,
CAA not account/method-pinned, no DANE TLSA, COEP report-only on
public paths, `style-src-attr 'unsafe-inline'`, unsigned
security.txt, admin DNSSEC AD=false through provider CNAME.

Exit codes: 0 no failures, 1 failures, 2 usage/IO error. JSON with
`--json` (`rout-verify/live/v1`, `rout-verify/graph/v1`).
