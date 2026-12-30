# RFC 9421 HTTP signatures — ROUT profile + rout-verify

ROUT / Delplanche. Draft-only reference implementation in
`crates/rout-omega/src/httpsig.rs`, CLI `rout-verify`.

## Why

Service-to-service and webhook calls need request integrity that
survives proxies and does not depend on TLS termination points.
RFC 9421 signs a canonical base of covered components; the ROUT
profile pins the choices the RFC leaves open.

## ROUT profile (stricter than RFC minimum)

- Covered components MUST include `@method`, `@authority`,
  `content-digest`. Optional: `@target-uri`, `@request-target`,
  named headers. Unknown derived components reject (fail-closed).
- `created`, `expires`, `keyid`, `alg`, `nonce` all required;
  unknown parameters reject; duplicate covered/params reject.
- Lifetime `expires - created` in (0, 300] seconds; `created` at most
  60 s in the future. Nonce replay cache is a host responsibility
  (documented, not implemented in the stateless verifier).
- Exactly one signature per message in this profile.
- Algorithms: `hmac-sha256` verified here (symmetric service pairs,
  key ≥ 32 bytes, constant-time compare). Asymmetric algorithms
  (`ed25519`, `ecdsa-p256-sha256`, `rsa-pss-sha512`, …) return
  `UnsupportedAlgorithm` — fail-closed, never a fake PASS — until a
  host verifier is injected. `none`/`hs2019` reject the same way.
- Signature base is algorithm-independent and byte-exact tested;
  `@signature-params` is reproduced verbatim from the received
  header, per RFC 9421 §2.5.

## rout-verify CLI

```
rout-verify golden
rout-verify onion <address>
rout-verify cbor <hex>
rout-verify http-sig <vector-file> <key-hex>
rout-verify poisson <mean-s> <max-s> <n>
```
Exit 0 PASS / 1 FAIL / 2 usage. No network. Keys via hex are for
test vectors only; production key handling is custody territory.

Test vector: `http-sig-vector.txt` (HMAC computed independently with
Python `hmac`/`hashlib`, verified by the Rust CLI — cross-implementation
check, not self-agreement).

## BLOCKED

Ed25519/ML-DSA host verifier injection, nonce replay store, key
distribution/rotation (`keyid` registry) and any live endpoint wiring:
separate approved steps after the freeze.
