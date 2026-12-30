# rout-omega — Tier-Omega reference engines

ROUT / Delplanche. MPL-2.0. `#![forbid(unsafe_code)]`, zero dependencies,
detached `[workspace]` (isolated Draft track; no host wiring, no CI wiring,
production gen59 frozen).

| Module | What | Proof |
|---|---|---|
| `poisson` | Exponential inter-arrival mail jitter, counted truncation, per-domain decorrelated streams | mean/variance/memoryless-tail statistics at n=200k, truncation rate vs analytic `exp(-max/mean)` |
| `dnssec` | RFC 8901 multi-signer invariants + RPKI sentinel (pure evaluation, no I/O) | PASS/HOLD/FAIL negative controls per invariant |
| `onion` | Optional .onion v3 validation (SHA3-256 checksum) + publication gates | round-trip, tamper/v2/uppercase rejection, default-deny policy |
| `httpsig` | RFC 9421 signature base + ROUT profile, HMAC-SHA-256 verify | exact base string, tamper/expiry/alg negative controls; asymmetric algs fail closed |
| `cbor` | Deterministic CBOR (RFC 8949 §4.2) + CDDL golden vectors | 13/13 golden both directions, non-canonical rejection corpus |
| `hash` | SHA-256, HMAC-SHA-256, SHA3-256 in-crate | FIPS 180-4 / RFC 4231 / FIPS 202 vectors |

`rout-verify` CLI: `golden | onion <addr> | cbor <hex> |
http-sig <file> <key-hex> | poisson <mean-s> <max-s> <n>`
(exit 0 PASS, 1 FAIL, 2 usage; no network).

Honest limits: Ed25519/ML-DSA verification is **not** implemented and never
faked — asymmetric RFC 9421 algorithms return `UnsupportedAlgorithm`.
The jitter PRNG is deterministic for tests; production seeding must come
from the OS CSPRNG via the host. The DNSSEC/RPKI sentinel evaluates
observations; it collects none and authorises no DNS change.

Docs: `docs/tier-omega-20261230/`.
