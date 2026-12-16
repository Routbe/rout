# rout-pinnacle-poc

Pinnacle Spoor 2 proof of concept — prepare-only, nothing wired to
production. Design, threat model, milestones and honest gaps:
`docs/security/PINNACLE-SPOOR2-DE-NODE-SIGNED-LINKS-ROOT-CEREMONY.md`.

Three real, tested building blocks (15 tests, `forbid(unsafe_code)`,
clippy `-D warnings`, tiny dependency surface: sha2 + ed25519-dalek +
zeroize; the daemon itself is `std::net` only):

- `manifest` + `daemon` — de-Node static-asset daemon that refuses to
  start unless the full asset tree matches a signed integrity manifest
  (SHA-256 + SRI `sha384-...`), and re-hashes every asset immediately
  before serving it. Extra files, symlinks, traversal and post-startup
  tampering are refused (500 / startup abort), never served.
- `anchor` — Ed25519-signed profile/link-set statements (domain-separated,
  sequence + prev-hash chained) anchored as hash-only entries in an
  RFC 6962 Merkle tree with inclusion proofs and a C2SP
  tlog-checkpoint body. Aligns with `src/lib/transparency/tlog.ts`;
  adding the two entry types there is milestone S1, not done here.
- `shamir` — M-of-N Shamir secret sharing over GF(256) for the offline
  hardware root-of-trust ceremony, with checked reconstruction that
  detects a corrupted share. Coefficients are caller-supplied (ceremony
  CSPRNG); no HSM/FIDO2 code yet — that is milestone C2.

## Run

```sh
cargo test
cargo run -- demo                       # TEST ONLY keys, end-to-end demo
cargo run -- manifest <dir> <release>   # print canonical manifest
cargo run -- verify <dir> <manifest>    # fail-closed tree verification
cargo run -- serve <dir> <manifest> 127.0.0.1:8080
```

`serve` speaks plain HTTP and must sit behind the TLS-terminating edge;
it verifies the tree before binding and refuses to start on mismatch.
