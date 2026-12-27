# rout-manifest-verify + rout-pull (design-start)

Standalone Rust pull chain for the schema-2 hybrid bundle
manifest: verifier (`rout-manifest-verify`) and pull agent
(`rout-pull`: fetch, hybrid verify, anti-replay, atomic
activation, grant store). It is the cryptographic counterpart of
`infra/single-sovereign/scripts/rout-manifest.py`
(structure-only foundation) and the design-start replacement for
the fetch/verify/activate core of `rout-pull.py`.

**Not wired in.** Production still runs `rout-pull.py`; nothing
calls this from the VM, no bundle is installed on production, no
systemd/docker/secrets step exists here, and desired-state is
untouched. Activation (real signing keys, genesis pin, wiring
into the VM agent, upload endpoint) is a separate decision with
its own gates.

## What it does

- **Hybrid AND signatures.** Both legs must verify over the same
  canonical manifest body (manifest without `signatures`, sorted
  keys, `,`/`:` separators, ASCII escaping identical to the Python
  foundation; a unit test pins the digest against a Python-computed
  vector):
  - Ed25519 (RFC 8032), `verify_strict` plus prime-order-subgroup
    (torsion-free) public-key requirement, message
    `rout-manifest-v2\0 || canonical body`;
  - ML-DSA-65 (FIPS 204), message = canonical body, FIPS 204
    context string `rout-manifest-v2`.
  A missing, malformed, non-canonical-base64, or invalid leg
  refuses. There is no single-leg downgrade path.
- **Out-of-band trust pin.** A manifest carries its own public
  keys, so self-signed proves nothing. Every check requires
  `--pin <hex>`: SHA-256 of `ed25519_pub || ml_dsa_65_pub` for the
  trusted epoch, compared in constant time.
- **Epoch chain.** `chain <prev> <next> --pin <hex>` verifies
  `prev` against the pin and `next` against the keys `prev`
  pre-committed in `next_epoch_key_sha256`, with epoch advancing
  by exactly 1, generation strictly increasing, and
  `prev_checkpoint_sha256` equal to the previous manifest digest.
  Gaps, replays, rollbacks, and swapped next keys refuse.
- **Fetch.** HTTPS GET only (rustls/ring, webpki roots, SNI, ALPN
  `http/1.1`), port 443 only, exact host allowlist required by the
  CLI, no redirects, no userinfo/fragment, capped head/body,
  exactly one `content-length`, no chunked/encoded bodies, body
  length-exact. Presigned query strings are sent, never logged.
  Loopback `http://` exists only behind `--allow-loopback-http`
  for CI fixtures and refuses non-loopback hosts.
- **Anti-replay grant store.** Hash-only records
  (`<token_sha256>.json`, presented value never stored, read from
  stdin never argv), PUT-only, one of the four overlay slots,
  exact object digest/size (<= 1 MiB), TTL <= 3600 s.
  Consumption atomically creates `<token_sha256>.used` with
  `O_EXCL` + fsync before success: exactly one concurrent
  consumer wins, a crash after the marker burns the grant
  (fail-closed), second use always refuses.
- **Anti-replay manifest state.** `{epoch, generation, digest}`
  under flock, atomic rename + fsync. Rollback, same-generation
  different-digest, epoch decrease, and corrupt/symlinked state
  all refuse; state never resets to genesis.
- **Atomic fd activation.** All paths below the operator root are
  resolved with `openat` + `O_NOFOLLOW` (+ `O_DIRECTORY`):
  stage into `generations/.staging-<gen>-<nonce>`, per-file
  SHA-256 vs manifest, fsync files and directories,
  `renameat(RENAME_NOREPLACE)` to `generations/<gen>`, then flip
  `current` via `symlinkat` + `renameat` + root fsync. A symlink
  in any component, digest mismatch, or existing generation
  refuses and leaves `current` untouched.
- **Pull orchestration.** Fetch manifest -> verify AND -> state
  check -> fetch files by digest -> activate -> record state.
  Exact replay is a no-op only when the activated digest matches;
  crash between flip and state record recovers on the next pull.

## Static musl PIE

CI builds both binaries for `x86_64-unknown-linux-musl` with
`+crt-static` and `relocation-model=pic` and asserts the result
is a static-pie ELF with no `PT_INTERP` and no `DT_NEEDED`.
Locally verified 2026-12-27: `rout-pull` 2,014,376 bytes,
`file`: "ELF 64-bit LSB pie executable, static-pie linked,
stripped"; `ldd`: "statically linked". ring's C/asm needs a musl
C compiler at build time only (`musl-gcc` in CI); the shipped
binary has no dynamic dependencies.

## Cryptography and supply chain, honestly scoped

- Own code is `#![forbid(unsafe_code)]` (lib, both bins, tests).
  Transitive crates with unsafe/asm: `ring` (TLS), `rustix` +
  `linux-raw-sys` (syscall wrappers), `curve25519-dalek`.
  `fips204` is `#![deny(unsafe_code)]`; `rustls`/`webpki` are
  safe Rust over ring.
- ML-DSA-65: `fips204 =0.4.6`, same exact pin as
  `crates/rout-crypto-core`, only `ml-dsa-65`, no `default-rng`
  (production code never signs or generates keys). This replaced
  `libcrux-ml-dsa` from the first version of this PR. Trade-off:
  libcrux's portable path has hax/F* proofs for field/NTT
  arithmetic and serialization; fips204 has no formal proof. In
  return the lockfile drops 51 crate names (bindgen, clang-sys,
  tokio, regex, hax-lib, the whole libcrux family, ...), the
  implementation is the one the repo already ships in
  rout-crypto-core, it is pinned against NIST ACVP FIPS204 KATs
  (`tests/kat.rs`), and the `libcrux-secrets` package name that
  tripped gitleaks `generic-api-key` next to a crates.io checksum
  is gone, so the `.gitleaksignore` commit fingerprint added for
  it is removed with no replacement allowlist.
- Ed25519: `ed25519-dalek =2.2.0` (same pin as rout-verify /
  rout-crypto-core), `verify_strict` + torsion-free key check.
  Wycheproof subset in `tests/kat.rs`: valid tcId 1/3, invalid
  tcId 10/151, small-order tcId 152/153 and mixed-order tcId 160
  ("acceptable" under cofactored verification, must refuse here;
  tcId 160 is why the torsion-free check exists — `verify_strict`
  alone accepted it).
- KATs: ACVP FIPS204 vsId 42 subset
  (`tests/vectors/acvp-ml-dsa-65.json`, provenance in file):
  keyGen tgId 2 tcId 26 seed -> pk/sk hashes, sigVer tgId 2
  valid tcId 20 + invalid tcId 16/17/18 (internal interface,
  test-only `_internal_verify`; production external verify is
  proven to reject that internal signature). This is a subset,
  not the full ACVP/Wycheproof corpora — full-corpus runs remain
  a pre-activation gate.
- Transitive crates: lockfile has 69 distinct crate names
  (71 packages; webpki-roots and windows-sys appear twice),
  down from 96 in the libcrux version. **Zero crate names are
  new to the repo**: every name was already pinned in another
  lockfile (rustls/ring/webpki-roots from tools/rout-verify,
  rustix/linux-raw-sys/errno from tools/parser-sandbox,
  fips204/sha3/keccak from crates/rout-crypto-core). The
  cargo-vet baseline entry for this lockfile therefore only
  shrinks net (96 -> 69) and records no crate the repo had not
  already exempted elsewhere; exemptions remain unaudited debt,
  not approval, and a human audit is still an activation gate.
  Normal-edge graph on Linux (cargo tree): base64ct, bitflags,
  block-buffer, cfg-if, cpufeatures, crypto-common,
  curve25519-dalek(+derive), digest, ed25519, ed25519-dalek,
  fips204, generic-array, getrandom, itoa, keccak, libc,
  linux-raw-sys, memchr, once_cell, proc-macro2, quote,
  rand_core, ring, rustix, rustls, rustls-pki-types,
  rustls-webpki, ryu, serde, serde_core, serde_derive,
  serde_json, sha2, sha3, signature, subtle, syn, typenum,
  unicode-ident, untrusted, webpki-roots (x2 versions), zeroize,
  zeroize_derive. The rest of the lockfile is cfg-gated
  (windows/wasi/build-only: cc, const-oid, der, errno,
  fiat-crypto, find-msvc-tools, pkcs8, semver, shlex, spki,
  version_check, wasi, windows-*).

## Usage

```text
rout-manifest-verify manifest <file> --pin <epoch-key-sha256-hex>
rout-manifest-verify chain <prev> <next> --pin <epoch-key-sha256-hex>
rout-manifest-verify grant <record.json> --method PUT --slot <slot> \
    --sha256 <hex> --size <bytes> --now <unix>   # presented value on stdin

rout-pull pull --root <dir> --manifest-url <https-url> \
    --base-url <https-url> --pin <hex> --allow-host <host>
rout-pull activate --root <dir> --manifest <file> --source <dir> --pin <hex>
rout-pull fetch --url <https-url> --allow-host <host> --sha256 <hex> --out <file>
rout-pull grant-create --root <dir> --slot <slot> --sha256 <hex> \
    --size <bytes> --expires-at <unix> --now <unix>  # stdin
rout-pull grant-consume --root <dir> --method PUT --slot <slot> \
    --sha256 <hex> --size <bytes> --now <unix>       # stdin
rout-pull current --root <dir>
```

Exit 0 prints one `*_ok` line; exit 1 is a refusal with a static
reason (input is never echoed); exit 2 is usage.

## Tests

`cargo test --locked` (21 tests): hybrid AND (each leg corrupted
alone, wrong pin, tampered body, structural downgrades, duplicate
files key, trailing data), Python canonical-digest vector, epoch
advance + gap/replay/swapped/unchained/stale negatives, grant
policy negatives, grant store single-use under 8-way concurrent
consume + presented-value-absent-on-disk, state monotonicity +
corrupt-refuses, fd symlink-component refusals, atomic
write/flip, activation flip + rollback/digest-mismatch refusals,
symlink source refusal, fetch URL policy + loopback exact-body
and redirect/chunked/truncated/overlong/duplicate-length/
encoded/404/cap/allowlist negatives, ACVP + Wycheproof KATs, and
compiled-CLI end to end (pull over loopback HTTP, replay no-op,
tampered file refusal with current untouched, grant
create/consume/second-consume-refusal).

Known gaps: files are fetched/staged in memory (64 MiB per-file
cap; streaming staging is future work), no systemd/docker/secrets
activation, no real keys/pin, KAT subsets not full corpora,
https fetch is not exercised against a live TLS server in CI
(loopback http fixture + URL policy only), aarch64 musl not built.
