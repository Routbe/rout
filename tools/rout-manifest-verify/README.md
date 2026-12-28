# Split pull chain: rout-fetch + rout-activate (design-start)

Standalone Rust pull chain for the schema-3 binary hybrid bundle
manifest, split into two binaries that do not trust each other
(wave2 Task B), plus the verifier/grant CLI:

- **`rout-fetch`** — unprivileged, network-only. Fetches the
  manifest frame over HTTPS, verifies both signature legs against
  the pin, fetches each file by digest, and writes a staging dir
  (`manifest.bin` + `files/...`). It never activates, never flips
  `current`, never touches anti-replay state or grants. Run it as
  a dedicated unprivileged user with write access to staging only.
- **`rout-activate`** — networkless. Installs a seccomp filter
  denying every socket syscall as its first action, then
  re-verifies the staged frame independently, checks anti-replay
  state, and atomically activates. Bin + activate module are
  <600 LOC, `#![forbid(unsafe_code)]`, and its dependency graph
  contains **0 rustls/ring/webpki-roots/HTTP** (feature
  `activate` only; CI asserts the graph per binary).
- **`rout-manifest-verify`** — read-only manifest/chain verifier
  plus the single-use grant store CLI. No network, no activation.

**Not wired in.** Production still runs `rout-pull.py` on gen59
(frozen); nothing calls this from the VM, no systemd/docker/
secrets step exists here, desired-state is untouched, and no real
signing keys or genesis pin exist yet. Wiring is a separate
decision with its own gates.

## Schema-3 binary manifest (signed JSON removed)

One canonical fixed-order frame (`src/frame.rs`), byte-identical
to `infra/single-sovereign/scripts/rout-manifest.py` (a shared
digest vector pins Python and Rust encoders):

```text
0    magic "ROUTMF03"   8    schema u16=3, reserved u16=0
12   epoch u64, generation u64, checkpoint_epoch u64 (= epoch)
36   prev_checkpoint 32 raw, next_epoch_key 32 raw
100  file_count u32 (1..=4096)
104  files[]: path_len u16, path (printable ASCII, relative,
     no dot/dotdot), digest 32 raw; paths strictly ascending
     ed_kid, pq_kid: len u8 + printable ASCII, distinct
     ed25519_pub 32, ml_dsa_65_pub 1952   <- signed body ends
     ed25519_sig 64, ml_dsa_65_sig 3309   <- exact EOF
```

The parser is zero-allocation and `core`-only (no_std-style):
borrowed slices, one pass, every length checked before use, no
serde/base64/JSON anywhere in the crate. Grant records and
applied state are likewise fixed binary frames (`ROUTGR01`,
`ROUTST01`).

- **Hybrid AND.** Ed25519 `verify_strict` + torsion-free
  prime-order key check, message `rout-manifest-v3\0 || body`;
  ML-DSA-65 (FIPS 204, `fips204 =0.5.2`), message = body, context
  `rout-manifest-v3`. Either leg alone/missing/invalid refuses;
  a schema-2 JSON manifest refuses at the magic.
- **Trust pin.** `--pin <hex>` = SHA-256 of
  `ed25519_pub || ml_dsa_65_pub` for the trusted epoch,
  constant-time compared. Epoch chain: +1 exactly, generation
  strictly increasing, checkpoint hash-chain, next keys
  pre-committed.
- **Fetch.** HTTPS only (rustls/ring, webpki roots, SNI, ALPN
  `http/1.1`), port 443, exact host allowlist, no redirects/
  userinfo/fragment, capped, exactly one `content-length`, no
  chunked/encoded bodies, length-exact. Loopback `http://` only
  behind `--allow-loopback-http` for CI fixtures.
- **Seccomp.** `sandbox::deny_sockets` (seccompiler, no `json`
  feature) denies socket/connect/accept/bind/listen/send*/recv*/
  shutdown/getsock*/setsock*/socketpair with EPERM and sets
  no-new-privs, before argv or files are parsed. Fail-closed:
  no filter, no activation. This is a network deny, not a full
  syscall allowlist (later gate, named honestly).
- **Activation.** fd-relative (`openat` + `O_NOFOLLOW`) staging,
  per-file SHA-256, fsync, `renameat(RENAME_NOREPLACE)` into
  `generations/<n>`, atomic `current` flip, monotonic binary
  state under flock. Exact replay is a no-op only when the
  activated digest marker matches; rollback, same-generation
  different-digest, corrupt state, and tampered staged files
  refuse with `current` untouched.
- **Grants.** Hash-only binary records, PUT-only, one overlay
  slot, exact digest/size, TTL <= 3600 s, atomic `O_EXCL`
  consume marker + fsync: exactly one concurrent consumer wins.

## Proof

- `cargo test --locked`: hybrid AND negatives, Python digest
  vector, epoch-chain negatives, grant/store/state/fd/fetch/
  activation negatives, ACVP FIPS204 + Wycheproof Ed25519 KAT
  subsets, and compiled split-CLI end to end (fetch stages over
  loopback HTTP and must not create `current`; activate applies,
  replay no-ops, post-stage tamper refuses at activate).
- Kani (`src/kani_harnesses.rs`, CI `--jobs 2`, one heavy
  harness): 10/10 PASS. Pure gates over full ranges, helper
  lemmas at bounded lengths, and the real `verify_manifest`
  security core (parser, shape, pin, hybrid AND;
  presentation map/hex split out, unit-tested) at scaled
  sizes (2/3/2/3) with a fully symbolic <= 160-byte frame,
  compositionally stubbed byte-loop helpers + pin
  comparison, hash/legs as argument-asserting closures
  (legs ACVP/Wycheproof KAT-tested, SHA-256 pinned `sha2`;
  neither re-proven by Kani). Accept implies canonical
  frame, pin gate, and both legs exact. The parser is a
  bare remaining-slice cursor advanced only by
  `split_at_checked` / `split_first_chunk` / `split_first`,
  two passes (structure to exact EOF, then content), zero
  slice indexing and no position arithmetic (one
  suffix-length subtraction for the body split, itself
  checked).
- **5500-byte whole-frame Kani: BLOCKED, not PASS**
  (formally closed 2026-12-28, Golf 5 Block 3). A
  production-size harness (32/1952/64/3309, exact
  5500-byte frame, 175-byte symbolic control region,
  concrete opaque tail) was measured and removed:
  unfinished after >20 min alone / 26 min sequential, OOM
  in parallel; real-helper whole-frame likewise unfinished
  at 32/19/19 min across three suite shapes. No
  counterexample was found in any run. Root-cause check
  (same date): the timeout is **not** an avoidable byte
  copy or loop over the opaque fields -- `ed_pub` /
  `pq_pub` / `ed_sig` / `pq_sig` are only ever
  `Cursor::take` fixed-length `split_at_checked` skips
  (`src/frame.rs`), never copied, compared, or iterated in
  the parser or the sized verify core (`src/lib.rs`
  passes borrowed slices to the hash/leg closures), the
  removed harness already had the opaque tail concrete,
  and pin/helpers/hash/legs were already stubbed. The
  remaining cost is structural CBMC symbolic-execution /
  bit-blast cost at production frame size with symbolic
  control lengths and file-table loops. No production code
  or proof was weakened to force this green, and no extra
  toolchain was added. Production-size assurance therefore
  rests on the <= 160-byte fully symbolic proof + fuzz
  (below) + KAT/Wycheproof, exactly as stated; only a
  demonstrable new measurement may reopen this boundary.
- cargo-fuzz: schema-3 frame parser target with binary
  corpus seeds (valid, truncated, trailing, unsorted,
  duplicate, traversal, huge count, JSON downgrade, plus
  deterministic large seeds `seed-valid-large` and
  `seed-mutated-large-duplicate`, 20,771 bytes each:
  300 ascending `dir/file-%04d.dat` entries, dummy opaque
  tail; the mutated seed duplicates the last path and must
  refuse). Corpus max is therefore 20,771 bytes (>= 16
  KiB); CI fuzzes 60 s at `-max_len=32768` so large frames
  are mutated, not truncated, and a unit test parses /
  refuses the same large shape deterministically.
- Static musl PIE per binary (own feature set each), ELF
  assertions, activate-graph assertion.
- Reproducible offline-vendor double build (differing envs,
  netns, uid diff) for all three binaries, plus cross-distro
  Debian-vs-Alpine 0-byte-diff build of `rout-activate`
  (digest-pinned distro bases from `infra/supply-chain/pins.json`,
  pinned toolchain 1.95.0, rust-lld, separate source copies).
  `rout-fetch` is not claimed cross-distro: ring's C/asm is
  compiled by the distro musl-gcc, so its proof is the
  same-distro dual-env build. Named, not hidden.

## Supply chain

Lockfile: 59 packages / 58 distinct names (41 Tier 0 names,
16 Tier 1, 1 first-party), down from 66 packages before Task B:
serde/serde_json/serde_core/serde_derive/zmij/base64ct/itoa/
memchr removed with the JSON manifest; `seccompiler =0.4.0` is
the one new name (Tier 0, audited in `supply-chain/audits.toml`,
already pinned elsewhere in the repo). Tier 0 unaudited
exemptions = 0 (`ci/check-vet-tier0.py` + `cargo vet check`);
Tier 1 exemptions are a monotone ratchet plus cargo-deny.
Own code is `#![forbid(unsafe_code)]`; transitive unsafe/asm:
ring (fetch only), rustix/linux-raw-sys, curve25519-dalek,
seccompiler's filter installer (activate only). `fips204` is
`#![deny(unsafe_code)]` but has no formal proof — named Tier 0
debt behind the `verify_ml_dsa_65` seam, as before.

## Usage

```text
rout-fetch stage --staging <dir> --manifest-url <https-url> \
    --base-url <https-url> --pin <hex> --allow-host <host>
rout-fetch fetch --url <https-url> --allow-host <host> \
    --sha256 <hex> --out <file>
rout-activate activate --root <dir> --staging <dir> --pin <hex>
rout-activate current --root <dir>
rout-manifest-verify manifest <file> --pin <hex>
rout-manifest-verify chain <prev> <next> --pin <hex>
rout-manifest-verify grant <record.bin> --method PUT --slot <slot> \
    --sha256 <hex> --size <bytes> --now <unix>   # stdin
rout-manifest-verify grant-create --root <dir> --slot <slot> \
    --sha256 <hex> --size <bytes> --expires-at <unix> --now <unix>
rout-manifest-verify grant-consume --root <dir> --method PUT \
    --slot <slot> --sha256 <hex> --size <bytes> --now <unix>
```

Exit 0 prints one `*_ok` line; exit 1 is a refusal with a static
reason (input never echoed); exit 2 is usage.

Known gaps: files staged in memory (64 MiB cap), no systemd/
docker/secrets activation, no real keys/pin, KAT subsets not full
corpora, https not exercised against a live TLS server in CI,
aarch64 musl not built, seccomp is socket-deny not allowlist.
