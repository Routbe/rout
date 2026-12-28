# rout-key-broker + rout-release-gate + kr2 s1 zone (Draft, not deployed)

Status: **Draft PR only. No merge, no deploy, no production key, no
host contact.** CI proves everything below with ephemeral keys
generated inside the CI run and destroyed with it.

## Why

Today signing keys live in the app process environment (audit
Ed25519, session/KEK material, provider secrets). A compromised app
process can read and exfiltrate them wholesale. The broker moves
signing into a small dedicated process whose entire API is typed
domain operations: there is no generic-sign, export, decrypt or
unwrap operation to abuse, so bulk exfiltration of key material is
impossible by construction and signature-oracle abuse is bounded
per zone by the breaker.

## Broker (`rout-key-broker`, Rust, <3550 LOC incl. gate + tests)

- `#![forbid(unsafe_code)]` in every target (CI greps for stray
  `unsafe`); syscall wrappers are pinned safe-API crates
  (nix/landlock/seccompiler/prctl) whose internal unsafe is the
  audited surface.
- Static musl PIE (`x86_64-unknown-linux-musl`, `+crt-static`,
  `relocation-model=pic`, `-static-pie`); CI builds twice clean
  and requires identical SHA-256, `Type: DYN`, no `INTERP`.
- Own dedicated UID: refuses root and refuses any uid other than
  `--expect-uid`. Per-zone Unix sockets (`identity`, `audit`,
  `release`, `transparency`, `admin`, `kr2`) in a 0750 runtime
  dir, sockets 0660, peer checked with `SO_PEERCRED` against a
  per-zone uid allowlist (`--peer-uid zone=uid`).
- Binary canonical length-prefixed IPC, frame v2 (`src/ipc.rs`,
  no JSON): `u32be(frame_len) || "RKB2" || u8(2) || u8(opcode) ||
  u64be(epoch) || payload`, exactly one frame per connection
  (dispatch on the complete frame; trailing bytes queued behind
  it refuse; answer then close), 128 KiB frame cap enforced
  from the 4-byte prefix
  before the body is read. Responses are the same framing with a
  status byte; refusals drain before close so RST cannot clobber
  the status.
- Typed domain RPC only: sign ops keep fixed-size payloads and
  broker-built canonical signing bytes (domain separator + epoch
  + length-prefixed fields): identity session assertion (closed
  audience enum, expiry window), audit checkpoint, release
  artifact, transparency checkpoint. Admin zone holds no key; its
  only op advances the epoch. The kr2 zone (below) speaks
  fixed-schema length-prefixed fields per opcode.
- Monotone epoch: persisted checksummed + fsynced, corrupt state
  refuses startup, requests for any other epoch refuse, rollback
  refuses. Epoch advance is the operator action that also resets
  tripped breakers.
- Bulk-exfil breaker: per-zone fixed-window op cap (identity
  3000/min, audit 60, release 5, transparency 60, admin 10, kr2
  3000 seal/open). Kr2 schema/allowlist refusals do not spend
  budget; every allowlisted seal/open attempt does.
  Tripping locks the zone until epoch advance or restart; other
  zones keep serving.
- Hardening, all fail-closed with in-process self-tests:
  `coredump_filter=0` written and read back **before**
  `PR_SET_DUMPABLE=0` (after dumpable=0 the proc entry is
  root-owned and the filter write fails EACCES — the earlier
  best-effort write in that order never took effect; now both are
  readback-verified and startup refuses otherwise, marker
  `dumpable_ok coredump_filter=0`), `no_new_privs`, seeds
  in an mlock'ed page (region safe API; `MADV_DONTDUMP` has no
  safe Rust wrapper — nix marks it unsafe — so the broker writes
  `coredump_filter=0`, excluding every mapping from core dumps, a
  superset of DONTDUMP on the key page), `SigningKey`
  materialised per op and zeroized on drop, Landlock confined to
  the runtime dir (fully-enforced required, `/etc/passwd`
  self-test), seccomp allowlist (no `openat`, no socket creation,
  no `execve`/`ptrace`; self-test proves both refusals).
- Provisioning bundle on stdin (systemd `LoadCredential`/OpenBao
  agent fd in production, ephemeral pipe in CI) — never argv, env
  or a key file: length-prefixed binary, `RKB2PROV` magic,
  signing seeds plus up to 16 allowlisted kr2 slots (name,
  purpose, free-form AAD prefix or context template, current
  kid, current/previous material), exact consumption + EOF,
  duplicate slot names and kid/material shape mismatches refuse
  startup. Material is copied into the mlock'ed key page; the
  bundle buffer is zeroized. Only public keys and the slot count
  are printed (`READY ... kr2_slots=N`) for pinning.

## kr2 suite s1 zone (`src/kr2.rs` + kr2 socket, PR #345 wire format)

Production rule, hard: **kr2 s1 sealing AND opening only via
this Rust broker with hardware AES, never pure-JS AES in V8.**
`@noble/ciphers` AES is table-based (no AES-NI, no
constant-time guarantee against a co-located cache-timing
attacker), so the TypeScript APIs in PR #345 route every s1
seal/open through this zone's typed RPC and throw fail-closed
without a broker; there is no pure-JS s1 decrypt fallback. The
TS deterministic core is conformance-only with synthetic
material. In broker-only mode the app ring carries no material
at all: 0 raw key bytes in V8 on the s1 path.

- Same construction as `docs/security/KR2-S1-WIRE-FORMAT.md`:
  AES-256-GCM-SIV (RFC 8452) + CMT-4 committing tag
  `SHA-256("rout-kr2-s1-commit" || lp(K) || lp(nonce) || lp(AAD) ||
  lp(base_ct))`, HKDF-SHA256 derivation, length-prefixed free-form
  and context (ctx-v2) AAD, PADME/fixed framing with strict
  canonical unpad.
- **Golden vectors bit-identical across Rust/Python/TypeScript**:
  `ci/keyring-vectors.json` is a byte-identical copy of
  `src/lib/crypto/keyring-vectors.json` (SHA-256
  `cbf926760b820d0b9113f308c1378d897ed993e22e4e0e8a0db4e941a6fec671`,
  asserted in the Rust test). All 5 vectors (free-form v1/v2,
  context padme/fixed/unicode) reproduce AAD, framed plaintext,
  base ciphertext, commitment, wire ciphertext and iv byte-exact,
  and open through the public Rust API. Python generated them
  (`cryptography` AESGCMSIV), TS reproduces them, Rust now too.
- **Hardware AES mandatory, fail-closed**: every seal/open first
  requires `aes::hardware_accelerated()` (AES-NI/VAES x86_64,
  ARMv8 AES aarch64) and refuses the constant-time software
  fallback. A CI runner without hardware AES fails the
  `hardware_aes_required_and_present` test loudly instead of
  silently proving software AES. Pins match
  `crates/rout-crypto-core` (`aes-gcm-siv =0.12.1`, `aes =0.9.4`);
  `zeroize` moves to `=1.9.2` (as in `crates/rout-privacy-pass`)
  because `aes`'s zeroize feature requires `^1.9`.
- Derived key in a `Zeroizing` buffer, AES key schedule and
  GCM-SIV subkeys zeroize on drop, committing tag compared in
  constant time (`subtle`) before decryption, plaintext/framed
  buffers `Zeroizing`. Long-lived material lives in the mlock'ed
  dumpable=0 key page, lent to the AEAD as a slice, never copied
  out or returned.
- **Wired as typed ops** `0x11` seal free-form, `0x12` open
  free-form, `0x13` seal context, `0x14` open context, kr2
  socket only (sign opcode on kr2 and kr2 opcodes elsewhere
  refuse as unknown op). Fixed-schema length-prefixed fields,
  exact count, per-field caps: there is no material field and no
  nonce field to smuggle. The slot allowlist (purpose + context
  template / AAD prefix) is checked before the breaker and the
  AEAD; production nonces are drawn from the OS CSPRNG inside
  the broker (`getrandom`, already in the lockfile transitively,
  Tier 0 registered; the direct pin adds no new crate). Status
  8 = crypto mismatch (TS open maps to null), 9 = allowlist,
  10 = internal; epoch/breaker/peer/framing refusals throw in
  TS. Activation still needs its own generation + GO:
  `ROUT_KEYRING_KR2_SEALING=1` together with
  `ROUT_KEY_BROKER_KR2_SOCKET` + pinned `ROUT_KEY_BROKER_EPOCH`
  and the matching provisioning slot. Env material may remain
  during the migration window for legacy/pre-s1 open and the
  pepper hash; removing it is gated on a completed rewrap batch
  (broker pepper op + TS wiring done, below).

## Blind index + pepper candidates (kr2 zone, opcodes 0x15/0x16)

Typed deterministic-index ops, **not** generic HMAC oracles.
Provisioning slot kinds 3 (pepper) and 4 (blind) allowlist the
exact binding before any value is seen; the caller supplies
only `[slot, purpose, value]` — there is no field for material,
label, table, column or normalization to rebind.

- **Blind index (0x15, new writes)**: slot fixes
  (purpose, table, column, normalization). Normalization is a
  closed enum applied inside the broker (`EmailV1`: trim +
  ASCII-lowercase + strict shape, non-ASCII refuses;
  `ExactV1`: exact UTF-8). HKDF-SHA256 domain-separated
  derivation (`rout-blind-index-v1`) + HMAC over the normalized
  value; response `[kid, index32]`, current kid only.
- **Pepper candidates (0x16, legacy dual-lookup)**: slot
  purpose is the allowlisted legacy label. Byte-identical to
  the former TS env-HMAC construction
  (`HMAC-SHA256("{label}-{kid}:{material}", preimage)`),
  current kid first, previous second, one RPC for the pair —
  existing stored hashes keep matching when env material is
  removed. New code stores blind indexes, not pepper hashes.
- A seal/open slot cannot be probed as an index oracle (kind
  must match opcode exactly, allowlist status), and both ops
  share a dedicated **index breaker (600/min default)**,
  tighter than seal/open: a deterministic index over
  low-entropy values is a dictionary oracle by construction.
- TS wiring done: `kr2BrokerBlindIndex` /
  `kr2BrokerPepperCandidates` typed client
  (`src/lib/crypto/keyring-broker.server.ts`, strict response
  shape: pepper is exactly `[v1]` or `[v2, v1]`, 32-byte hashes)
  plus `blindIndexWithKeyring` / broker-mode
  `pepperedHashCandidates` (`src/lib/crypto/keyring.ts`, slot
  convention `<name>_BLIND` / `<name>_PEPPER`, override via
  options). Fail-closed: blind and pepper always require the
  broker, in every gate state -- there is no runtime env-HMAC
  rollback path in TS at all (the byte-identical legacy HMAC
  lives only inside this broker); rollback is deploy-level
  (previous generation). 0 raw pepper/key bytes in V8.
  Live proof: `ci/kr2-ts-e2e.ts` against the compiled broker
  (pepper byte-identical to legacy TS HMAC, broker-side
  normalization, kind-mismatch/allowlist/shape negatives).

## IPC slowloris boundary (nonblocking bounded connections)

The serve loop is a nonblocking per-connection state machine
(Reading -> Writing -> Draining), never a blocking handle:
one stalled or drip-feeding peer previously froze every zone
for the full read timeout, repeatedly.

- Bounded table: 64 connections global, 16 per zone, 32 per
  peer uid; over-limit connections close without dispatch
  (answering would consume the slot the limit bounds).
  Worst-case buffered bytes are a fixed ~16 MiB ceiling.
- Deadlines (monotonic, pure arithmetic in `src/ipc.rs`):
  frame complete within 2 s absolute from accept, 500 ms
  no-progress idle, response written within 2 s, post-response
  drain 100 ms / 128 KiB. Drip-feeding resets idle, never the
  absolute bound.
- Fairness: at most 8 accepts per listener and 16 KiB read
  per connection per pass; the loop sleeps 1 ms only when a
  full pass made no progress.
- `O_NONBLOCK` via fcntl (seccomp-allowlisted), not std
  `set_nonblocking` (ioctl FIONBIO, deliberately not in the
  allowlist); failure to set it closes the connection.
- E2E stress proof: 32-concurrent burst, 16 stalled kr2 peers
  with identity served <1 s, 17th over-limit closed, idle
  deadline frees slots, drip-feed killed at the 2 s absolute
  deadline with legit traffic flowing throughout.
- Constant-time: committing-tag compare (`subtle`), unpad pad
  scan is a fold over every pad byte (was `any()` early-exit),
  kid selection measured — `examples/dudect_kr2.rs` dudect
  gate (|t| < 4.5, first-vs-last mismatch classes, leaky
  canary must go red) runs in CI.
- Assembly audit (wave4 block3, rustc 1.95.0 release + debuginfo,
  objdump -d -l on the compiled broker/dudect binaries): the
  MAC/pepper path has no secret-dependent branch.
  `hmac_sha256` (516-727 disassembly lines incl. inlined SHA-256)
  has 12-13 conditional jumps, every one mapped by line info to
  public-length logic (key-length > 64 shape, block-buffer
  fill/flush, iterator exhaustion, alloc capacity); 0 div, and
  the SHA-256 compression itself is straight-line.
  `<[u8] as ConstantTimeEq>::ct_eq` for the 32-byte committing
  tag: 0 conditional jumps, 32 `sete`, fully unrolled per byte.
  `pepper_hash`/`blind_index` memchr branches are on
  caller-supplied label/preimage/value shape (`contains('\0')`,
  email split), never on material; the one material-touching
  scan is `from_utf8` validation, full-length for the valid
  provisioned material. Conclusion: dudect excursions near the
  |t| = 4.5 line (locally unpad t = -3.07, tag t = -0.81, kid
  t = -0.66, all pass) are runner/scheduler noise on ~2-3 us
  means, not an LLVM-introduced branch; no code change made on
  that basis. Statistical gate stays as the regression tripwire.

## Cold-boot unlock (design + swtpm CI flow proof)

`deploy/COLD-BOOT-UNLOCK.md`: 2-of-3 Shamir split of the
bundle key — TPM2-sealed share (systemd-creds, PCR 7+11+14
signed policy), host-credential share, operator age-PQ share —
so no single on-disk artifact is a naked KEK. Unattended
A+B reboot and operator cold-boot modes with honest limits
(hypervisor RAM/vTPM snapshot is out of scope; vTPM on v9 is
UNVERIFIED until staging-proven). Nothing installed.
`ci/cold-boot-swtpm.py` proves the seal -> PCR-check -> unseal
-> stdin-fd flow plus wrong-PCR refusal against swtpm in CI;
swtpm is a software TPM and proves flow, not hardware trust --
production requires a physical TPM2 or staging-proven vTPM.

## Release gate (`rout-release-gate verify`)

A release proceeds only if **all** hold, else exit 1:

1. Two independent reproducible build digests and the presented
   artifact digest are identical.
2. The pinned **hardware** key signed the release statement
   (digest + git commit + epoch, own domain separator).
3. That exact statement is included in the transparency log
   (RFC 6962 inclusion proof) under a checkpoint signed by the
   pinned log key.

`keygen-ephemeral`/`sign-ephemeral` exist only so CI can prove the
gate with throwaway keys; both refuse unless `ROUT_EPHEMERAL_CI=1`
(CI proves the refusal too). Production hardware signing happens
on the token, never in this binary.

## CI proof (`.github/workflows/key-broker.yml`)

fmt, clippy `-D warnings`, unit tests (inclusion proofs for every
tree size 1..17 and index, every gate negative, kr2 s1 golden
vectors byte-exact + hardware-AES gate + kr2 negatives incl.
strict unpad, IPC schema exactness), LOC (<3550 incl.
`src/kr2.rs` + `src/ipc.rs`; budget raised from 2000 for this
block, counted not hidden) + unsafe gates, reproducible
static-PIE double build, then `ci/e2e.py` against the real musl
binaries: socket perms, seccomp mode 2 + no_new_privs + `VmLck >
0` (mlock'ed key page) from `/proc`, dumpable=0/
coredump_filter=0 readback marker, typed signs verified with an
independent pure-python Ed25519 verifier, wrong-epoch/unknown-
opcode/cross-zone/bad-audience/expired refusals, kr2 seal/open +
CSPRNG-nonce + tamper/swap/allowlist/schema negatives, framing
negatives (oversize prefix, trailing byte, bad magic),
provisioning refusals, breaker trip + lock + zone isolation,
epoch advance/rollback, SO_PEERCRED wrong-uid deny (identity +
kr2), gate PASS plus seven tamper negatives. Then
`ci/kr2-ts-e2e.ts`: the production TypeScript keyring APIs
(PR #345, stacked under this PR) against the same compiled
broker over live sockets — broker-only seal/open, golden
vectors open through the RPC, rewrap v1 -> v2, epoch rollback,
bulk breaker, peer deny, throw-without-broker.

## Boundaries (hard)

- **No key ever leaves the broker.** There is no export, unwrap,
  generic-sign, generic-decrypt or generic seal/open operation, and
  adding one is a design change requiring its own review + GO, not
  an opcode addition. Callers get typed domain results only.
- **Zone isolation is the capability boundary.** Each zone
  (identity/audit/release/transparency/admin/kr2) has its own
  socket, uid allowlist (`SO_PEERCRED`), key material and breaker
  budget; a compromised caller in one zone cannot spend another
  zone's budget or reach its keys. The admin zone holds no key;
  the kr2 zone holds AEAD material and answers only allowlisted
  slot seal/open, never a generic oracle.
- **Epoch is monotone and broker-guarded.** Rollback, replay across
  epochs and corrupt state refuse; epoch advance is the operator
  action that resets tripped breakers, never a caller action.
- **Seeds enter on an fd only** (systemd `LoadCredential`/OpenBao
  agent in production, ephemeral pipe in CI) — never argv, env, a
  key file, or the app environment. Target state is 0 secrets in
  app-env; until a zone is wired, the app still holding that zone's
  secret is the named gap, per zone, not a silent assumption.
- **Release activation needs all three**: two independent
  reproducible digests, the pinned hardware signature over the
  digest statement, and a transparency-log inclusion proof. A
  Git tag or a CI-green run alone activates nothing.
- **Kr2 activation is a generation, not a merge.** The zone is
  wired and CI-proven, but no production slot is provisioned and
  no caller config is set. Activation (gate + socket/epoch env +
  provisioning slot + app-uid peer access) needs its own GO;
  removing env material additionally needs the rewrap batch done
  (broker pepper op + TS wiring done; provisioning the pepper
  slot is part of activation).

### Hard wiring requirement: TS-open is Rust-only (done in this stack)

TypeScript **open** moved to fail-closed Rust-only in the same
stack as seal (#345 client + this broker zone): typed broker
open ops (purpose/context allowlisted, breaker-limited) replace
the pure-JS decrypt path, and the TS s1 open APIs throw without
a broker like the seal APIs. Rollback readability of s1 rows is
preserved through the broker open op, never by keeping a
pure-JS AES fallback alive. The remaining custody gap is
env-held material for legacy/pre-s1 open during the migration
window, named above (pepper routes through the broker once
configured).

### Tiered cargo-vet norm (2026-12-27)

The global "0 exemptions" goal is replaced by a tiered norm,
registered in `infra/apex-wave2/supply/vet-baseline.json` (schema 2)
and enforced by `infra/apex-wave2/supply/check.py`, which discovers
every `Cargo.lock` in the repository and fails on any unregistered
lockfile or crate. This crate's lockfile was previously invisible
to that ratchet; it is now registered in full.

- **Tier 0** (crypto, parsers, syscalls/sandboxing; canonical set
  `TIER0_CRATES` in `check.py`): 0 unaudited exemptions before
  activation — trusted crypto-safe/safe-to-deploy audit import or
  own written audit per crate version; additions need the audit
  first plus explicit owner akkoord. The 9 new syscall/sandboxing
  crates this crate introduces (`cfg_aliases`, `enumflags2`,
  `enumflags2_derive`, `landlock`, `memoffset`, `nix`, `prctl`,
  `region`, `seccompiler`) are Tier 0 by that definition.
- **Tier 1** (other transitive/build crates): strict monotone
  ratchet, growth only with explicit owner akkoord, plus
  cargo-deny (`deny.toml` in this crate, run in CI).

This lockfile: 72 crate names = 54 Tier 0 + 17 Tier 1 + 1
first-party (`rout-key-broker`). Registration makes the debt
visible and ratcheted; it does not audit it away.

`crates/rout-crypto-core` Tier 0 debt closed 2026-12-28: the 74
unaudited Tier 0 exemptions (aes/argon2/blake3/curve25519-dalek/
der/elliptic-curve/getrandom/libc/ml-dsa/ml-kem/opaque-ke/p256/
serde/voprf/vsss-rs/x25519-dalek/x509-cert and their generation-
skew duplicates) each got a first-party audit in that crate's
`supply-chain/audits.toml` (what was reviewed, unsafe/build/io
surface, scope limits for large/generated crates stated in the
note; blake3 note names the cc-assembled SIMD FFI plainly).
Result: 107/107 Tier 0 package versions audited, 0 Tier 0
exemptions, 22 Tier 1 exemptions remain ratcheted
(`cargo vet check`: 120 fully audited, 22 exempted). Duplicate
versions (der 0.7/0.8, elliptic-curve 0.13/0.14, rand_core
0.6/0.10, ...) are upstream generation skew between the
opaque-ke/dalek graph and the RustCrypto 0.11 graph; removing
them needs upstream bumps, not a feature toggle found here.

## Honest gaps (before any merge/deploy akkoord)

- **Hardware key is simulated in CI** (ephemeral software key).
  Real ceremony still owed: which token (YubiKey PIV/FIDO2 Ed25519
  support varies), pinned pubkey in release policy, touch/PIN
  policy, backup token. Jona's click/custody, not code.
- **Key provisioning is not deployed**: the stdin bundle contract
  is implemented and CI-proven, but no OpenBao/systemd credential
  unit is deployed and zone keys / kr2 slots have not been
  generated for production. The audit zone would need a rotation
  ceremony to move the live #286 signer behind the broker
  (dual-verify window, pin change).
- **No production caller is wired**: app/admin still sign
  in-process; the TS kr2 client is wired and e2e-proven but no
  production env config or slot exists. Wiring each zone is its
  own generation + GO, identity last. The kr2 breaker cap
  (3000/min), index cap (600/min) and the loop need real traffic numbers
  before activation; epoch config distribution to app processes
  is part of that generation.
- Epoch persistence is single-file pwrite+fsync (checksummed,
  fail-closed on corruption); a torn write bricks startup until
  operator repair — deliberate, but the runbook for that repair
  (and breaker-trip alerting to rout-alert) is not written.
- Single-threaded nonblocking loop, one request per connection,
  bounded connection table + deadlines (above): burst/stalled/
  drip stress is e2e-proven, sustained production load is not;
  identity 3000/min and index 600/min caps need real traffic
  numbers before production.
- Landlock ABI v3 + seccomp are x86_64/Linux-only; the broker is
  not portable to the app containers as-is and needs its own
  systemd unit/UID on v9 (example in `deploy/`), which is a host
  change needing its own GO.
- Transparency log itself (append-only storage, witness
  cosigning, gossip) does not exist yet; the gate verifies proofs
  against a pinned log key, CI builds the tree in-memory.

