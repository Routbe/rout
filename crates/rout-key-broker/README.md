# rout-key-broker + rout-release-gate (Draft, not deployed)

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

## Broker (`rout-key-broker`, Rust, <2000 LOC incl. gate + tests)

- `#![forbid(unsafe_code)]` in every target (CI greps for stray
  `unsafe`); syscall wrappers are pinned safe-API crates
  (nix/landlock/seccompiler/prctl) whose internal unsafe is the
  audited surface.
- Static musl PIE (`x86_64-unknown-linux-musl`, `+crt-static`,
  `relocation-model=pic`, `-static-pie`); CI builds twice clean
  and requires identical SHA-256, `Type: DYN`, no `INTERP`.
- Own dedicated UID: refuses root and refuses any uid other than
  `--expect-uid`. Per-zone Unix sockets (`identity`, `audit`,
  `release`, `transparency`, `admin`) in a 0750 runtime dir,
  sockets 0660, peer checked with `SO_PEERCRED` against a per-zone
  uid allowlist (`--peer-uid zone=uid`).
- Typed domain RPC only, fixed-size payload per op, canonical
  signing bytes built by the broker (domain separator + epoch +
  length-prefixed fields): identity session assertion (closed
  audience enum, expiry window), audit checkpoint, release
  artifact, transparency checkpoint. Admin zone holds no key; its
  only op advances the epoch.
- Monotone epoch: persisted checksummed + fsynced, corrupt state
  refuses startup, requests for any other epoch refuse, rollback
  refuses. Epoch advance is the operator action that also resets
  tripped breakers.
- Bulk-exfil breaker: per-zone fixed-window op cap (identity
  3000/min, audit 60, release 5, transparency 60, admin 10).
  Tripping locks the zone until epoch advance or restart; other
  zones keep serving.
- Hardening, all fail-closed with in-process self-tests:
  `PR_SET_DUMPABLE=0`, `no_new_privs`, `coredump_filter=0`, seeds
  in an mlock'ed page (region safe API; `MADV_DONTDUMP` has no
  safe Rust wrapper — nix marks it unsafe — so the broker writes
  `coredump_filter=0`, excluding every mapping from core dumps, a
  superset of DONTDUMP on the key page), `SigningKey`
  materialised per op and zeroized on drop, Landlock confined to
  the runtime dir (fully-enforced required, `/etc/passwd`
  self-test), seccomp allowlist (no `openat`, no socket creation,
  no `execve`/`ptrace`; self-test proves both refusals).
- Seeds arrive on stdin (systemd `LoadCredential`/OpenBao agent fd
  in production, ephemeral pipe in CI) — never argv, env or a key
  file. Only public keys are printed (`READY ...` line) for pinning.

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
tree size 1..17 and index, every gate negative), LOC + unsafe
gates, reproducible static-PIE double build, then `ci/e2e.py`
against the real musl binaries: socket perms, seccomp mode 2 +
no_new_privs from `/proc`, typed signs verified with an independent
pure-python Ed25519 verifier, wrong-epoch/unknown-opcode/cross-zone
/bad-audience/expired refusals, breaker trip + lock + zone
isolation, epoch advance/rollback, SO_PEERCRED wrong-uid deny,
gate PASS plus seven tamper negatives.

## Honest gaps (before any merge/deploy akkoord)

- **Hardware key is simulated in CI** (ephemeral software key).
  Real ceremony still owed: which token (YubiKey PIV/FIDO2 Ed25519
  support varies), pinned pubkey in release policy, touch/PIN
  policy, backup token. Jona's click/custody, not code.
- **Key provisioning is not wired**: stdin-fd contract is defined,
  but no OpenBao/systemd credential unit is deployed and zone keys
  have not been generated for production. The audit zone would
  need a rotation ceremony to move the live #286 signer behind
  the broker (dual-verify window, pin change).
- **No caller is wired**: app/admin still sign in-process. Wiring
  each zone is its own PR + generation, identity last.
- Epoch persistence is single-file pwrite+fsync (checksummed,
  fail-closed on corruption); a torn write bricks startup until
  operator repair — deliberate, but the runbook for that repair
  (and breaker-trip alerting to rout-alert) is not written.
- Single-threaded accept loop, one request per connection: fine
  for signing rates, not load-tested; identity 3000/min cap needs
  a real traffic number before production.
- Landlock ABI v3 + seccomp are x86_64/Linux-only; the broker is
  not portable to the app containers as-is and needs its own
  systemd unit/UID on v9 (example in `deploy/`), which is a host
  change needing its own GO.
- Transparency log itself (append-only storage, witness
  cosigning, gossip) does not exist yet; the gate verifies proofs
  against a pinned log key, CI builds the tree in-memory.
