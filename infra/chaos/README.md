# Chaos suite — failure contracts in CI containers

Status: CI/staging configuration only. Nothing here touches live DNS,
Vercel, Neon or Infomaniak; every scenario runs on synthetic data in
throwaway containers (`.github/workflows/chaos.yml`, on PRs touching
this directory and on manual dispatch). Staging runs the same scripts
against the staging stack before any cutover gate is claimed.

## Scenarios

| Script | Fault injected | Contract proven |
|---|---|---|
| `run-pg-kill.sh` | SIGKILL the PostgreSQL primary under `synchronous_commit=remote_apply` with a named synchronous standby | RPO=0: every acknowledged row is on the replica, promotion loses none, writes resume, the killed node rejoins by re-clone and strict sync is re-established (gate G9, PR #102) |
| `run-openbao-isolation.sh` | Docker network disconnect (loss of the app-net path), then seal | Transit decrypt fails closed with no plaintext and no fallback; reconnect recovers the same ciphertext; sealed fails closed (`docs/security/OPENBAO-TRANSIT.md`) |
| `dnssec_fault.py` | Tampered A record, DS digest mismatch, attacker re-signed zone, expired/future RRSIG, corrupted signature (ECDSA P-256, alg 13) | Every fault validates BOGUS, the intact chain validates secure; the cutover gate (`infra/scripts/verify-dns-cutover.py --require-dnssec`) can rely on fail-closed semantics |

## Honest scope

- The PostgreSQL scenario proves the database-level contract. The
  promote/rejoin steps are scripted as the Patroni stand-in: leader
  election, watchdog fencing of a partitioned node, etcd quorum loss
  and `pg_rewind` on real volumes remain staging acceptance gates
  (see `infra/postgres-ha/README.md`).
- OpenBao runs in dev mode with a throwaway token. Shamir 5/3 unseal,
  AppRole policy separation, Raft HA and audit-device behaviour are
  staging gates, not proven here.
- The DNSSEC scenario is the RFC 4034/6605 validation logic over a
  synthetic zone, not a resolver. A validating resolver (Unbound)
  against staging authoritative servers, multi-signer DS sets
  (Infomaniak + deSEC, DANE #101) and TLSA under fault stay staging
  gates.
- Own-edge dual-stack is assumed (no Octavia; see
  `infra/opentofu/modules/edge`). No scenario here needs a cloud
  credential; staging credentials are a later, separate decision.

## Target architecture gates (staging, Swiss nodes)

The staging target is the own-edge dual-stack pair on Swiss
(Infomaniak Geneva) nodes. Before any staging run of this suite
counts as evidence there:

- every image is digest-pinned (the two chaos images already are),
  mirrored into the operator registry, and admitted only with a
  verified Cosign signature plus an SBOM attestation — a hard CI
  gate, not a warning; unsigned or unmirrored digests refuse;
- `tofu validate` plus provider-schema and lint checks
  (`tflint`, checkov fail-closed, as in `.github/workflows/infra.yml`)
  pass as a pre-apply gate; no apply runs on a plan that skipped
  them;
- chaos scenarios then run against staging itself (Patroni fencing,
  Shamir unseal, validating resolver), which is the acceptance
  evidence CI containers cannot provide.

## Running locally

Needs docker (first two) and openssl + python3 (third):

```sh
bash infra/chaos/run-pg-kill.sh
bash infra/chaos/run-openbao-isolation.sh
python3 infra/chaos/dnssec_fault.py
```

Each script prints `ok …` lines per assertion and a final
`CHAOS_*_PASS` line; any violated contract exits non-zero with the
container logs on stderr.
