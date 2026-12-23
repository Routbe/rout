# G0 single-sovereign bundle

Decision bundle for Jona's GO proposal. **€0, no live mutation, no merge
without separate akkoord.**

## Chosen shape
- dc4-a Level 1 is enough; do not wait for Level 2.
- `a4-ram8-disk50-perf1`, Debian 13 trixie, `ext-net1` dual-stack,
  private MTU 1500, floating network MTU 8950, `CEPH_1_perf1`.
- Start directly as Vercel-exit on **Neon schema 0334**. Local PostgreSQL
  and OpenBao are optional compose profiles, never `depends_on`, and no
  manual Shamir unseal exists in the boot path.
- One edge only: Caddy, host-network, binding 80/443 dual-stack itself
  (`cap_drop: [ALL]` + `NET_BIND_SERVICE`, cert state in the `/data`
  volume). No docker-proxy publish, no `rout-v6-*` socket-proxyd shim;
  rout-pull disables/removes those legacy units before rout-single
  starts. Envoy is not run beside it. Stalwart and omni-worker are out
  of the first soak; mail stays with Infomaniak.
- `rout` and `rout-admin` are separate build modes/images/users/env
  files, published on loopback only (`127.0.0.1:3000` / `127.0.0.1:3001`)
  and sharing no Docker network. Caddy overwrites `X-Real-IP` with the
  socket peer and deletes `X-Forwarded-For`; the app trusts that header
  only from loopback or the pinned bridge gateway in
  `ROUT_TRUSTED_PEERS`. That gateway entry is load-bearing: a
  `127.0.0.1` publish is DNAT (daemon `userland-proxy=false`), so
  inside the container Caddy's connection arrives masqueraded from the
  bridge gateway, not from `127.0.0.1` — loopback-only trust would
  strip `X-Real-IP` and collapse all clients into one `unknown`
  bucket. Compose pins each app network's IPAM subnet+gateway
  (`172.31.240.1` rout, `172.31.241.1` admin) so that peer is a known
  constant, and only loopback/private entries are accepted. Spoofed
  forwarding headers therefore cannot mint rate-limit buckets and
  IPv4/IPv6 clients get real, separate buckets.
  nftables input counters per family+port prove whether external IPv6
  packets arrive.
- Blue/green standby: `ROUT_STANDBY=true` (compose interpolation from
  the node env file) makes every cron endpoint a hard 404, so a standby
  node beside live never double-runs scheduled work against the shared
  database. `Caddyfile.internal` (internal CA, identical sites/proxy)
  proves the standby before DNS/ACME can point at it; CI Boot e2e runs
  exactly that shape.
  KEK governance: vault/evidence/PSP/subject/cron material only in rout;
  admin startup policy refuses it if present.
- Witness/attestation gate decision for G0: **explicitly deferred, not a
  startup dependency**. With zero deployed witnesses, enforcing quorum
  would make reboot fail by design. Bundle integrity for G0 is digest pins
  + signed manifest + cosign verify in `scripts/install.sh`; witness
  enforcement returns only with real external witnesses.
- Swap off (`swapoff`, masked swap target, `MemorySwapMax=0`,
  compose `memswap_limit` equals `mem_limit`).
- Cron: all 16 `/api/public/cron/*` jobs run from generated systemd
  timers in this bundle (`scripts/cron-schedule.ts` is the source;
  `scripts/generate-cron-systemd.ts` renders timers, `rout-cron@.service`
  and `cron-schedule.json`, byte-checked in CI). The host-side runner
  (`scripts/rout-cron.py`, uid 10004, `IPAddressAllow=localhost`) gets
  exactly `CRON_SECRET` + `CLEANUP_ORIGIN` in root-owned
  `/run/rout-cron/runtime.env` — never the full app env, no docker
  socket. `rout-pull.py`/`install.sh` enable the timers only on the
  active node (standby: disabled + `/etc/rout/cron-standby` marker
  skip; the app also hard-404s cron on standby), prune stale cron
  units on bundle swap/rollback, and write the heartbeat baseline on
  first enable/promotion. A job failure fires `rout-alert@` via
  `OnFailure`; `rout-cron-heartbeat.timer` (1 min) alarms when a job
  has not succeeded for >2x its cadence, catching disabled/dead
  timers OnFailure cannot see. Audit-checkpoint storage needs
  db/0336 (SECURITY DEFINER, not yet applied) applied
  before this code deploys.
- RAM sampler: 10s JSONL with MemAvailable, PSI, cgroup
  `memory.peak/events`, PSS by process; alert check every minute for
  OOM/RAM/disk, systemd `OnFailure` webhook/logger route.

## Boot/reboot contract
`rout-single.service` is enabled at boot and runs compose `--wait` for
rout, rout-admin and Caddy. CI proves first boot and a second boot after
`compose down` (reboot simulation) with the same volumes/env: health
schema 0334, passkey authenticate-options, WASM asset execution check,
admin isolation negatives, zero-IP log scan, and no PG/OpenBao profile
running. Production reboot proof still happens in the 24-48h soak.

## Secrets: age/SOPS into tmpfs, reboot-safe
Ciphertext (`rout.env.sops`, `rout-admin.env.sops`) and the age identity
(`age.key`, root-only `0600`) live in `/etc/rout/secrets`. They are
delivered out of band, never via Git, chat, cloud-init or OpenStack
metadata. `rout-secrets.service` runs before `rout-single.service` on
every boot: it decrypts both files with SOPS, validates required keys
and the admin KEK/cron ban, and only then atomically installs
`/run/rout-app/runtime.env` and `/run/rout-admin/runtime.env` on tmpfs,
mode `0600`, owned by `10001`/`10002`. Any failure removes both runtime
files and blocks the app (fail closed, no stale plaintext, no manual
unseal). CI proves this with real pinned age/SOPS binaries: boot,
tmpfs-wipe reboot, wrong identity, tampered ciphertext, forbidden
admin KEK, missing/placeholder values, wide identity mode, symlink
ciphertext and non-tmpfs runtime all behave as specified
(`ci/test-secrets.sh`). Honest limit: the age identity on the root disk
means a full disk snapshot plus ciphertext can decrypt; this unit is
reboot automation and tmpfs hygiene, not a hardware root of trust.
TPM/systemd-credential sealing is a later hardening gate.

## Secrets custody export (blind, dual-recipient)

`rout-custody-export.timer` (weekly, `Persistent`, plus 20 min after
boot) runs `scripts/rout-custody-export.py` as root. It reads the
three tmpfs runtime envs in memory only, merges them under
`ROUT_`/`ADMIN_`/`CRON_` key prefixes (exact key names preserved
after the prefix), and pipes plaintext via stdin — never argv, file
or log — to `/usr/bin/age` for exactly two recipients pinned as
constants in the script (not configurable): the node's own age
recipient and the operator's offline SSH ed25519 key (fingerprint
checked at runtime; ciphertext must carry exactly the X25519 +
ssh-ed25519 stanzas or nothing is written). Ciphertext lands
atomically at `/var/lib/rout/custody/rout-all-secrets-custody.env.age`
(0600, dir 0700 via `StateDirectory`). Only key counts per section,
ciphertext sha256/size and base64 chunks of the ciphertext between
`ROUT_CUSTODY_BEGIN`/`ROUT_CUSTODY_END` markers reach journal+console,
so custody can be retrieved blind from the console log without SSH;
off-node recovery is `age -d -i <operator ssh private key>`. Any
failure (missing/symlink/wide-mode runtime env, recipient drift, age
failure) is fail-closed: no markers, previous export untouched.
Installed with the bundle like every unit; `rout-pull` `activate()`
and `install.sh` enable the timer, and `activate()` also starts the
service once per generation after a successful restart (the timer
alone never fires on deploy: `OnBootSec` is boot-relative and
`Persistent` only catches a missed weekly slot). That trigger is
guarded and log-only — a failed export never fails the generation.
CI proves it with the real pinned
age binary and a throwaway SSH key: decrypt with each identity
alone, stdin-not-argv shim, production-recipient stanza proof, and
missing-env/symlink/wide-mode/recipient-count negatives
(`ci/test-custody.py`).

## GO proposal
GO means: separately approve exact tofu plan/apply for one 8 GB staging
node on credits, deliver the SOPS ciphertext + age identity out of
band, point staging DNS only, run 24-48h soak. Live DNS, Neon drain,
Stalwart and witness enforcement are later separate gates.
