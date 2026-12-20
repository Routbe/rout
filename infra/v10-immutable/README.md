# ROUT v10 immutable nodes (Track H, draft)

Status: **draft / CI only**. Written during the F0 freeze. Nothing
here touches live infrastructure, `infra/single-sovereign/`, DNS, or
production. No merge, provisioning, signing-key creation, or staging
VM is authorised by this directory; each is a separate akkoord.

## Decisions baked in (Jona, 2026-12-20)

1. **Separate VMs, sequence admin → id → public.** Each role gets its
   own VM, kernel and TPM-sealed credential bundle. Admin moves
   first (smallest surface, biggest blast-radius win), then rout-id
   with the identity DB domain, public last. DB domains
   (identity/public/audit), egress-proxy and mail-worker are their
   own nodes too (`topology.json`).
2. **SEV-SNP is a Fase 3 trigger, not a claim.** AMD SEV/SEV-SNP is
   not supported on Infomaniak (capability audit 2026-12-19).
   Separate VMs + vTPM sealing is the honest ceiling until a
   provider/hardware decision with its own akkoord. No
   confidential-computing language anywhere until then.
3. **nft destination egress is primary; the proxy is second.**
   Per-node nftables decides who may open connections to whom.
   Only the egress-proxy node may reach the internet (TCP/443), and
   only for exact allowlisted destinations per client identity.
   The proxy never terminates upstream TLS.

## What is here

| Path | What |
|---|---|
| `topology.json` | Single source: node addresses, flows, sequence. Validator cross-checks everything else against it. |
| `mkosi/{admin,id,public}/` | mkosi (Debian trixie syntax) UKI + dm-verity signed root + Secure Boot + signed PCR 11 (`SignExpectedPcr=yes`), repart layout ESP/root/root-verity/root-verity-sig/var(TPM2-encrypted). No SSH, no autologin, no root password, no curl/wget/sudo. |
| `nft/*.nft` | Per-node default-drop rulesets. DB nodes: **zero new outbound** (output accepts only loopback/established/ICMPv6-ND). rout-id: zero internet egress and zero internet ingress. |
| `egress-proxy/` | Stdlib CONNECT allowlist proxy: exact host:443 per mTLS client CN, resolve-once + all-answers-global + connect-to-pinned-IP (DNS-rebinding defence), no TLS termination, hardened systemd unit. |
| `admin-edge/` | WireGuard (only admin ingress, /32-pinned peers) + Caddy mTLS `require_and_verify` for YubiKey-PIV client certs + `PIV-RUNBOOK.md`. |
| `staging/` | `verify-node.sh` read-only probe (Secure Boot/SetupMode/vTPM/PCR7+11/verity root/no-sshd, JSON verdict) + `PCR-RESEAL-RECOVERY.md`. |
| `pitr/` | Three-domain PITR restore drill (real PostgreSQL WAL archiving in CI) + alignment/pull-backup design. |
| `ci/` | `validate.py` invariants + `test_v10.py` (real sockets/TLS, rebinding negatives, validator mutants, verify-node fixtures). |

## Egress model, precisely

- **DB nodes** initiate nothing. Backups are *pulled* inbound by the
  backup node (base backup + WAL via replication protocol); WAL
  push archiving from a DB node is forbidden by construction
  because it would be an outbound connection. See `pitr/README.md`.
- **rout-id** initiates only to db-identity, db-audit (append-only
  relay) and mail-worker, all internal IP literals. No DNS, no
  proxy, no NTP egress (host RTC + drift alarm is a staging check).
  Mail leaves via mail-worker → egress-proxy → Brevo, so the Brevo
  key never lives on id and id never touches the internet.
- **public** initiates only to id (443 SNI passthrough + 8443 mTLS
  API), db-public and the egress proxy. It has no route to
  db-identity, db-audit or admin: a public RCE cannot even SYN them.
- **OIDC TLS terminates on id.** Public passes SNI through without
  terminating; otherwise public would see auth plaintext.
- **egress-proxy** is the sole internet-egress node. Compromise
  yields TCP/443 egress and nothing else: no secrets, no DB route,
  inbound only from enumerated clients. It is a SPOF for external
  calls by design; internal flows do not depend on it, and nft
  stays fail-closed if it dies.

## Honest limits / not proven here

- **No image has been built or booted.** mkosi configs are
  validated as contracts (invariants + drift mutants). Building
  needs offline signing keys (Jona-only custody; intended form is
  pkcs11-provider key sources, `SecureBootKeySource=provider:pkcs11`
  etc., replacing the `/run/rout-signing/` file paths) and booting
  needs a staging VM. `staging/verify-node.sh` is the gate script;
  its fixture tests prove the script, not Infomaniak.
- **vTPM / Secure Boot / anti-affinity on Infomaniak are
  support-reported, unproven** until `verify-node.sh` passes on a
  staging VM, including the negative: corrupt one verity block in
  a throwaway image copy and confirm boot failure, and confirm a
  UKI signed by the wrong key is refused by firmware.
- **PIV non-exportability is not simulated.** CI proves the
  mTLS/policy half with software keys. YubiKey enrollment, PIN/touch
  policy and revocation are `admin-edge/PIV-RUNBOOK.md` staging work.
- **Proxy SNI blindness:** a client can present a different SNI to
  an allowlisted IP. The client's upstream certificate validation
  binds identity; the proxy binds destination IP + authority. This
  is inherent to non-terminating proxies and is accepted, not hidden.
- **PITR drill** proves mechanism + alignment on synthetic data in
  one container. Backup custody, encryption, object storage and
  pull transport are staging gates (`pitr/README.md`).
- **Cost/HA not sized here.** 8 nodes × HA is not single_sovereign
  pricing; every continuous node stays ≤8GB RAM. Idle-node policy
  (ADR-13 lesson) applies before any provisioning akkoord.
- Kernel cmdline/repart details (`Encrypt=tpm2` on /var, erofs root
  size, module signing) need one real build+boot iteration on
  staging; expect adjustments there, gated by the same validator.

## Activation gates (in order, each separate akkoord)

1. F0 ends; merge train for earlier drafts lands first.
2. Signing-key ceremony (offline, Jona): Secure Boot, verity and
   PCR keys are three separate keys; PCR key signs expected PCR 11
   per UKI. Break-glass recovery material per
   `staging/PCR-RESEAL-RECOVERY.md`.
3. Staging VM (admin role first): build image, boot, run
   `verify-node.sh`, run the two negatives above, reseal drill.
4. Admin node in production behind WireGuard+PIV mTLS; id node +
   db-identity/db-audit; public last. Each step its own generation
   and rollback, never bundled with auth/migration changes.
