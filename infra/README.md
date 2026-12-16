# ROUT infrastructure: OpenTofu, edge and admin isolation (Phase 5)

Exit-ready infrastructure as code for the move off Vercel/Neon to
Infomaniak Public Cloud (Geneva). **Nothing here is applied.** Live
DNS, Vercel, Neon and Infomaniak are untouched by this directory;
ticket `INK-WZY-83648-794` (ports/LB/subnet quota, Octavia dual-stack
and UDP, RPKI ROA evidence, private S3 endpoint) is pending, and the
required OpenTofu variables make an apply without its answers
impossible rather than merely discouraged.

Positioning, factually: European and Swiss infrastructure (GDPR
adequacy, nLPD), no half-truths. Scaleway/Brevo move in Phase 6/6A;
the mail-unification name set is already machine-checked here.

## Layout

- `opentofu/modules/network` — three networks (edge dual-stack,
  app/data router-less), one default-deny security group per role
  (edge/data/witness/admin), IPv6 parity incl. ICMPv6 PMTUD/NDP.
- `opentofu/modules/compute` — HA pairs across zones: edge, data,
  dedicated admin pair (app-net only), etcd witness in a third zone,
  DB volumes, fixed IPs.
- `opentofu/modules/edge` — native dual-stack public edge, two fully
  modelled shapes: paired Octavia load balancers (the provider has
  no `additional_vips`, verified against the 3.5.1 schema) or
  own-edge floating IPv4+IPv6 per node. No IPv4-only mode exists.
- `opentofu/modules/storage` — pgBackRest bucket on Ceph S3 with
  Object Lock COMPLIANCE 30 days and public-access block.
- `opentofu/environments/staging` — composition, required Q7
  variables, mock-provider plan tests. Production is a clean
  re-apply of the same modules, never a split stack.
- `edge/Caddyfile` — HA Caddy edge; `rout.dlp.li` requires an mTLS
  client certificate from the dedicated admin client CA plus an
  allowlisted subject, on top of mandatory passkeys.
- `host/` — cloud-init template, default-deny nftables per role
  (ingress, egress and forward), node hardening, read-only
  dm-verity root build/verify tooling.
- `host/kernel-sandbox/` — per-service kernel profiles: eBPF LSM
  deny flags, Landlock launcher, systemd seccomp/socket/FS
  drop-ins, all cross-checked against `policy.json`; the Wasmtime
  parser sandbox lives in `tools/parser-sandbox/`.
- `pki/` — separate service mTLS CA and admin client CA tooling
  (offline roots, short-lived leaves, CRL revocation rehearsal).
- `scripts/verify-dns-cutover.py` — automated A+AAAA parity, TTL,
  CAA pinning, HTTPS hint and DS/TLSA verification (fail-closed).
- `scripts/verify-secret-rotation.py` + `secrets/` — all 28
  old-admin names, KEK-class handling, Brevo -> Infomaniak mail
  unification (Phase 6A), names only, values never printed.
- `scripts/policy-check.py`, `tests/` — static invariants and unit
  tests that run in CI without cloud contact.
- `exit-f/` — Exit F target shape and the dc4-a decision matrix:
  every provider-dependent value is a required OpenTofu variable,
  nothing is guessed. `opentofu/environments/exit-f/` composes the
  11-node topology (edge pair, 3 data, 3 vault, admin pair, mail)
  from the same modules as staging.
- `supply-chain/` — exact linux/amd64 image/binary digest pins for
  the Swiss nodes (no floating tags, no multi-arch index), the
  mirrored-registry + Cosign verify + CycloneDX SBOM hard gate, and
  `scripts/pre-apply-gate.sh`: the mandatory fail-closed
  `tofu validate` + provider-schema + tflint/checkov gate that CI and
  operators run before any apply.

## Binding rules encoded here

1. Native IPv4+IPv6 parity from staging acceptance; no IPv4-only
   fallback, no AAAA before parity proof, RPKI ROA parity evidence
   is part of the Q7 gate. A health failure removes a node's
   A+AAAA pair together.
2. Default-deny ingress and egress at the security group and at
   host nftables. Public SSH does not exist; management is
   WireGuard with hardware-bound keys, console is break-glass.
3. Data, witness and admin nodes have no internet route by
   construction (router-less networks). WAL egress is the
   allowlisted proxy (`s3.gva2.infomaniak.cloud:443` only) or a
   proven private S3 endpoint.
4. Admin is never weaker or behind public: dedicated node pair,
   own DB role identity (`rout_admin` mTLS client certificate),
   own secret file, mTLS gate on top of passkeys, same signed
   release set (anti-drift deploy gate lives with the release
   pipeline; this directory provides the network/TLS half).
5. Internal mTLS everywhere it is feasible: `verify-full` database
   TLS with client-certificate CN = role, etcd/Valkey/Patroni
   leaves from the service CA, server/client EKU separation.
6. Read-only dm-verity root per node; updates are image
   replacements, writable state only on explicit mounts/tmpfs.
7. PostgreSQL HA is strict synchronous (gate G9, resolved
   2026-12-14): `synchronous_mode_strict`, `remote_apply`, 3-voter
   etcd quorum, watchdog-required fencing, failsafe off. Committed
   identity/session/audit data is never lost on failover; replica
   or quorum loss blocks writes instead of degrading to async.
   OpenTofu variable validations accept exactly the strict values,
   and policy-check cross-verifies Patroni, OpenTofu, cloud-init
   and the CI probes encode the same policy.
8. Secrets rotate at migration, never copy: the 28-name manifest
   plus fresh-admin continuity copies, KEK-class via split-custody
   re-wrap ceremony, Brevo names deleted and key revoked in 6A.

## Quota honesty

Resource level 1 gives 20 ports and 10 instances. The staging
topology budgets 11 instance ports + 2 router interfaces + 1
gateway + 3 DHCP = 17 before load balancer VIP/amphora ports
(octavia shape). The Exit F topology needs 11 instances, above the
Level 1 instance quota; Level 2 (100 ports, 50 subnets, broader
compute) was requested 2026-12-15 and is unconfirmed, as is the
written credit confirmation. Apply stays blocked on both even
though the code validates. Flavor names are the verified families;
exact full names confirm at plan.

## Validation (CI, no cloud contact)

The pre-apply gate script, exactly as operators must run it:
supply-chain pins, `tofu fmt -check`, `tofu init -backend=false`,
`tofu validate` (machine verdict), provider-schema presence,
`tofu test` (mock providers), `tflint`, `checkov` (fail-closed,
justified skips inline), policy check and Python unit tests — a
missing tool fails the gate instead of skipping its checks. Plus PKI
issuance and negative verification, Caddy adapt with a test admin CA,
nftables syntax check, shell syntax checks. No `tofu plan` against a
real account and no `tofu apply` run in CI; apply additionally needs
the mirrored-registry/Cosign/SBOM gate and explicit akkoord.
