# Golf 2+3 rehearsal runbook (plan-only; execution = approved chain + akkoord)

## CI rehearsal (every PR touching infra/rehearsal/**, EUR0, fail-closed)
`.github/workflows/rehearsal.yml` runs, with digest-pinned images from
`images.lock.json` and throwaway fixtures from `gen_fixtures.py`:
unit/invariant/pin-drift tests; Envoy + Caddy `validate` and a live
TLS 1.3 / admin-mTLS / header-strip / zero-IP-log probe (`edge_probe.py`);
OpenBao production-mode rehearsal (`openbao_rehearsal.py`: raft, mTLS
listener, Shamir 5/3 (host swap off/encrypted; OpenBao dropped mlock), seal/unseal, restart persistence, 900s
policy token); cutover-guard 1-bit tamper abort; short soak (harness
proof only). Any failure is red -- there is no GAP-swallowing fallback.
Not proven in CI (staging, below): PQ wire negotiation, HTTP/3 data
plane, 24-48h soak, production PKI, dynamic DB creds with prod roles
(#122 proves the mechanism against real PG18), eBPF/Landlock load.

## single_sovereign e2e rehearsal (staging, EUR0 until Level 2 + dc4-a answers)
1. Boot 1 hardened node (4-8GB), apply exit-f host hardening, load eBPF LSM
   (record `bpftool prog list` output; GAP until staging kernel).
2. Deploy rout + rout-admin as separate systemd units/sockets/users
   (rout-app.service / rout-admin.service); verify cross-access denied
   (`sudo -u rout-app cat /run/rout-admin/app.sock` must fail).
3. Envoy (envoy-single-sovereign.yaml) AND Caddy parity: PQ group
   X25519MLKEM768 negotiated (openssl s_client -groups X25519MLKEM768),
   HTTP/3 via curl --http3, admin mTLS without cert = handshake failure,
   WASM bundle loads in both apps (browser console 0 errors),
   Privacy Pass header stripped (Private-Token never reaches upstream),
   access logs contain zero IPs (soak.py --log scan).
4. Rollback drill: flip RDS green weight 0 / DNS back, measure <1000ms
   decide+render (release_engine) and full DNS rollback time; record.

## Soak 24-48h (staging)
`soak.py --url https://staging.rout.be/ --duration 86400 --pid <envoy> --log access.log --ticket-url ...`
GO requires: error<0.1%, p99<budget, RSS slope<10MB/h, fd slope~0,
zero-IP hits=0, ticket replay rejected. Short runs prove harness only.

## Neon -> sovereign PG cutover (0334)
Preflight/drain/Merkle per #122; cutover_guard.py on exported row hashes:
any drift (even 1 bit) = ABORT, rollback R1, Neon stays writer.
OpenBao: raft + mTLS + swap-off host + Shamir 3-of-5 + dynamic 900s creds (#122 CI
already proved non-dev raft; staging repeats with production PKI).
DR: blank-node restore from backup+WAL, measure RPO/RTO via
cutover_guard.rpo_rto; budgets RPO<=60s RTO<=3600s or NO-GO.
Wipe: crypto-shred keys first, then provider deletion, then verify
absence; file overwrite alone is NOT proof on SSD/CoW (see wipe_file GAP).

## Vercel exit
rollback.py decide(evidence): missing gate = ROLLBACK steps.
Decommission only T+7d stable + separate akkoord per step; --execute refused.
