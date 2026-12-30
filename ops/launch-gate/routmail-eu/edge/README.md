# ROUT / Delplanche — Block 1B edge Tier-SS + 1-click controller

Declarative only. Production gen59 frozen; 0 live/cloud/DNS mutations,
0 merges, PQ-day PRs untouched. Nothing in this tree has been applied.
Base reference: `rout-48h-20261229/wp5-infomaniak-vendor/` (8-project
blueprint; this block narrows to the `rout-prod-edge` project only and
hardens it to launch-gate depth).

## Layout

- `tofu/` — OpenTofu for `rout-prod-edge`: `edge_node_count` 1|2,
  dynamic data lookups by name/shape (0 hardcoded UUIDs),
  `apply_enabled=false` fail-closed (every resource and data source is
  count-gated; a launch guard precondition binds apply to an explicit
  bundle SHA-256 confirmation).
- `cloud-init/edge.yaml.tftpl` — stateless node: RAM tmpfs for all
  writable state, 0 swap, KSPP sysctl set, zero-SSH, journald volatile,
  sandboxed systemd units. nftables + Caddyfile are injected by
  `templatefile` from their single-source files (no drift copies).
- `nftables/edge.nft` — dual-stack default-drop, ICMPv6 133–136 (ND)
  + PMTUD (PTB / frag-needed) explicitly allowed, metadata/SSRF egress
  denied, only 80/443 tcp + 443 udp inbound.
- `caddy/Caddyfile` — TLS 1.3 only, X25519MLKEM768 first, 0-RTT off,
  `Server` stripped, 0 IP logs (access log discarded), CORP split
  (same-origin HTML, cross-origin og/bimi/favicon/well-known), HSTS on
  the www→apex 308, ACME staging-first.
- `dns/` — Profile A zone for routmail.eu (apex+www+u Null MX / SPF /
  DMARC / empty wildcard DKIM, 2-phase CAA, dual-CA, DANE TLSA toggle).
- `rust/` — Landlock + seccomp sandbox library and the `rout-fetch` /
  `rout-activate` binaries. `rout-activate` is zero-dependency and
  links no TLS; `rout-fetch` (feature `https`) is a strict rustls
  TLS 1.3-only client (pinned CA/host, SSRF-guarded, zero redirects,
  byte caps) with ROUTMF03 Ed25519 + anti-freeze verification in pure
  safe Rust. Negative tests really attempt forbidden operations in a
  re-exec'd child; `tests/e2e_https.py` proves the full
  fetch -> verify -> activate -> serve path against a local TLS 1.3
  mock Swift server with musl-static binaries.
- `tuf/` — ROUTMF03 manifest spec + anti-freeze `max_age` verifier
  (pure-stdlib Python, real Ed25519 verification) + negative tests.
- `uki/` — dm-verity + UKI recipe (dry-run script; image build is an
  apply-gate step, never run here).
- `controller/` — `launch-routmail.sh` (dry-run default, explicit SHA
  confirmation, sentinel + rollback), `preflight-openstack.sh`
  (read-only), `sentinel.sh` (post-launch header/DNS assertions).
- `ci/` — CI workflow YAML (tofu validate, named-checkzone, gitleaks,
  cargo test, python validators, Playwright header spec).
- `cost/COST-ESTIMATE.md` — planning estimate; exact pricing BLOCKED
  (source unknown, no live quote taken).
- `tests/run_all.py` — local validators + negative mutations; writes
  `REPORT.md` with honest PASS/FAIL/BLOCKED counts.

## Run local validation

```sh
python3 tests/run_all.py
```

## Launch (future, owner GO per step — not run in this block)

```sh
controller/preflight-openstack.sh --offline
controller/launch-routmail.sh --mode pre-fase0-static \
    --bundle-sha256 <64-hex>            # dry-run by default
controller/launch-routmail.sh --mode pre-fase0-static \
    --bundle-sha256 <64-hex> --execute  # prompts for typed SHA confirm
```

`--mode hardware-signed` additionally requires a detached signature
over the bundle manifest verified before any apply; if no verifier is
available the controller fails closed (BLOCKED, never PASS).
