# ROUT / Delplanche — WP5 Infomaniak + vendor-exit blueprint

48h master run, WP5 only. **Blueprint + local proof only**: production
gen59 frozen on Infomaniak v9; 0 deploys/merges/tokens/revokes/paid
provisioning/DNS/live mutations. Existing `rout-staging` (PCP-7C2W7G3)
is a read-only reference and is never managed here.

## Layout

- `iac/` — OpenTofu-style modules for 8 OpenStack projects (1 existing
  read-only + 7 new), `projects.yaml` inventory, Keystone RBAC matrix
  (`iac/rbac/`), Neutron/SG/SSRF design (`iac/network/`), and per-role
  cloud-init / nftables / Caddy templates (`iac/templates/`).
- `dns/` — DNS-as-code zone blueprints (rout.be incl. id/app/dev/docs +
  send.rout.be, routmail.eu profile A defensive / B active, routpost.eu,
  rout.dlp.li, dlp.li target) + `profiles.yaml` expectations.
- `vendor-exit/` — Vercel #326, Neon #325, ImprovMX incl. dlp.li,
  Brevo Phase 2B, zero-downtime order/gates/rollback, `gates.yaml`.
- `ops/day1-infomaniak-checklist.md` — owner click checklist for creating
  the 7 empty projects (no credentials).
- `tools/` — template generator + own validators (DNS/IaC/RBAC/SG/SSRF/
  nft/cloud-init/Caddy). `named-checkzone` and kernel nft are unavailable
  in this environment; see REPORT.md BLOCKED lines for exact errors.
- `fixture/site/` — static apex fixture for the local E2E simulation.
- `tests/run_all.py` — full suite: validators, negative spoofing
  mutations, deterministic bundle build ×2, corrupt-bundle rollback,
  local HTTP header/cookie/external-resource probe, netns isolation.
- `REPORT.md` — generated exact counts PASS/FAIL/BLOCKED.
- `evidence/` — generated test evidence (JSON + bundle hashes).

## Run

```sh
python3 tests/run_all.py
```

Regenerates `REPORT.md` and `evidence/results.json`. Exit code 0 only if
FAIL count is 0 (BLOCKED items are environment limits, listed explicitly).
