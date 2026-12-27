#!/usr/bin/env python3
"""Static invariants for the Pad A dc4-a blueprint, fail-closed.

These are the checks a reviewer would otherwise do by eye across
the OpenTofu environment, host nftables, PostgreSQL/PgBouncer
config, cloud-init, systemd units and runbooks: private-only DB
node with 0 public 5432/6432, LUKS2 data volume starting on
CEPH_1_perf1, perf2 gated on ticket INK-WZY-83648-794, encrypted
PITR backups, parallel migration beside Neon, no secret-shaped
values. No network, no cloud contact, no credentials.

Run directly or via infra/tests/test_postgres_eu_blueprint.py,
whose mutation tests prove this checker actually bites.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
ENV = "infra/opentofu/environments/postgres-eu"
PKG = "infra/postgres-eu"


def check(root: Path = ROOT) -> list[str]:
    failures: list[str] = []

    def need(condition: bool, message: str) -> None:
        if not condition:
            failures.append(message)

    def text(rel: str) -> str:
        path = root / rel
        return path.read_text(encoding="utf-8") if path.exists() else ""

    main_tf = text(f"{ENV}/main.tf")
    vars_tf = text(f"{ENV}/variables.tf")
    tests_hcl = text(f"{ENV}/tests/postgres_eu.tftest.hcl")
    blueprint = text("docs/POSTGRES-EU-DC4A-BLUEPRINT.md")
    nft = text(f"{PKG}/network/db.nft")
    pg_conf = text(f"{PKG}/postgres/postgresql.conf.example")
    pg_hba = text(f"{PKG}/postgres/pg_hba.conf.example")
    pg_ident = text(f"{PKG}/postgres/pg_ident.conf.example")
    pgbouncer = text(f"{PKG}/pgbouncer/pgbouncer.ini.example")
    cloud_init = text(f"{PKG}/cloud-init/db-node.yaml.tftpl")
    pgbackrest = text(f"{PKG}/pgbackrest/pgbackrest.conf.example")
    perf_runbook = text(f"{PKG}/runbooks/PERF1-TO-PERF2.md")
    luks_runbook = text(f"{PKG}/runbooks/LUKS-UNLOCK.md")
    cutover_runbook = text(f"{PKG}/runbooks/CUTOVER.md")
    drill_runbook = text(f"{PKG}/runbooks/RESTORE-DRILL.md")

    for name, content in [
        ("main.tf", main_tf), ("variables.tf", vars_tf),
        ("blueprint doc", blueprint), ("db.nft", nft),
        ("postgresql.conf", pg_conf), ("pg_hba.conf", pg_hba),
        ("pgbouncer.ini", pgbouncer), ("cloud-init", cloud_init),
        ("perf runbook", perf_runbook), ("luks runbook", luks_runbook),
    ]:
        need(bool(content), f"missing blueprint file content: {name}")

    # --- Topology: one private-only node, 0 public database surface.
    need(main_tf.count('resource "openstack_compute_instance_v2"') == 1,
         "postgres-eu must plan exactly 1 DB instance")
    need('resource "openstack_networking_floatingip_v2"' not in main_tf,
         "postgres-eu must not create a floating IP")
    need("delete_default_rules = true" in main_tf,
         "DB security group must delete default rules")
    need(main_tf.count('remote_ip_prefix  = "${local.app_private_ip}/32"') >= 2,
         "ingress 6432/5432 must be scoped to the app private /32")
    need(not re.search(r'direction\s*=\s*"ingress"[^}]*0\.0\.0\.0/0',
                       main_tf, re.S)
         and not re.search(r'0\.0\.0\.0/0"[^}]*direction\s*=\s*"ingress"',
                           main_tf, re.S),
         "no ingress rule may use 0.0.0.0/0 (0 public 5432/6432)")
    need("port_range_min    = 22" not in main_tf
         and "port_range_min = 22" not in main_tf,
         "no SSH security-group rule may exist")
    need('"10.10.4.0/24"' in main_tf and '"10.10.4.21"' in main_tf
         and '"10.10.4.11"' in main_tf,
         "private addressing must stay the pinned 10.10.4.0/24 plan")
    need('check "private_only_topology"' in main_tf
         and 'check "max_ram_per_node_8gb"' in main_tf,
         "topology and 8 GiB checks must stay in main.tf")

    # --- Volume: perf1 start, perf2 gated on the ticket.
    need('default     = "CEPH_1_perf1"' in vars_tf,
         "data volume must start on CEPH_1_perf1 by default")
    need('contains(["CEPH_1_perf1", "CEPH_1_perf2"], var.data_volume_type)'
         in vars_tf,
         "only CEPH_1_perf1 and CEPH_1_perf2 may be valid volume types")
    need("perf2_activation_ref" in vars_tf
         and "INK-WZY-83648-794" in vars_tf
         and "precondition" in main_tf,
         "perf2 must stay gated on ticket INK-WZY-83648-794 activation")
    need("contains([4, 8], var.ram_gb)" in vars_tf
         and 'variable "go_evidence_ref"' in vars_tf,
         "RAM must stay an explicit 4-or-8 decision behind a GO reference")
    need("private_only_db_node_on_perf1" in tests_hcl
         and "perf2_without_ticket_activation_is_refused" in tests_hcl,
         "mock-plan tests must cover perf1 topology and perf2 refusal")

    # --- Host nftables mirrors the security group independently.
    for chain in ("input", "forward", "output"):
        need(bool(re.search(rf"chain {chain} \{{[^}}]*policy drop",
                            nft, re.S)),
             f"db.nft {chain} chain is not default-drop")
    need("ip saddr 10.10.4.11 tcp dport 6432 accept" in nft
         and "ip saddr 10.10.4.11 tcp dport 5432 accept" in nft,
         "db.nft must scope 6432/5432 to the app private address")
    need(not re.search(r"tcp dport 22 accept", nft),
         "db.nft must not accept SSH")
    need("udp sport 67 udp dport 68 accept" in nft,
         "db.nft must allow DHCP renewal or the lease dies")

    # --- PostgreSQL: private listen, TLS 1.3, WAL archiving, fsync.
    need("listen_addresses = '10.10.4.21,localhost'" in pg_conf,
         "PostgreSQL must listen on the private address + loopback only")
    need("ssl = on" in pg_conf
         and "ssl_min_protocol_version = 'TLSv1.3'" in pg_conf,
         "PostgreSQL TLS must be on with TLSv1.3 minimum")
    need("archive_command = 'pgbackrest --stanza=rout archive-push %p'"
         in pg_conf and "archive_timeout = 60s" in pg_conf,
         "WAL archiving to pgBackRest with 60s timeout is the RPO contract")
    need(re.search(r"^fsync = on$", pg_conf, re.M) is not None
         and re.search(r"^full_page_writes = on$", pg_conf, re.M) is not None,
         "fsync and full_page_writes must stay on")

    # --- pg_hba: cert-only network login, explicit reject default.
    hba_lines = [line for line in pg_hba.splitlines()
                 if line.strip() and not line.strip().startswith("#")]
    need(all("trust" not in line and "md5" not in line
             and "scram-sha-256" not in line and " password" not in line
             for line in hba_lines),
         "pg_hba must not contain trust/password network login")
    need(all(line.startswith("hostssl") or line.endswith("reject")
             or line.startswith("local") for line in hba_lines),
         "pg_hba plain host lines may only reject")
    need(pg_hba.count("cert clientcert=verify-full") >= 6
         and "10.10.4.11/32" in pg_hba
         and "0.0.0.0/0       reject" in pg_hba,
         "pg_hba must be mTLS verify-full from the app /32 with explicit reject")
    need("pgbouncer   rout_pgbouncer    rout_runtime_app" in pg_ident
         and "rout_admin" not in pg_ident.split("MAPNAME")[-1],
         "pg_ident may map only the PgBouncer identity to runtime roles")

    # --- PgBouncer: transaction pooling, mTLS both sides.
    need("pool_mode = transaction" in pgbouncer
         and "auth_type = cert" in pgbouncer
         and "listen_addr = 10.10.4.21" in pgbouncer
         and "client_tls_sslmode = verify-full" in pgbouncer
         and "server_tls_sslmode = verify-full" in pgbouncer,
         "PgBouncer must be transaction pooling with verify-full both sides")

    # --- Cloud-init: prepares, never formats, never holds a secret.
    need("ROUT_DB_STEP" in cloud_init,
         "cloud-init bootstrap must print console-visible step markers")
    need("luksFormat" not in cloud_init and "initdb" not in cloud_init,
         "cloud-init must not format LUKS or initdb; those are ceremonies")

    # --- Encrypted PITR backups.
    need("repo1-cipher-type=aes-256-cbc" in pgbackrest
         and "repo1-retention-full=35" in pgbackrest
         and "repo1-retention-diff=14" in pgbackrest,
         "pgBackRest repo must stay client-side encrypted, retention 35/14")
    for unit in ("srv-dbdata.mount", "rout-postgresql.service",
                 "rout-pgbouncer.service", "rout-pgbackrest-full.timer",
                 "rout-pgbackrest-diff.timer",
                 "rout-pgbackrest-check.timer"):
        need(bool(text(f"{PKG}/systemd/{unit}")),
             f"systemd unit missing: {unit}")
    need("Requires=srv-dbdata.mount"
         in text(f"{PKG}/systemd/rout-postgresql.service"),
         "PostgreSQL must require the LUKS mount, never fall back to root disk")

    # --- Runbooks carry the exact procedures and gates.
    need("INK-WZY-83648-794" in perf_runbook
         and "openstack volume set --type CEPH_1_perf2" in perf_runbook
         and "--retype-policy on-demand" in perf_runbook
         and "snapshot/clone" in perf_runbook.lower(),
         "perf runbook must carry ticket, exact retype and clone fallback")
    need("luksFormat --type luks2" in luks_runbook
         and "empty proof" in luks_runbook.lower(),
         "LUKS runbook must carry LUKS2 format and the empty-volume proof")
    need("DATABASE_URL" in cutover_runbook
         and "72h" in cutover_runbook
         and "parity" in cutover_runbook.lower(),
         "cutover runbook must keep Neon parallel, parity-gated, 72h fallback")
    need("counts as" in drill_runbook and "non-existent" in drill_runbook,
         "restore drill runbook must keep the no-drill-no-backup rule")

    # --- Blueprint doc states the decisions plainly.
    for needle in ("CEPH_1_perf1", "CEPH_1_perf2", "INK-WZY-83648-794",
                   "0 publieke 5432", "LUKS2", "DATABASE_URL"):
        need(needle in blueprint, f"blueprint doc missing: {needle}")

    # --- No secret-shaped values in the package or environment.
    secret_patterns = [
        re.compile(r"(?i)(password|secret|token|api[_-]?key)\s*=\s*\"(?!\$\()[^\"]{8,}\""),
        re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ]
    for base in (PKG, ENV):
        for path in sorted((root / base).rglob("*")):
            if not path.is_file() or "tests" in path.parts:
                continue
            content = path.read_text(encoding="utf-8", errors="ignore")
            for pattern in secret_patterns:
                if pattern.search(content):
                    failures.append(
                        f"secret-shaped value in {path.relative_to(root)}")
    return failures


def main() -> int:
    failures = check()
    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    print("PASS postgres-eu blueprint: private-only DB node, "
          "0 public 5432/6432, LUKS2 on CEPH_1_perf1, perf2 gated "
          "on INK-WZY-83648-794, encrypted PITR, Neon parallel, "
          "no secret-shaped values")
    return 0


if __name__ == "__main__":
    sys.exit(main())
