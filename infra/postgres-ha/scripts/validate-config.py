#!/usr/bin/env python3
"""Static invariant gate for infra/postgres-ha (stdlib only).

This does not prove the stack runs — the ephemeral PG18 job does that
for the PostgreSQL/pgBackRest layer, and Patroni failover is a staging
gate. This gate proves the reviewed config files still encode the
invariants the README promises, so a later edit cannot silently weaken
sync replication, mTLS, encryption or the role contract.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FAILURES = []


def read(rel):
    path = ROOT / rel
    if not path.is_file():
        FAILURES.append(f"ontbrekend bestand: {rel}")
        return ""
    return path.read_text(encoding="utf-8")


def require(rel, text, needle, label):
    if needle not in text:
        FAILURES.append(f"{rel}: {label} ontbreekt ({needle!r})")


def forbid(rel, text, pattern, label):
    if re.search(pattern, text, re.MULTILINE):
        FAILURES.append(f"{rel}: {label} gevonden ({pattern!r})")


patroni = read("patroni/patroni.yml.example")
for needle, label in [
    ("synchronous_mode: true", "synchrone replicatie aan"),
    # Gate G9 resolved strict (2026-12-14): no async degradation,
    # commit ack only after standby apply, quorum loss demotes,
    # watchdog fences. Any weaker value must fail this gate.
    ("synchronous_mode_strict: true", "strict sync, geen async-degradatie (gate G9)"),
    ("synchronous_node_count: 1", "exact een synchrone standby"),
    ('synchronous_commit: "remote_apply"', "commit pas na apply op standby"),
    ("maximum_lag_on_failover:", "failover-lag begrensd"),
    ("failsafe_mode: false", "quorumverlies demoteert, geen failsafe-serving"),
    ("watchdog:", "automatische fencing geconfigureerd"),
    ("mode: required", "watchdog verplicht, faalt gesloten zonder device"),
    ("device: /dev/watchdog", "watchdog-device"),
    ("max_standby_streaming_delay: 0", "standby-reads vertragen apply niet"),
    ("use_pg_rewind: true", "pg_rewind aan"),
    ("protocol: https", "etcd over https"),
    ("verify_client: required", "Patroni REST vereist clientcertificaat"),
    ("ssl_min_protocol_version: TLSv1.3", "TLS 1.3 minimum"),
    ("archive_command:", "WAL-archivering geconfigureerd"),
    ("data-checksums", "data checksums bij initdb"),
]:
    require("patroni", patroni, needle, label)
# Every host pg_hba line is hostssl + cert verify-full, except the
# explicit reject catch-alls. No trust/md5/password on any host line.
for line in patroni.splitlines():
    stripped = line.strip()
    if stripped.startswith("- host "):
        if "reject" not in stripped:
            FAILURES.append(f"patroni: plaintext host-regel zonder reject: {stripped}")
    if stripped.startswith("- hostssl ") and "reject" not in stripped:
        if "cert clientcert=verify-full" not in stripped:
            FAILURES.append(f"patroni: hostssl zonder cert verify-full: {stripped}")
forbid("patroni", patroni, r"synchronous_mode_strict:\s*false",
       "non-strict sync-degradatie (gate G9 is strict)")
forbid("patroni", patroni, r"synchronous_mode:\s*false",
       "synchrone replicatie uit")
forbid("patroni", patroni,
       r'synchronous_commit:\s*"?(on|off|local|remote_write)"?\s*$',
       "synchronous_commit zwakker dan remote_apply")
forbid("patroni", patroni, r"failsafe_mode:\s*true",
       "failsafe-serving zonder etcd-quorum")
forbid("patroni", patroni, r"mode:\s*(off|automatic)",
       "watchdog-fencing niet verplicht")
forbid("patroni", patroni, r"clientcert=verify-ca", "zwakkere verify-ca")
forbid("patroni", patroni, r"^\s*-\s+host\S*\s+.*\btrust\b", "trust-authenticatie op host-regel")
for role in ["rout_migrator", "rout_admin", "rout_runtime_app",
             "rout_runtime_system", "replicator", "rout_rewind"]:
    require("patroni", patroni, f"hostssl", "hostssl-regels")
    if role not in patroni:
        FAILURES.append(f"patroni: rol {role} ontbreekt in pg_hba")

etcd = read("etcd/etcd.yml.example")
for needle, label in [
    ("client-cert-auth: true", "etcd mTLS client-auth"),
    ("initial-cluster:", "3-voter cluster"),
    ("rout-witness-1", "witness-voter"),
    ("auto-tls: false", "geen auto-TLS met wegwerp-certs"),
]:
    require("etcd", etcd, needle, label)
forbid("etcd", etcd, r"http://", "plaintext etcd-endpoint")

pgbackrest = read("pgbackrest/pgbackrest.conf.example")
for needle, label in [
    ("repo1-cipher-type=aes-256-cbc", "repo-encryptie"),
    ("repo1-type=s3", "off-site S3-repo"),
    ("s3.gva2.infomaniak.cloud", "Infomaniak Ceph gva2"),
    ("repo1-s3-verify-tls=y", "S3 TLS-verificatie"),
    ("repo1-retention-full", "retentie"),
    ("archive-async=y", "async archivering met spool"),
    ("backup-standby=y", "backup vanaf replica"),
    ("checksum-page=y", "checksum-validatie bij restore"),
]:
    require("pgbackrest", pgbackrest, needle, label)
# Secrets arrive via env only; no literal passphrase/key in the file.
forbid("pgbackrest", pgbackrest,
       r"(cipher-pass|s3-key)\s*=\s*\S", "literal secret in config")
# pgBackRest spells it zst, not zstd (proven by CI failure on 2.60.1).
forbid("pgbackrest", pgbackrest, r"compress-type=zstd", "ongeldige compress-type zstd")
require("pgbackrest", pgbackrest, "compress-type=zst", "zstd-compressie (zst)")

roles = read("postgres/roles.sql")
for needle, label in [
    ("rout_migrator", "migrator-rol"),
    ("rout_admin", "admin-rol"),
    ("PASSWORD NULL", "cert-only, geen wachtwoorden"),
    ("NOBYPASSRLS", "geen RLS-bypass"),
    ("REVOKE ALL ON DATABASE rout FROM PUBLIC", "deny-by-default database"),
    ("REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC", "geen EXECUTE-voor-PUBLIC default"),
    ("GRANT SELECT, INSERT ON TABLES TO rout_admin", "admin append-only default"),
    ("SET synchronous_commit = 'remote_apply'",
     "per-rol remote_apply default (gate G9)"),
]:
    require("roles.sql", roles, needle, label)
forbid("roles.sql", roles, r"\bSUPERUSER\b(?!.*NOSUPERUSER)", "superuser-grant")
forbid("roles.sql", roles, r"GRANT ALL", "GRANT ALL")

for rel in ["postgres/synthetic.sql", "postgres/probes.sql",
            "postgres/verify-restored.sql"]:
    text = read(rel)
    require(rel, text, "rout.ha_probe_allow", "fail-closed CI/drill guard")

haproxy = read("haproxy/haproxy.cfg.example")
for needle, label in [
    ("GET /primary", "primary health-check"),
    ("GET /synchronous", "sync-replica health-check"),
    ("verify required", "TLS-verificatie op health-check"),
    ("crt /run/secrets/", "clientcertificaat op health-check"),
]:
    require("haproxy", haproxy, needle, label)

ci = read("ci/run-ha-pitr.sh")
for needle, label in [
    ("sslmode=verify-full", "CI mTLS verify-full"),
    ("synchronous_standby_names", "CI sync replicatie"),
    ("synchronous_commit=remote_apply", "CI remote_apply"),
    ("strict_blocked_without_sync_standby", "CI strict blokkeerprobe"),
    ("strict_recovers_with_sync_standby", "CI strict herstelprobe"),
    ("promoted_primary_blocks_without_peer", "CI fencing-blokkeerprobe na promotie"),
    ("pg_promote", "CI promotie"),
    ("--type=time", "CI PITR naar tijdstip"),
    ("wrong-throwaway-passphrase", "CI foute-passphrase probe"),
    ("verify-restored.sql", "CI restore-verificatie"),
    ("probes.sql", "CI rolprobes"),
]:
    require("ci", ci, needle, label)

if FAILURES:
    print("validate_config_failed")
    for failure in FAILURES:
        print(f"FAIL {failure}")
    sys.exit(1)
print("validate_config_ok")
