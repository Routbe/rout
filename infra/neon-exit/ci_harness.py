#!/usr/bin/env python3
"""Real-schema Neon-exit proof: two PG18 + real OpenBao (CI only).

Everything here is throwaway CI material on one runner: no
production database, secret or network target, no live mutation.
The containers are pinned by digest (same pins as pg18-integration
and the OpenBao chaos drill) and removed at the end.

What is proven, in order, fail-closed (any failure exits non-zero):

  1. A real OpenBao server (non-dev: raft storage, init + unseal)
     with Transit, PKI and Database secrets engines and AppRole
     auth. The repo policies (rout-db-lease, rout-zkdb-app,
     rout-zkdb-shred, rout-kek-rewrap) are loaded verbatim and the
     negative policy probes run against them.
  2. Both PG18 containers replay every db/ migration in runner
     order (replay_migrations.ts, definer guard included) over
     mTLS verify-full with an OpenBao-PKI client certificate. The
     resulting catalogues must match db/schema.snapshot.json
     exactly: every table in every schema, per-table RLS/force-RLS
     state, and exactly 599 SECURITY DEFINER functions
     (516 public + 83 vault_enclave) on BOTH sides, with identical
     catalogue fingerprints (no DDL drift).
  3. 15-minute dynamic database credentials from the OpenBao
     Database engine (default_ttl = max_ttl = 900s, lease
     revocation drops the role, a short-TTL probe role proves
     VALID UNTIL expiry kills the login) combined with a
     15-minute OpenBao-PKI client certificate whose CN is the
     dynamic username: mTLS clientcert=verify-full +
     SCRAM-SHA-256-PLUS (channel_binding=require). Auth matrix:
     valid, no cert, wrong CN, expired cert, wrong password,
     plaintext, revoked lease, expired lease.
  4. 0333 ZK provisioning on the publisher through the production
     ZkDbService + OpenBaoUserKeyTransit over HTTPS/AppRole
     (per-user Transit key, wrapped DEK, zk1 sealed field,
     Argon2id(HMAC-Transit) blind index), so the wrapped DEK is
     part of the replicated data set.
  5. Logical replication of ALL tables (explicit publication list,
     never FOR ALL TABLES) as a dynamic REPLICATION/BYPASSRLS
     lease role, under concurrent write load on real tables
     (users/login_codes/profile_visits insert/update/delete from
     4 writers during initial sync + streaming), lag gate
     (<1s x3), freeze, drain inside the 5s budget, Merkle
     verification at exactly 0 drift over every row of every
     table, sequence sync with strict > max(pk), READY.
  6. Tamper negative on the subscriber (drift detected and
     localised, restore returns to 0), then ZK activation on the
     subscriber: replicated seal opens, blind lookup hits, the
     per-user Transit key is rotated and the wrapped DEK rewrapped
     to v2 under the rewrap-only ceremony AppRole, seal still
     opens, crypto-shredding destroys the Transit key (404
     read-back) and the sealed field no longer opens.
  7. Abort drill on the real schema: subscription apply disabled,
     drain cannot meet its budget, abort R1 drops
     subscription/slot/publication, publisher writable again,
     dynamic leases revoked and their roles gone.

Honest limits: OpenBao runs single-node raft with a
1-of-1 unseal in CI (production is the Shamir 5/3 Raft ceremony);
its database-engine root credential in CI is the throwaway
postgres superuser (production needs the least-privilege
CREATEROLE design from the staging gate); the rewrap row update
uses an owner connection because db/0333 has no rewrap definer.
None of that is claimed as production proof.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from merkle_checksum import build_snapshot, verify_zero_drift  # noqa: E402
from neon_exit import Engine, ExitAbort, TableSpec, export_rows, rollback_sql, sequence_sync_sql  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
WORK = Path(os.environ.get("EXIT_WORKDIR", "/tmp/neon-exit-work"))
TLS = WORK / "tls"
VERDICT_PATH = Path(os.environ.get("EXIT_VERDICT", "/tmp/neon-exit-verdict.json"))
NET = "rout-exit-net"
SRC, DST, BAO = "rout-exit-src", "rout-exit-dst", "rout-exit-openbao"
PG_IMAGE = ("postgres:18.1-alpine@sha256:"
            "d326bec58d3de8d239df60475941522342723934a2598ae59a0281f077681462")
BAO_IMAGE = ("openbao/openbao:2.7.3@sha256:"
             "ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9")
ZK_USER = "00000000-0000-4000-8000-0000000000aa"
ZK_EMAIL = "zk-exit@example.test"
SCHEMAS = ["auth", "neon_auth", "public", "storage", "vault_enclave"]

OWNER_PW = secrets.token_urlsafe(24)
REDACT: list[str] = [OWNER_PW]
FACTS: dict = {}


def redact(text: str) -> str:
    for secret in REDACT:
        if secret:
            text = text.replace(secret, "<redacted>")
    return text


def check(name: str, condition: bool, detail: str = "") -> None:
    print(f"{'PASS' if condition else 'FAIL'} {name} {redact(detail)}", flush=True)
    if not condition:
        raise SystemExit(f"neon-exit harness failed: {name} {redact(detail)}")


def run(argv: list[str], *, input_text: str | None = None,
        env: dict | None = None, timeout: int = 300,
        check_rc: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(argv, input=input_text, capture_output=True,
                          text=True, timeout=timeout, env=env, cwd=ROOT)
    if check_rc and proc.returncode != 0:
        raise RuntimeError(redact(
            f"command failed rc={proc.returncode}: {' '.join(argv[:6])}...\n"
            f"{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}"))
    return proc


def docker(*argv: str, **kw) -> subprocess.CompletedProcess:
    return run(["docker", *argv], **kw)


class Bao:
    """Minimal OpenBao HTTP client; tokens live only in memory."""

    def __init__(self) -> None:
        self.base = "http://127.0.0.1:8200"
        self.ctx: ssl.SSLContext | None = None
        self.root_token = ""

    def call(self, method: str, path: str, body: dict | None = None,
             token: str | None = None) -> tuple[int, dict]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(f"{self.base}/v1/{path}", data=data,
                                     method=method)
        req.add_header("Content-Type", "application/json")
        tok = token if token is not None else self.root_token
        if tok:
            req.add_header("X-Vault-Token", tok)
        try:
            with urllib.request.urlopen(req, timeout=30,
                                        context=self.ctx) as resp:
                raw = resp.read().decode()
                return resp.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode(errors="replace")
            try:
                return exc.code, json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                return exc.code, {"errors": [raw[:200]]}

    def must(self, method: str, path: str, body: dict | None = None,
             token: str | None = None, ok: tuple[int, ...] = (200, 204)) -> dict:
        status, payload = self.call(method, path, body, token)
        if status not in ok:
            raise RuntimeError(redact(
                f"openbao {method} {path} -> {status}: "
                f"{json.dumps(payload)[:400]}"))
        return payload


bao = Bao()


def bao_wait() -> None:
    for _ in range(90):
        try:
            status, _ = bao.call("GET", "sys/health", token="")
            if status in (200, 429, 472, 473, 501, 503):
                return
        except Exception:
            pass
        time.sleep(1)
    raise RuntimeError("openbao never answered sys/health")


def wait_unsealed() -> dict:
    """Raft leader election lags unseal; health 429 = standby."""
    for _ in range(60):
        try:
            status, health = bao.call("GET", "sys/health", token="")
            if status == 200 and not health.get("sealed"):
                return health
        except Exception:
            pass
        time.sleep(1)
    raise RuntimeError("openbao never became active/unsealed")


def write_file(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    path.chmod(mode)


def issue_cert(role: str, cn: str, ttl: int, name: str,
               alt_names: str = "", ip_sans: str = "",
               token: str | None = None) -> dict:
    body: dict = {"common_name": cn, "ttl": f"{ttl}s"}
    if alt_names:
        body["alt_names"] = alt_names
    if ip_sans:
        body["ip_sans"] = ip_sans
    payload = bao.must("POST", f"pki_int/issue/{role}", body, token=token)
    data = payload["data"]
    write_file(TLS / f"{name}.crt", data["certificate"] + "\n")
    # Throwaway CI keys are world-readable inside the runner so the
    # postgres (uid 70) and openbao containers can both read their
    # mounts; the directory is deleted with the runner.
    write_file(TLS / f"{name}.key", data["private_key"] + "\n")
    return data


def start_openbao() -> None:
    config_dir = WORK / "bao-config"
    data_dir = WORK / "bao-data"
    for d in (config_dir, data_dir, TLS):
        d.mkdir(parents=True, exist_ok=True)
        d.chmod(0o777)
    write_file(config_dir / "config.hcl", """\
storage "raft" { path = "/rout-data" node_id = "rout-exit-ci" }
listener "tcp" {
  address = "0.0.0.0:8200"
  tls_disable = 1
}
api_addr = "http://127.0.0.1:8200"
cluster_addr = "http://127.0.0.1:8201"
disable_mlock = true
ui = false
""")
    docker("run", "-d", "--name", BAO, "--network", NET,
           "--network-alias", "openbao",
           "-p", "127.0.0.1:8200:8200",
           "-v", f"{config_dir}:/rout-config:ro",
           "-v", f"{data_dir}:/rout-data",
           "-v", f"{TLS}:/rout-tls:ro",
           "--platform", "linux/amd64", BAO_IMAGE,
           "server", "-config=/rout-config/config.hcl")
    bao_wait()
    init = bao.must("POST", "sys/init",
                    {"secret_shares": 1, "secret_threshold": 1}, token="")
    bao.root_token = init["root_token"]
    REDACT.append(bao.root_token)
    unseal_key = init["keys_base64"][0]
    REDACT.append(unseal_key)
    bao.must("POST", "sys/unseal", {"key": unseal_key}, token="")
    health = wait_unsealed()
    check("openbao non-dev init+unseal", not health.get("sealed"),
          f"version={health.get('version')}")

    for mount, mtype in (("transit", "transit"), ("pki_int", "pki"),
                         ("database", "database")):
        bao.must("POST", f"sys/mounts/{mount}", {"type": mtype})
    bao.must("POST", "sys/auth/approle", {"type": "approle"})
    bao.must("POST", "sys/mounts/pki_int/tune",
             {"max_lease_ttl": "87600h", "default_lease_ttl": "900s"})

    root = bao.must("POST", "pki_int/root/generate/internal", {
        "common_name": "rout-exit-ci-ca", "ttl": "720h",
        "key_type": "ec", "key_bits": 256})
    write_file(TLS / "ca.crt", root["data"]["certificate"] + "\n")
    check("openbao pki root ca", "BEGIN CERTIFICATE" in root["data"]["certificate"])

    bao.must("POST", "pki_int/roles/rout-db-server", {
        "allowed_domains": ["rout-exit-src", "rout-exit-dst", "localhost",
                            "openbao"],
        "allow_bare_domains": True, "allow_subdomains": False,
        "allow_glob_domains": False, "allow_ip_sans": True,
        "allow_localhost": True, "server_flag": True,
        "client_flag": False, "key_type": "ec", "key_bits": 256,
        "ttl": "86400s", "max_ttl": "86400s", "require_cn": True})
    client_role = json.loads(
        (ROOT / "infra/neon-exit/openbao-pki-db-role.json").read_text())
    client_role.pop("_comment", None)
    bao.must("POST", "pki_int/roles/rout-db-client", client_role)
    readback = bao.must("GET", "pki_int/roles/rout-db-client")["data"]
    check("pki client role ttl=max_ttl=900 client-only",
          readback["ttl"] == 900 and readback["max_ttl"] == 900
          and readback["client_flag"] and not readback["server_flag"],
          json.dumps({k: readback.get(k) for k in
                      ("ttl", "max_ttl", "allowed_domains")}))

    issue_cert("rout-db-server", "rout-exit-src", 86400, "server",
               alt_names="rout-exit-dst,localhost,openbao",
               ip_sans="127.0.0.1")
    issue_cert("rout-db-client", "postgres", 900, "client-postgres")

    write_file(config_dir / "config.hcl", """\
storage "raft" { path = "/rout-data" node_id = "rout-exit-ci" }
listener "tcp" {
  address = "0.0.0.0:8200"
  tls_cert_file = "/rout-tls/server.crt"
  tls_key_file = "/rout-tls/server.key"
  tls_min_version = "tls13"
}
api_addr = "https://127.0.0.1:8200"
cluster_addr = "https://127.0.0.1:8201"
disable_mlock = true
ui = false
""")
    docker("restart", BAO)
    bao.base = "https://127.0.0.1:8200"
    bao.ctx = ssl.create_default_context(cafile=str(TLS / "ca.crt"))
    bao_wait()
    bao.must("POST", "sys/unseal", {"key": unseal_key}, token="")
    health = wait_unsealed()
    check("openbao https listener (pki cert, tls1.3) unsealed",
          not health.get("sealed"))

    approles = {
        "rout-db-lease": "deploy/openbao/policies/rout-db-lease.hcl",
        "rout-zkdb-app": "deploy/openbao/policies/rout-zkdb-app.hcl",
        "rout-zkdb-shred": "deploy/openbao/policies/rout-zkdb-shred.hcl",
        "rout-kek-rewrap": "deploy/openbao/policies/rout-kek-rewrap.hcl",
    }
    for name, rel in approles.items():
        bao.must("POST", f"sys/policies/acl/{name}",
                 {"policy": (ROOT / rel).read_text()})
        bao.must("POST", f"auth/approle/role/{name}", {
            "token_policies": [name], "token_ttl": "900s",
            "token_max_ttl": "900s", "secret_id_ttl": "3600s"})
        role_id = bao.must("GET", f"auth/approle/role/{name}/role-id")["data"]["role_id"]
        secret_id = bao.must(
            "POST", f"auth/approle/role/{name}/secret-id", {})["data"]["secret_id"]
        REDACT.append(secret_id)
        write_file(WORK / "approle" / f"{name}.role", role_id + "\n", 0o600)
        write_file(WORK / "approle" / f"{name}.secret", secret_id + "\n", 0o600)
    check("openbao policies+approles loaded", True, ", ".join(sorted(approles)))

    bao.must("POST", "transit/keys/rout-blind-index", {
        "type": "aes256-gcm96", "derived": False, "exportable": False,
        "allow_plaintext_backup": False, "deletion_allowed": False})
    key = bao.must("GET", "transit/keys/rout-blind-index")["data"]
    check("transit blind-index key non-exportable",
          key["exportable"] is False
          and key["allow_plaintext_backup"] is False
          and key["deletion_allowed"] is False)


def approle_token(name: str) -> str:
    role_id = (WORK / "approle" / f"{name}.role").read_text().strip()
    secret_id = (WORK / "approle" / f"{name}.secret").read_text().strip()
    payload = bao.must("POST", "auth/approle/login",
                       {"role_id": role_id, "secret_id": secret_id}, token="")
    token = payload["auth"]["client_token"]
    REDACT.append(token)
    return token


def psql(container: str, sql: str, db: str = "rout",
         user: str = "postgres") -> list[tuple[str, ...]]:
    proc = run(["docker", "exec", "-i", container, "psql", "-q", "-v",
                "ON_ERROR_STOP=1", "-At", "-F", "\t", "-U", user, "-d", db],
               input_text=sql, timeout=180, check_rc=False)
    if proc.returncode != 0:
        raise RuntimeError(redact(
            f"psql[{container}] failed: {proc.stderr.strip()[:600]} "
            f"sql={sql[:200]}"))
    return [tuple(line.split("\t")) for line in proc.stdout.splitlines()
            if line != ""]


def executor(side: str, sql: str) -> list[tuple[str, ...]]:
    return psql(SRC if side == "publisher" else DST, sql)


def scalar(container: str, sql: str) -> str:
    rows = psql(container, sql)
    return rows[0][0] if rows and rows[0] else ""


def start_pg() -> None:
    write_file(TLS / "pg_hba.conf", """\
# CI throwaway only: local trust for setup inside the containers.
# Production template is pg_hba.conf.template (peer, no trust,
# named dynamic-user pattern, app-net only).
local all all trust
hostssl replication all 0.0.0.0/0 scram-sha-256 clientcert=verify-full
hostssl replication all ::/0 scram-sha-256 clientcert=verify-full
hostssl all all 0.0.0.0/0 scram-sha-256 clientcert=verify-full
hostssl all all ::/0 scram-sha-256 clientcert=verify-full
host replication all 0.0.0.0/0 reject
host replication all ::/0 reject
host all all 0.0.0.0/0 reject
host all all ::/0 reject
""")
    # PostgreSQL refuses a server key not owned by the database
    # user (uid 70 in the alpine image) or root. OpenBao already
    # read its copy at listener start; client keys stay readable
    # for the database-engine plugin and docker-exec psql (root).
    (TLS / "server.key").chmod(0o600)
    run(["sudo", "chown", "70:70", str(TLS / "server.key")],
        check_rc=False, timeout=30)
    for container, port in ((SRC, 54332), (DST, 54333)):
        docker("run", "-d", "--name", container, "--network", NET,
               "--network-alias", container,
               "-p", f"127.0.0.1:{port}:5432",
               "-e", f"POSTGRES_PASSWORD={OWNER_PW}",
               "-e", "POSTGRES_DB=rout",
               "-v", f"{TLS}:/run/tls:ro",
               "--platform", "linux/amd64", PG_IMAGE,
               "postgres", "-c", "wal_level=logical",
               "-c", "max_replication_slots=4", "-c", "max_wal_senders=4",
               "-c", "max_logical_replication_workers=8",
               "-c", "max_parallel_apply_workers_per_subscription=4",
               "-c", "max_worker_processes=16",
               "-c", "wal_receiver_status_interval=1s",
               "-c", "wal_sender_timeout=10s",
               "-c", "password_encryption=scram-sha-256",
               "-c", "ssl=on", "-c", "ssl_cert_file=/run/tls/server.crt",
               "-c", "ssl_key_file=/run/tls/server.key",
               "-c", "ssl_ca_file=/run/tls/ca.crt",
               "-c", "ssl_min_protocol_version=TLSv1.3",
               "-c", "hba_file=/run/tls/pg_hba.conf")
        for _ in range(60):
            state = run(["docker", "inspect", "-f", "{{.State.Running}}",
                         container], check_rc=False, timeout=30)
            if state.stdout.strip() != "true":
                break
            if run(["docker", "exec", container, "pg_isready", "-U",
                    "postgres", "-d", "rout"],
                   check_rc=False, timeout=30).returncode == 0:
                break
            time.sleep(2)
        run(["docker", "exec", container, "pg_isready", "-U", "postgres",
             "-d", "rout"], timeout=30)
    check("two pg18 containers up (wal_level=logical, tls1.3, mtls hba)",
          scalar(SRC, "SHOW wal_level") == "logical"
          and scalar(SRC, "SHOW server_version").startswith("18")
          and scalar(DST, "SHOW server_version").startswith("18"),
          scalar(SRC, "SHOW server_version"))


def replay(container: str, port: int) -> None:
    issue_cert("rout-db-client", "postgres", 900, "client-postgres")
    env = {**os.environ,
           "EXIT_REPLAY_URL":
               f"postgresql://postgres:{urllib.parse.quote(OWNER_PW, safe='')}"
               f"@localhost:{port}/rout",
           "EXIT_TLS_CA_FILE": str(TLS / "ca.crt"),
           "EXIT_TLS_CERT_FILE": str(TLS / "client-postgres.crt"),
           "EXIT_TLS_KEY_FILE": str(TLS / "client-postgres.key")}
    proc = run(["bun", "infra/neon-exit/replay_migrations.ts"], env=env,
               timeout=900, check_rc=False)
    print(redact(proc.stdout.strip()), flush=True)
    check(f"migration replay {container} to 0335",
          proc.returncode == 0 and "last=0335_" in proc.stdout,
          redact(proc.stderr.strip()[:300]))


CATALOG_SQL = """
SELECT n.nspname, c.relname, c.relrowsecurity, c.relforcerowsecurity,
       (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid),
       coalesce((SELECT string_agg(a.attname, ',' ORDER BY u.ord)
                   FROM pg_constraint k
                   JOIN unnest(k.conkey) WITH ORDINALITY AS u(attnum, ord)
                     ON true
                   JOIN pg_attribute a
                     ON a.attrelid = c.oid AND a.attnum = u.attnum
                  WHERE k.conrelid = c.oid AND k.contype = 'p'), '')
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relkind IN ('r', 'p')
   AND n.nspname NOT IN ('pg_catalog', 'information_schema')
 ORDER BY 1, 2;
"""


def catalog(container: str) -> dict:
    tables = []
    for schema, name, rls, force, policies, pk in psql(container, CATALOG_SQL):
        tables.append({"schema": schema, "name": name,
                       "rls": rls == "t", "forceRls": force == "t",
                       "policies": int(policies),
                       "pk": pk.split(",") if pk else []})
    definers = psql(container, """
        SELECT n.nspname, count(*) FROM pg_proc p
          JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE p.prosecdef
           AND n.nspname NOT IN ('pg_catalog', 'information_schema')
           AND NOT EXISTS (SELECT 1 FROM pg_depend d
                            WHERE d.classid = 'pg_catalog.pg_proc'::regclass
                              AND d.objid = p.oid AND d.deptype = 'e')
         GROUP BY 1 ORDER BY 1""")
    sequences = psql(container, """
        SELECT n.nspname, c.relname FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relkind = 'S'
           AND n.nspname NOT IN ('pg_catalog', 'information_schema')
         ORDER BY 1, 2""")
    return {"tables": tables,
            "definers": {s: int(n) for s, n in definers},
            "sequences": [f"{s}.{n}" for s, n in sequences]}


def assert_real_schema(src_cat: dict, dst_cat: dict) -> list[TableSpec]:
    snapshot = json.loads((ROOT / "db/schema.snapshot.json").read_text())
    expected = {(t["schema"], t["name"]): (t["rls"], t["forceRls"],
                                            len(t["policies"]))
                for t in snapshot["tables"]}
    for label, cat in (("publisher", src_cat), ("subscriber", dst_cat)):
        got = {(t["schema"], t["name"]): (t["rls"], t["forceRls"],
                                           t["policies"])
               for t in cat["tables"]}
        check(f"{label} catalogue == schema.snapshot (all tables, "
              f"exact rls/force/policies)",
              got == expected,
              f"tables={len(got)} expected={len(expected)} "
              f"missing={sorted(set(expected) - set(got))[:5]} "
              f"extra={sorted(set(got) - set(expected))[:5]}")
        total = sum(cat["definers"].values())
        check(f"{label} exactly 599 definers (516 public + 83 vault_enclave)",
              total == 599 and cat["definers"].get("public") == 516
              and cat["definers"].get("vault_enclave") == 83,
              json.dumps(cat["definers"]))
    fp = lambda c: hashlib.sha256(  # noqa: E731
        json.dumps(c, sort_keys=True).encode()).hexdigest()
    check("catalogue fingerprints identical (no ddl drift)",
          fp(src_cat) == fp(dst_cat), fp(src_cat)[:16])
    FACTS["schema"] = {
        "tables": len(src_cat["tables"]),
        "rls_enabled": sum(1 for t in src_cat["tables"] if t["rls"]),
        "force_rls": sum(1 for t in src_cat["tables"] if t["forceRls"]),
        "definers": src_cat["definers"],
        "sequences": src_cat["sequences"],
        "catalogue_fingerprint": fp(src_cat),
    }
    specs = [TableSpec(t["schema"], t["name"], tuple(t["pk"]))
             for t in src_cat["tables"]]
    check("every table has a primary key", all(s.pk_columns for s in specs),
          f"{len(specs)} tables")
    return specs


def configure_database_engine() -> None:
    issue_cert("rout-db-client", "postgres", 900, "client-postgres")
    for cfg, host, roles in (
            ("rout-exit-dst", DST, ["rout-runtime-app", "rout-probe-short"]),
            ("rout-exit-src", SRC, ["rout-replicator"])):
        bao.must("POST", f"database/config/{cfg}", {
            "plugin_name": "postgresql-database-plugin",
            "allowed_roles": roles,
            "connection_url":
                "postgresql://{{username}}:{{password}}@"
                f"{host}:5432/rout?sslmode=verify-full"
                "&sslrootcert=/rout-tls/ca.crt"
                "&sslcert=/rout-tls/client-postgres.crt"
                "&sslkey=/rout-tls/client-postgres.key"
                "&channel_binding=require",
            "username": "postgres", "password": OWNER_PW,
            "username_template": "routdb-{{.RoleName}}-{{random 16}}"})
    bao.must("POST", "database/roles/rout-runtime-app", {
        "db_name": "rout-exit-dst", "default_ttl": "900s",
        "max_ttl": "900s",
        "creation_statements": [
            "CREATE ROLE \"{{name}}\" LOGIN NOINHERIT NOSUPERUSER "
            "NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION "
            "PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' "
            "IN ROLE rout_app"],
        "revocation_statements": ["DROP OWNED BY \"{{name}}\"",
                                 "DROP ROLE IF EXISTS \"{{name}}\""]})
    bao.must("POST", "database/roles/rout-probe-short", {
        "db_name": "rout-exit-dst", "default_ttl": "3s", "max_ttl": "3s",
        "creation_statements": [
            "CREATE ROLE \"{{name}}\" LOGIN NOINHERIT NOSUPERUSER "
            "NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION "
            "PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' "
            "IN ROLE rout_app"],
        "revocation_statements": ["DROP OWNED BY \"{{name}}\"",
                                 "DROP ROLE IF EXISTS \"{{name}}\""]})
    grants = [f'GRANT USAGE ON SCHEMA "{s}" TO "{{{{name}}}}"'
              for s in SCHEMAS]
    grants += [f'GRANT SELECT ON ALL TABLES IN SCHEMA "{s}" TO "{{{{name}}}}"'
               for s in SCHEMAS]
    bao.must("POST", "database/roles/rout-replicator", {
        "db_name": "rout-exit-src", "default_ttl": "900s",
        "max_ttl": "900s",
        "creation_statements": [
            "CREATE ROLE \"{{name}}\" LOGIN REPLICATION BYPASSRLS "
            "NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'",
            *grants],
        "revocation_statements": ["DROP OWNED BY \"{{name}}\"",
                                 "DROP ROLE IF EXISTS \"{{name}}\""]})
    check("openbao database engine configured (dynamic roles, 900s)",
          True, "rout-runtime-app, rout-replicator, rout-probe-short(ci)")


def dynamic_creds(role: str, token: str) -> dict:
    payload = bao.must("GET", f"database/creds/{role}", token=token)
    REDACT.append(payload["data"]["password"])
    REDACT.append(payload["lease_id"])
    return payload


def network_connect(from_container: str, host: str, user: str,
                    password: str, cert: str | None,
                    sql: str = "SELECT ssl || ':' || coalesce(client_dn, 'none')"
                               " || ':' || current_user FROM pg_stat_ssl "
                               "WHERE pid = pg_backend_pid()",
                    sslmode: str = "verify-full",
                    channel_binding: str = "require") -> tuple[bool, str]:
    env = ["-e", f"PGPASSWORD={password}", "-e", f"PGSSLMODE={sslmode}",
           "-e", "PGSSLROOTCERT=/run/tls/ca.crt",
           "-e", f"PGCHANNELBINDING={channel_binding}"]
    if cert:
        # libpq refuses a client key with group/world access unless
        # root-owned 0640; the bind-mounted throwaway keys are
        # runner-owned 0644 (the OpenBao plugin needs to read its
        # copy), so stage a 0600 root-owned copy inside the
        # container for this connection.
        run(["docker", "exec", from_container, "sh", "-c",
             f"cp /run/tls/{cert}.crt /tmp/ci-client.crt && "
             f"cp /run/tls/{cert}.key /tmp/ci-client.key && "
             "chmod 600 /tmp/ci-client.key"], timeout=30)
        env += ["-e", "PGSSLCERT=/tmp/ci-client.crt",
                "-e", "PGSSLKEY=/tmp/ci-client.key"]
    else:
        env += ["-e", "PGSSLCERT=/nonexistent.crt",
                "-e", "PGSSLKEY=/nonexistent.key"]
    proc = run(["docker", "exec", *env, from_container, "psql", "-v",
                "ON_ERROR_STOP=1", "-At", "-h", host, "-U", user,
                "-d", "rout", "-c", sql],
               timeout=60, check_rc=False)
    return proc.returncode == 0, redact(
        (proc.stdout + proc.stderr).strip()[:300])


def auth_matrix(lease_token: str) -> None:
    first = dynamic_creds("rout-runtime-app", lease_token)
    check("dynamic creds lease_duration=900",
          first["lease_duration"] == 900, str(first["lease_duration"]))
    user1, pw1 = first["data"]["username"], first["data"]["password"]
    check("dynamic username shape", user1.startswith("routdb-rout-runtime-app-"),
          user1)
    cert = issue_cert("rout-db-client", user1, 900, "client-dynamic-1",
                      token=lease_token)
    ttl = int(cert["expiration"]) - int(time.time())
    check("pki client cert ttl <=900s (cn=dynamic user)",
          0 < ttl <= 900, f"ttl={ttl}s")
    valid_until = scalar(DST, "SELECT rolvaliduntil IS NOT NULL AND "
                              "rolvaliduntil < now() + interval '16 minutes' "
                              "AND rolvaliduntil > now() FROM pg_roles "
                              f"WHERE rolname = '{user1}'")
    check("dynamic role valid_until within 15min", valid_until == "t")

    ok, out = network_connect(SRC, DST, user1, pw1, "client-dynamic-1")
    check("auth dynamic+mtls+scram-plus valid", ok and out.startswith("true:"),
          out)
    check("auth server sees dn cn=dynamic user", user1 in out, out)
    ok, out = network_connect(
        SRC, DST, user1, pw1, "client-dynamic-1",
        sql="SET ROLE rout_app; SELECT current_user")
    check("dynamic login set role rout_app", ok and "rout_app" in out, out)
    ok, out = network_connect(
        SRC, DST, user1, pw1, "client-dynamic-1",
        sql="SET ROLE rout_system; SELECT current_user")
    check("dynamic login sideways to rout_system refused", not ok, out)
    ok, out = network_connect(SRC, DST, user1, pw1, None)
    check("auth no client cert refused", not ok, out)
    ok, out = network_connect(SRC, DST, user1, pw1, "client-postgres")
    check("auth wrong-cn cert refused (verify-full)", not ok, out)
    ok, out = network_connect(SRC, DST, user1, "wrong-password",
                              "client-dynamic-1")
    check("auth wrong password refused", not ok, out)
    ok, out = network_connect(SRC, DST, user1, pw1, "client-dynamic-1",
                              sslmode="disable", channel_binding="disable")
    check("auth plaintext refused (host reject)", not ok, out)

    issue_cert("rout-db-client", user1, 2, "client-expired",
               token=lease_token)
    time.sleep(3)
    ok, out = network_connect(SRC, DST, user1, pw1, "client-expired")
    check("auth expired cert refused", not ok, out)

    second = dynamic_creds("rout-runtime-app", lease_token)
    user2, pw2 = second["data"]["username"], second["data"]["password"]
    check("second dynamic lease distinct login",
          user2 != user1 and pw2 != pw1 and second["lease_duration"] == 900)
    issue_cert("rout-db-client", user2, 900, "client-dynamic-2",
               token=lease_token)
    bao.must("POST", "sys/leases/revoke",
             {"lease_id": first["lease_id"]}, token=lease_token)
    ok, out = network_connect(SRC, DST, user1, pw1, "client-dynamic-1")
    check("revoked lease login dead", not ok, out)
    check("revoked lease role dropped",
          scalar(DST, "SELECT count(*) FROM pg_roles "
                      f"WHERE rolname = '{user1}'") == "0")
    ok, out = network_connect(SRC, DST, user2, pw2, "client-dynamic-2")
    check("second lease still valid after first revoked", ok, out)
    bao.must("POST", "sys/leases/revoke",
             {"lease_id": second["lease_id"]}, token=lease_token)

    probe = dynamic_creds("rout-probe-short", bao.root_token)
    puser, ppw = probe["data"]["username"], probe["data"]["password"]
    check("short probe lease_duration=3", probe["lease_duration"] == 3)
    issue_cert("rout-db-client", puser, 900, "client-probe")
    ok, out = network_connect(SRC, DST, puser, ppw, "client-probe")
    check("short probe valid before expiry", ok, out)
    time.sleep(5)
    ok, out = network_connect(SRC, DST, puser, ppw, "client-probe")
    check("expired dynamic login dead (valid_until)", not ok, out)
    FACTS["dynamic_creds"] = {"lease_duration": 900, "cert_ttl_max": 900,
                              "revoke_drops_role": True,
                              "expiry_kills_login": True}


def policy_negatives(lease_token: str) -> None:
    app = approle_token("rout-zkdb-app")
    status, _ = bao.call("GET", "database/creds/rout-runtime-app", token=app)
    check("policy zkdb-app cannot read db creds", status == 403, str(status))
    status, _ = bao.call("POST", f"transit/keys/rout-user-{ZK_USER}/config",
                         {"deletion_allowed": True}, token=app)
    check("policy zkdb-app cannot config/delete user keys",
          status == 403, str(status))
    status, _ = bao.call("POST", f"transit/keys/rout-user-{ZK_USER}/rotate",
                         {}, token=app)
    check("policy zkdb-app cannot rotate user keys",
          status == 403, str(status))
    shred = approle_token("rout-zkdb-shred")
    status, _ = bao.call("POST", f"transit/encrypt/rout-user-{ZK_USER}",
                         {"plaintext": "aGVsbG8="}, token=shred)
    check("policy zkdb-shred cannot encrypt", status == 403, str(status))
    ceremony = approle_token("rout-kek-rewrap")
    status, _ = bao.call("POST", f"transit/decrypt/rout-user-{ZK_USER}",
                         {"ciphertext": "vault:v1:AAAAAAAAAAAAAAAAAAAAAA"},
                         token=ceremony)
    check("policy ceremony cannot decrypt", status == 403, str(status))
    status, _ = bao.call("POST", "transit/encrypt/rout-blind-index",
                         {"plaintext": "aGVsbG8="}, token=lease_token)
    check("policy db-lease cannot transit", status == 403, str(status))
    status, _ = bao.call("POST", "pki_int/issue/rout-db-server",
                         {"common_name": "localhost", "ttl": "900s"},
                         token=lease_token)
    check("policy db-lease cannot issue server certs",
          status == 403, str(status))


def zk_phase(phase: str, db_url: str, cert_name: str) -> None:
    issue_cert("rout-db-client", "postgres", 900, "client-postgres")
    env = {**os.environ,
           "EXIT_ZK_DB_URL": db_url,
           "EXIT_ZK_OWNER_URL":
               f"postgresql://postgres:{urllib.parse.quote(OWNER_PW, safe='')}"
               "@localhost:54333/rout",
           "EXIT_TLS_CA_FILE": str(TLS / "ca.crt"),
           "EXIT_TLS_CERT_FILE": str(TLS / f"{cert_name}.crt"),
           "EXIT_TLS_KEY_FILE": str(TLS / f"{cert_name}.key"),
           "EXIT_OWNER_CERT_FILE": str(TLS / "client-postgres.crt"),
           "EXIT_OWNER_KEY_FILE": str(TLS / "client-postgres.key"),
           "EXIT_ZK_USER_ID": ZK_USER, "EXIT_ZK_EMAIL": ZK_EMAIL,
           "OPENBAO_ADDR": "https://localhost:8200",
           "OPENBAO_CA_FILE": str(TLS / "ca.crt"),
           "OPENBAO_ROLE_ID_FILE": str(WORK / "approle/rout-zkdb-app.role"),
           "OPENBAO_SECRET_ID_FILE": str(WORK / "approle/rout-zkdb-app.secret"),
           "OPENBAO_SHRED_ROLE_ID_FILE":
               str(WORK / "approle/rout-zkdb-shred.role"),
           "OPENBAO_SHRED_SECRET_ID_FILE":
               str(WORK / "approle/rout-zkdb-shred.secret"),
           "OPENBAO_REWRAP_ROLE_ID_FILE":
               str(WORK / "approle/rout-kek-rewrap.role"),
           "OPENBAO_REWRAP_SECRET_ID_FILE":
               str(WORK / "approle/rout-kek-rewrap.secret")}
    proc = run(["bun", "infra/neon-exit/zk_e2e.ts", phase], env=env,
               timeout=300, check_rc=False)
    print(redact(proc.stdout), flush=True)
    check(f"zk {phase} e2e", proc.returncode == 0,
          redact(proc.stderr.strip()[:500]))


def seed_publisher() -> None:
    psql(SRC, f"""
        INSERT INTO public.users (id, email)
          SELECT md5('seed-user-' || g)::uuid,
                 'seed-' || g || '@example.test'
            FROM generate_series(1, 3000) g
        ON CONFLICT (id) DO NOTHING;
        INSERT INTO public.users (id, email)
          VALUES ('{ZK_USER}', '{ZK_EMAIL}')
        ON CONFLICT (id) DO NOTHING;
        INSERT INTO public.login_codes (email_hash, code_hash, link, expires_at)
          SELECT md5('seed-code-' || g), md5('seed-hash-' || g),
                 'https://example.test/' || g, now() + interval '1 day'
            FROM generate_series(1, 2000) g;
        INSERT INTO public.profile_visits (handle, path)
          SELECT 'seed-handle-' || (g % 500), '/seed/' || g
            FROM generate_series(1, 2000) g;
    """)
    check("publisher seeded (users/login_codes/profile_visits)",
          int(scalar(SRC, "SELECT count(*) FROM public.users")) >= 3001)


def write_load(stop: threading.Event, counters: dict) -> list[threading.Thread]:
    def writer(n: int) -> None:
        batch = 0
        while not stop.is_set():
            batch += 1
            base = n * 1_000_000 + batch * 100
            sql = f"""
            INSERT INTO public.users (id, email)
              SELECT md5('load-{base}-' || g)::uuid,
                     'load-{base}-' || g || '@example.test'
                FROM generate_series(1, 10) g
            ON CONFLICT (id) DO NOTHING;
            UPDATE public.users SET trust_score = 42
             WHERE id IN (SELECT md5('load-{base}-' || g)::uuid
                            FROM generate_series(1, 5) g);
            DELETE FROM public.users
             WHERE id IN (SELECT md5('load-{base}-' || g)::uuid
                            FROM generate_series(8, 10) g);
            INSERT INTO public.login_codes
              (email_hash, code_hash, link, expires_at)
              SELECT md5('load-code-{base}-' || g),
                     md5('load-hash-{base}-' || g),
                     'https://example.test/load', now() + interval '1 day'
                FROM generate_series(1, 10) g;
            UPDATE public.login_codes SET attempts = attempts + 1
             WHERE email_hash IN
               (SELECT md5('load-code-{base}-' || g)
                  FROM generate_series(1, 5) g);
            INSERT INTO public.profile_visits (handle, path)
              SELECT 'load-handle-{n}', '/load/{base}/' || g
                FROM generate_series(1, 10) g;
            DELETE FROM public.profile_visits
             WHERE handle = 'load-handle-{n}'
               AND path LIKE '/load/{base}/%'
               AND id IN (SELECT id FROM public.profile_visits
                           WHERE handle = 'load-handle-{n}'
                             AND path LIKE '/load/{base}/%'
                           ORDER BY id LIMIT 3);
            """
            try:
                psql(SRC, sql)
                counters[n] = counters.get(n, 0) + 1
            except Exception as exc:
                counters[f"error-{n}"] = redact(str(exc))[:300]
                stop.set()
    threads = [threading.Thread(target=writer, args=(i,), daemon=True)
               for i in range(4)]
    for t in threads:
        t.start()
    return threads


def wait_initial_sync(expected: int, timeout: float = 300) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rows = psql(DST, "SELECT srsubstate, count(*) FROM "
                         "pg_subscription_rel GROUP BY 1 ORDER BY 1")
        total = sum(int(n) for _, n in rows)
        ready = sum(int(n) for s, n in rows if s == "r")
        if total == expected and ready == expected:
            return
        time.sleep(1)
    diag = psql(DST, "SELECT subname, pid IS NOT NULL, "
                     "coalesce(latest_end_lsn::text, 'none') "
                     "FROM pg_stat_subscription")
    print("sync diag:", diag, flush=True)
    for container in (SRC, DST):
        logs = run(["docker", "logs", "--tail", "40", container],
                   check_rc=False, timeout=60)
        print(container, "logs tail:\n",
              redact((logs.stdout + logs.stderr)[-3000:]), flush=True)
    raise SystemExit("initial sync did not finish")


def lag_sample() -> float:
    value = scalar(SRC, "SELECT coalesce(extract(epoch FROM replay_lag), 0) "
                        "FROM pg_stat_replication LIMIT 1")
    return float(value) if value else 0.0


def prepare_subscriber(specs: list[TableSpec]) -> None:
    """Empty the subscriber before initial copy.

    Migration replay leaves identical seed rows on both sides
    (e.g. promo_codes); logical-replication initial copy inserts,
    so a non-empty target dies on unique constraints — exactly
    what a real cutover target preparation must prevent. Seed rows
    are deleted on the subscriber only, in one transaction with
    session_replication_role=replica (FK/trigger order cannot
    block the emptying), and emptiness is asserted exactly.
    Publisher data is untouched and then replicates in full.
    """
    counts = []
    for spec in specs:
        n = int(scalar(DST, f'SELECT count(*) FROM "{spec.schema}"."{spec.table}"'))
        if n:
            counts.append((spec, n))
    if counts:
        deletes = "\n".join(
            f'DELETE FROM "{spec.schema}"."{spec.table}";'
            for spec, _ in counts)
        psql(DST, "BEGIN; SET LOCAL session_replication_role = replica;\n"
                  + deletes + "\nCOMMIT;")
    remaining = sum(
        int(scalar(DST, f'SELECT count(*) FROM "{spec.schema}"."{spec.table}"'))
        for spec, _ in counts)
    check("subscriber emptied of migration seed rows",
          remaining == 0,
          f"{sum(n for _, n in counts)} seed rows in "
          f"{len(counts)} tables: "
          f"{[(f'{s.schema}.{s.table}', n) for s, n in counts][:10]}")
    FACTS["subscriber_seed_rows_removed"] = sum(n for _, n in counts)


def replication_round(specs: list[TableSpec], lease_token: str) -> dict:
    repl = dynamic_creds("rout-replicator", lease_token)
    check("replicator dynamic lease_duration=900",
          repl["lease_duration"] == 900)
    ruser, rpw = repl["data"]["username"], repl["data"]["password"]
    issue_cert("rout-db-client", ruser, 900, "client-replicator",
               token=lease_token)
    # The subscriber apply worker (postgres, uid 70) reads this key
    # through the subscription conninfo: same ownership rule as
    # the server key.
    (TLS / "client-replicator.key").chmod(0o600)
    run(["sudo", "chown", "70:70", str(TLS / "client-replicator.key")],
        check_rc=False, timeout=30)
    ok, out = network_connect(
        DST, SRC, ruser, rpw, "client-replicator",
        sql="SELECT ssl || ':' || coalesce(client_dn, 'none') "
            "FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
    check("replicator mtls+scram-plus valid", ok and ruser in out, out)

    engine = Engine(tables=specs, execute=executor)
    engine.preflight({
        "wal_level": scalar(SRC, "SHOW wal_level"),
        "large_objects": int(scalar(
            SRC, "SELECT count(*) FROM pg_largeobject_metadata")),
        "unlogged_tables": [r[0] for r in psql(SRC, """
            SELECT n.nspname || '.' || c.relname FROM pg_class c
              JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE c.relkind = 'r' AND c.relpersistence = 'u'
               AND n.nspname NOT IN ('pg_catalog', 'information_schema')""")],
        "tables_without_pk": [f"{s.schema}.{s.table}:d"
                              for s in specs if not s.pk_columns],
    })
    conninfo = (
        f"host={SRC} port=5432 dbname=rout user={ruser} "
        f"password={rpw} sslmode=verify-full "
        "sslrootcert=/run/tls/ca.crt "
        "sslcert=/run/tls/client-replicator.crt "
        "sslkey=/run/tls/client-replicator.key channel_binding=require")

    def substituting(side: str, sql: str):
        return executor(side, sql.replace(
            "${NEON_EXIT_PUBLISHER_CONNINFO}", conninfo))

    engine.execute = substituting
    prepare_subscriber(specs)
    engine.start_replication()
    check("publication names all tables explicitly",
          int(scalar(SRC, "SELECT count(*) FROM pg_publication_tables "
                          "WHERE pubname = 'rout_neon_exit'")) == len(specs),
          f"{len(specs)} tables")

    stop = threading.Event()
    counters: dict = {}
    threads = write_load(stop, counters)
    wait_initial_sync(len(specs))
    time.sleep(15)  # streaming under load
    check("write load ran without writer errors",
          not any(isinstance(k, str) and k.startswith("error")
                  for k in counters), json.dumps(counters))
    batches = sum(v for k, v in counters.items() if isinstance(v, int))
    check("write load volume (real tables)", batches >= 40,
          f"{batches} batches")

    samples = []
    for _ in range(3):
        samples.append(lag_sample())
        time.sleep(1)
    engine.assert_lag_gate(samples)
    check("lag gate <1s x3 under load", True, str(samples))

    stop.set()
    for t in threads:
        t.join(timeout=60)
    psql(SRC, "INSERT INTO public.profile_visits (handle, path) "
              "VALUES ('freeze-sentinel', '/freeze')")
    drain = engine.drain(
        publisher_lsn=lambda: scalar(SRC, "SELECT pg_current_wal_lsn()::text"),
        subscriber_state=lambda: (
            scalar(DST, "SELECT latest_end_lsn::text "
                        "FROM pg_stat_subscription LIMIT 1"), 0.0))
    check("drain <5s after freeze", drain < 5.0, f"{drain:.3f}s")

    source_rows = export_rows(executor, "publisher", specs)
    target_rows = export_rows(executor, "subscriber", specs)
    engine.verify(source_rows, target_rows)
    check("merkle 0 drift over all tables/rows", True,
          f"{engine.snapshot_source.total_rows} rows "
          f"root {engine.snapshot_source.global_root[:16]}")

    seq_map = psql(DST, """
        SELECT sn.nspname, s.relname, tn.nspname, t.relname, a.attname
          FROM pg_class s
          JOIN pg_namespace sn ON sn.oid = s.relnamespace
          JOIN pg_depend d ON d.objid = s.oid AND d.deptype = 'a'
          JOIN pg_class t ON t.oid = d.refobjid
          JOIN pg_namespace tn ON tn.oid = t.relnamespace
          JOIN pg_attribute a ON a.attrelid = t.oid
                             AND a.attnum = d.refobjsubid
         WHERE s.relkind = 'S'
           AND sn.nspname NOT IN ('pg_catalog', 'information_schema')
         ORDER BY 1, 2""")
    seq_results = []
    for s_schema, s_name, t_schema, t_name, pk in seq_map:
        for stmt in sequence_sync_sql(t_schema, t_name, pk, s_name):
            stmt = stmt.replace(f'"{t_schema}"."{s_name}"',
                                f'"{s_schema}"."{s_name}"')
            rows = psql(DST, stmt)
            if rows and rows[0] and rows[0][0] in ("ok", "FAIL"):
                seq_results.append((f"{s_schema}.{s_name}", rows[0][0]))
    engine.assert_sequences(seq_results)
    check("all sequences > max(pk) after sync", True, str(seq_results))

    verdict = engine.ready()
    check("engine READY", verdict["state"] == "ready")
    FACTS["replication"] = {
        "tables": len(specs), "rows": engine.snapshot_source.total_rows,
        "global_root": engine.snapshot_source.global_root,
        "drain_seconds": round(drain, 3), "lag_samples": samples,
        "write_batches": batches, "sequences": [s for s, _ in seq_results],
    }

    original = scalar(SRC, "SELECT handle FROM public.profile_visits "
                           "WHERE id = (SELECT min(id) "
                           "FROM public.profile_visits)")
    min_id = scalar(DST, "SELECT min(id) FROM public.profile_visits")
    psql(DST, f"UPDATE public.profile_visits SET handle = 'tampered' "
              f"WHERE id = {min_id}")
    all_tables = [t.key for t in specs]
    try:
        verify_zero_drift(build_snapshot(source_rows, all_tables),
                          build_snapshot(
                              export_rows(executor, "subscriber", specs),
                              all_tables))
        check("tamper detected by merkle verifier", False, "no drift raised")
    except ValueError as exc:
        check("tamper detected by merkle verifier", True, str(exc)[:200])
    psql(DST, "UPDATE public.profile_visits SET handle = "
              f"'{original.replace(chr(39), chr(39) * 2)}' WHERE id = {min_id}")
    verify_zero_drift(build_snapshot(source_rows, all_tables),
                      build_snapshot(export_rows(executor, "subscriber", specs),
                                     all_tables))
    check("restored target back to 0 drift", True)
    return {"engine": engine, "repl_lease": repl["lease_id"],
            "repl_user": ruser, "conninfo": conninfo}


def abort_drill(specs: list[TableSpec], conninfo: str) -> None:
    for side, sql in rollback_sql():
        executor(side, sql)
    check("post-ready rollback dropped subscription/publication",
          scalar(DST, "SELECT count(*) FROM pg_subscription "
                      "WHERE subname = 'rout_neon_exit_sub'") == "0"
          and scalar(SRC, "SELECT count(*) FROM pg_publication "
                          "WHERE pubname = 'rout_neon_exit'") == "0")

    # Second round on the real schema without truncating the target
    # (security_audit_logs refuses TRUNCATE by design): copy_data is
    # disabled for the drill only; the drain/rollback path under
    # test is identical.
    def substituting(side: str, sql: str):
        sql = sql.replace("${NEON_EXIT_PUBLISHER_CONNINFO}", conninfo)
        sql = sql.replace("copy_data = true", "copy_data = false")
        return executor(side, sql)

    engine2 = Engine(tables=specs, execute=substituting)
    engine2.preflight({"wal_level": "logical", "large_objects": 0,
                       "unlogged_tables": [], "tables_without_pk": []})
    engine2.start_replication()
    wait_initial_sync(len(specs), timeout=120)
    psql(DST, "ALTER SUBSCRIPTION rout_neon_exit_sub DISABLE")
    psql(SRC, "INSERT INTO public.profile_visits (handle, path) "
              "VALUES ('stuck-sentinel', '/stuck')")
    try:
        engine2.drain(
            publisher_lsn=lambda: scalar(
                SRC, "SELECT pg_current_wal_lsn()::text"),
            subscriber_state=lambda: (
                scalar(DST, "SELECT coalesce(latest_end_lsn::text, '0/0') "
                            "FROM pg_stat_subscription LIMIT 1"), 999.0),
            budget=2.0)  # shrunk for the drill; runbook budget is 5s
        check("abort drill drain refused", False, "drain succeeded")
    except ExitAbort as exc:
        check("abort drill drain refused (budget, fail-closed)",
              True, str(exc)[:200])
    abort_verdict = engine2.abort("ci abort drill: apply disabled")
    check("abort state", abort_verdict["state"] == "aborted")
    check("rollback dropped subscription/slot/publication",
          scalar(DST, "SELECT count(*) FROM pg_subscription "
                      "WHERE subname = 'rout_neon_exit_sub'") == "0"
          and scalar(SRC, "SELECT count(*) FROM pg_publication "
                          "WHERE pubname = 'rout_neon_exit'") == "0"
          and scalar(SRC, "SELECT count(*) FROM pg_replication_slots "
                          "WHERE slot_name = 'rout_neon_exit_slot'") == "0")
    psql(SRC, "INSERT INTO public.profile_visits (handle, path) "
              "VALUES ('alive-sentinel', '/alive')")
    check("publisher writable after R1 rollback (neon stays live)", True)
    FACTS["abort_drill"] = "pass"


def cleanup() -> None:
    if os.environ.get("EXIT_KEEP_CONTAINERS") == "1":
        return
    for container in (SRC, DST, BAO):
        run(["docker", "rm", "-f", container], check_rc=False, timeout=60)
    run(["docker", "network", "rm", NET], check_rc=False, timeout=60)


def main() -> int:
    started = time.monotonic()
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    cleanup()
    docker("network", "create", NET)
    try:
        start_openbao()
        start_pg()
        replay(SRC, 54332)
        replay(DST, 54333)
        specs = assert_real_schema(catalog(SRC), catalog(DST))

        configure_database_engine()
        lease_token = approle_token("rout-db-lease")
        auth_matrix(lease_token)
        policy_negatives(lease_token)

        seed_publisher()
        # Key creation belongs to the provision/shred role; the app
        # role is read-only on keys (an update grant would also
        # match /config and /rotate through glob prefix matching).
        app_token = approle_token("rout-zkdb-app")
        shred_token = approle_token("rout-zkdb-shred")
        status, _ = bao.call(
            "POST", f"transit/keys/rout-user-{ZK_USER}",
            {"type": "aes256-gcm96", "derived": True,
             "deletion_allowed": True, "exportable": False,
             "allow_plaintext_backup": False}, token=app_token)
        check("transit app cannot create user keys", status == 403,
              str(status))
        status, _ = bao.call(
            "POST", f"transit/keys/rout-user-{ZK_USER}",
            {"type": "aes256-gcm96", "derived": True,
             "deletion_allowed": True, "exportable": False,
             "allow_plaintext_backup": False}, token=shred_token)
        check("transit provision/shred role creates user key",
              status in (200, 204), str(status))
        bao.must("POST", f"transit/keys/rout-user-{ZK_USER}/config",
                 {"deletion_allowed": True}, token=shred_token)
        probe = bao.must("GET", f"transit/keys/rout-user-{ZK_USER}",
                         token=app_token)["data"]
        check("transit app reads key metadata, properties exact",
              probe["exportable"] is False
              and probe["allow_plaintext_backup"] is False
              and probe["derived"] is True
              and probe["deletion_allowed"] is True,
              json.dumps({k: probe.get(k) for k in
                          ("derived", "deletion_allowed", "exportable",
                           "allow_plaintext_backup", "type",
                           "latest_version")}))
        zk_phase("provision",
                 f"postgresql://postgres:"
                 f"{urllib.parse.quote(OWNER_PW, safe='')}"
                 "@localhost:54332/rout",
                 "client-postgres")
        key = bao.must("GET", f"transit/keys/rout-user-{ZK_USER}")["data"]
        check("per-user transit key properties",
              key["deletion_allowed"] is True and key["exportable"] is False
              and key["allow_plaintext_backup"] is False
              and key["derived"] is True and key["latest_version"] == 1)

        round1 = replication_round(specs, lease_token)

        bao.must("POST", f"transit/keys/rout-user-{ZK_USER}/rotate", {})
        key = bao.must("GET", f"transit/keys/rout-user-{ZK_USER}")["data"]
        check("per-user transit key rotated to v2",
              key["latest_version"] == 2)
        runtime = dynamic_creds("rout-runtime-app", lease_token)
        ruser, rpw = runtime["data"]["username"], runtime["data"]["password"]
        issue_cert("rout-db-client", ruser, 900, "client-dynamic-zk",
                   token=lease_token)
        zk_phase("activate",
                 f"postgresql://{urllib.parse.quote(ruser, safe='')}:"
                 f"{urllib.parse.quote(rpw, safe='')}@localhost:54333/rout",
                 "client-dynamic-zk")
        status, _ = bao.call("GET", f"transit/keys/rout-user-{ZK_USER}")
        check("transit key destroyed (404 read-back)", status == 404,
              str(status))
        FACTS["zk"] = {"provision": "pass", "rewrap_v1_to_v2": "pass",
                       "crypto_shred": "pass"}
        bao.must("POST", "sys/leases/revoke",
                 {"lease_id": runtime["lease_id"]}, token=lease_token)

        abort_drill(specs, round1["conninfo"])
        bao.must("POST", "sys/leases/revoke",
                 {"lease_id": round1["repl_lease"]}, token=lease_token)
        check("replicator role gone after lease revoke",
              scalar(SRC, "SELECT count(*) FROM pg_roles WHERE rolname = "
                          f"'{round1['repl_user']}'") == "0")

        verdict = {"state": "ready", "facts": FACTS,
                   "elapsed_seconds": round(time.monotonic() - started, 1)}
        VERDICT_PATH.parent.mkdir(parents=True, exist_ok=True)
        VERDICT_PATH.write_text(json.dumps(verdict, indent=2))
        print(json.dumps(verdict, indent=2))
        print("NEON-EXIT HARNESS PASS")
        return 0
    except BaseException:
        for container in (BAO, SRC, DST):
            logs = run(["docker", "logs", "--tail", "30", container],
                       check_rc=False, timeout=60)
            tail = redact((logs.stdout + logs.stderr)[-2500:])
            tail = "\n".join(line for line in tail.splitlines()
                             if "Unseal Key" not in line
                             and "Root Token" not in line)
            print(f"--- {container} logs tail ---\n{tail}", flush=True)
        raise
    finally:
        cleanup()


if __name__ == "__main__":
    sys.exit(main())
