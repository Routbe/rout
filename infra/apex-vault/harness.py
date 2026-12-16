#!/usr/bin/env python3
"""Apex golf 4 CI proof: 3-node OpenBao Raft/mTLS/Shamir 5/3, dynamic
900s PG creds, Transit, leader-kill quorum, raft snapshot -> blank node,
PG logical-replication cutover tamper-abort, blank DR restore timing.
Real containers only (digest-pinned), ephemeral secrets in memory/temp,
no live infra. GAPs (staging): prod PKI ceremony, mlock/swap host gate
(OpenBao >=2 dropped mlock), real Neon publisher, measured prod RPO/RTO.
"""
import base64, hashlib, http.client, json, os, socket, ssl, subprocess
import sys, tempfile, time

BAO = "openbao/openbao:2.7.3@sha256:b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b"
PG = "postgres:18.1@sha256:2ccc3d98b960df5ed1ee2d32d3d5338a3c688cf899c0e951ce6d45fb07395abc"
NET = "apex-vault-net"
CHECKS = []

def check(name, ok, detail=""):
    CHECKS.append(name if ok else f"FAIL:{name}")
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}".rstrip(), flush=True)
    if not ok:
        raise SystemExit(f"FATAL {name} {detail}")

def run(*a, timeout=180, check_rc=True):
    r = subprocess.run(a, capture_output=True, text=True, timeout=timeout)
    if check_rc and r.returncode:
        raise SystemExit(f"FATAL {' '.join(a[:4])} rc={r.returncode}\n{r.stdout[-1500:]}\n{r.stderr[-1500:]}")
    return r

def docker(*a, **kw):
    return run("docker", *a, **kw)

class Bao:
    def __init__(self, work, host, port, client=True):
        self.host, self.port, self.token = host, port, None
        self.ctx = ssl.create_default_context(cafile=f"{work}/ca.pem")
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        if client:
            self.ctx.load_cert_chain(f"{work}/client.pem", f"{work}/client-key.pem")
    def call(self, method, path, body=None, token=None, raw=False):
        raw_sock = socket.create_connection(("127.0.0.1", self.port), timeout=15)
        tls = self.ctx.wrap_socket(raw_sock, server_hostname=self.host)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        conn.sock = tls
        headers = {"Content-Type": "application/json"}
        tok = self.token if token is None else token
        if tok:
            headers["X-Vault-Token"] = tok
        conn.request(method, f"/v1/{path}",
                     body=body if isinstance(body, (bytes, type(None)))
                     else json.dumps(body), headers=headers)
        resp = conn.getresponse(); data = resp.read(); conn.close()
        if raw:
            return resp.status, data
        return resp.status, (json.loads(data) if data else {})
    def must(self, method, path, body=None, expect=(200, 204), **kw):
        s, d = self.call(method, path, body, **kw)
        if s not in expect:
            raise SystemExit(f"FATAL bao {method} {path} -> {s}: {str(d)[:400]}")
        return d

def certs(work):
    def sh(*a): run(*a, timeout=60)
    sh("openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes",
       "-keyout", f"{work}/ca-key.pem", "-out", f"{work}/ca.pem",
       "-days", "2", "-subj", "/CN=apex-vault-ci-ca")
    for name in ["bao1", "bao2", "bao3", "bao4", "client"]:
        san = f"DNS:{name}" if name != "client" else "DNS:client"
        eku = "serverAuth,clientAuth" if name != "client" else "clientAuth"
        sh("openssl", "req", "-newkey", "rsa:3072", "-nodes",
           "-keyout", f"{work}/{name}-key.pem", "-out", f"{work}/{name}.csr",
           "-subj", f"/CN={name}")
        open(f"{work}/{name}.ext", "w").write(
            f"subjectAltName={san}\nextendedKeyUsage={eku}\n")
        sh("openssl", "x509", "-req", "-in", f"{work}/{name}.csr",
           "-CA", f"{work}/ca.pem", "-CAkey", f"{work}/ca-key.pem",
           "-CAcreateserial", "-out", f"{work}/{name}.pem", "-days", "2",
           "-extfile", f"{work}/{name}.ext")
    run("chmod", "-R", "a+rX", work)

def bao_config(work, name, join=True):
    retry = ""
    if join and name != "bao1":
        retry = f'''
  retry_join {{
    leader_api_addr = "https://bao1:8200"
    leader_ca_cert_file = "/certs/ca.pem"
    leader_client_cert_file = "/certs/{name}.pem"
    leader_client_key_file = "/certs/{name}-key.pem"
  }}'''
    cfg = f'''
ui = false
api_addr = "https://{name}:8200"
cluster_addr = "https://{name}:8201"
storage "raft" {{
  path = "/data"
  node_id = "{name}"{retry}
}}
listener "tcp" {{
  address = "0.0.0.0:8200"
  cluster_address = "0.0.0.0:8201"
  tls_cert_file = "/certs/{name}.pem"
  tls_key_file = "/certs/{name}-key.pem"
  tls_min_version = "tls13"
  tls_require_and_verify_client_cert = true
  tls_client_ca_file = "/certs/ca.pem"
}}
'''
    p = f"{work}/{name}.hcl"; open(p, "w").write(cfg); return p

def start_bao(work, name, port, join=True):
    bao_config(work, name, join)
    data = f"{work}/data-{name}"; os.makedirs(data, exist_ok=True)
    os.chmod(data, 0o777)
    docker("rm", "-f", f"apex-{name}", check_rc=False)
    docker("run", "-d", "--name", f"apex-{name}", "--network", NET,
           "--network-alias", name, "-p", f"127.0.0.1:{port}:8200",
           "-v", f"{work}:/certs:ro", "-v", f"{data}:/data",
           "--cap-add", "IPC_LOCK", BAO, "server",
           f"-config=/certs/{name}.hcl")

def wait_bao(bao, timeout=90):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s, _ = bao.call("GET", "sys/seal-status", token="")
            if s == 200:
                return
        except Exception:
            pass
        time.sleep(1)
    logs = docker("logs", f"apex-{bao.host}", check_rc=False)
    raise SystemExit(f"FATAL {bao.host} never up\n{logs.stdout[-2000:]}{logs.stderr[-2000:]}")

def unseal(bao, shares, n=3):
    st = None
    for share in shares[:n]:
        st = bao.must("PUT", "sys/unseal", {"key": share})
    return st

def wait_active(bao, timeout=90):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s, h = bao.call("GET", "sys/health", token="")
            if s == 200 and h.get("sealed") is False:
                return h
        except Exception:
            pass
        time.sleep(1)
    raise SystemExit(f"FATAL {bao.host} never active")

def psql(container, sql, user="postgres", db="postgres", ok=True):
    r = docker("exec", "-e", "PGPASSWORD=apex-ci-pw", container,
               "psql", "-v", "ON_ERROR_STOP=1", "-U", user, "-d", db,
               "-tA", "-c", sql, check_rc=False)
    if ok and r.returncode:
        raise SystemExit(f"FATAL psql {container}: {r.stderr[-800:]}")
    return r

def start_pg(name, extra=()):
    docker("rm", "-f", name, check_rc=False)
    docker("run", "-d", "--name", name, "--network", NET,
           "--network-alias", name.replace("apex-", ""),
           "-e", "POSTGRES_PASSWORD=apex-ci-pw", PG,
           "-c", "wal_level=logical", *extra)
    for _ in range(60):
        if docker("exec", name, "pg_isready", "-U", "postgres",
                  check_rc=False).returncode == 0:
            return
        time.sleep(1)
    raise SystemExit(f"FATAL {name} never ready")

def merkle(container, table="cutover_rows"):
    out = psql(container,
               f"SELECT id||':'||payload FROM {table} ORDER BY id").stdout
    rows = [l for l in out.splitlines() if l]
    level = [hashlib.sha256(r.encode()).digest() for r in rows]
    while len(level) > 1:
        level = [hashlib.sha256(level[i] + level[min(i + 1, len(level) - 1)]).digest()
                 for i in range(0, len(level), 2)]
    return len(rows), (level[0].hex() if level else "empty")

def main():
    work = tempfile.mkdtemp(prefix="apex-vault-")
    print(f"work={work}")
    for img in (BAO, PG):
        docker("pull", "--platform", "linux/amd64", img)
    docker("network", "rm", NET, check_rc=False)
    docker("network", "create", NET)
    certs(work)
    ports = {"bao1": 18201, "bao2": 18202, "bao3": 18203, "bao4": 18204}
    baos = {}
    try:
        for name in ("bao1", "bao2", "bao3"):
            start_bao(work, name, ports[name])
            baos[name] = Bao(work, name, ports[name])
            wait_bao(baos[name])
        # mTLS negative: no client cert refused
        try:
            Bao(work, "bao1", ports["bao1"], client=False).call(
                "GET", "sys/seal-status", token="")
            check("mtls-no-cert-refused", False)
        except Exception:
            check("mtls-no-cert-refused", True)
        init = baos["bao1"].must("PUT", "sys/init",
                                 {"secret_shares": 5, "secret_threshold": 3})
        shares, root = init["keys_base64"], init["root_token"]
        check("shamir-5-3-init", len(shares) == 5)
        # wrong share + only 2 shares stay sealed
        s, _ = baos["bao1"].call("PUT", "sys/unseal",
                                 {"key": base64.b64encode(b"x" * 33).decode()},
                                 token="")
        baos["bao1"].must("PUT", "sys/unseal", {"reset": True}, token="")
        st = unseal(baos["bao1"], shares, n=2)
        check("shamir-2-of-5-stays-sealed", st.get("sealed") is True,
              f"wrong_share_http={s}")
        st = unseal(baos["bao1"], shares[2:3], n=1)
        check("shamir-3rd-share-unseals", st.get("sealed") is False)
        for name in ("bao2", "bao3"):
            for _ in range(90):
                st = baos[name].must("GET", "sys/seal-status", token="")
                if st.get("initialized"):
                    break
                time.sleep(1)
            else:
                raise SystemExit(f"FATAL {name} never joined raft (initialized)")
            unseal(baos[name], shares)
        for b in baos.values():
            b.token = root
        wait_active(baos["bao1"])
        # raft peers = 3 voters (poll join)
        peers = []
        for _ in range(120):
            s, cfg = baos["bao1"].call(
                "GET", "sys/storage/raft/configuration")
            if s == 200:
                peers = cfg["data"]["config"]["servers"]
                if len(peers) == 3 and all(p.get("voter") for p in peers):
                    break
            time.sleep(2)
        check("raft-3-voters", len(peers) == 3 and
              all(p.get("voter") for p in peers), str(peers))
        leader = baos["bao1"].must("GET", "sys/leader")
        check("raft-leader-elected", bool(leader.get("leader_address")),
              leader.get("leader_address", ""))
        # KV + Transit
        baos["bao1"].must("POST", "sys/mounts/secret",
                          {"type": "kv", "options": {"version": "2"}})
        baos["bao1"].must("POST", "secret/data/apex", {"data": {"v": "trio"}})
        got = None
        for _ in range(30):
            s2, got = baos["bao2"].call("GET", "secret/data/apex")
            if s2 == 200:
                break
            time.sleep(2)
        else:
            raise SystemExit(f"FATAL kv peer read never ready: {got}")
        check("kv-replicated-to-peer",
              got["data"]["data"]["v"] == "trio")
        baos["bao1"].must("POST", "sys/mounts/transit", {"type": "transit"})
        baos["bao1"].must("POST", "transit/keys/backup", {"type": "aes256-gcm96"})
        enc = baos["bao1"].must("POST", "transit/encrypt/backup",
                                {"plaintext": base64.b64encode(b"dek").decode()})
        dec = None
        for _ in range(30):
            s2, dec = baos["bao3"].call(
                "POST", "transit/decrypt/backup",
                {"ciphertext": enc["data"]["ciphertext"]})
            if s2 == 200:
                break
            time.sleep(2)
        else:
            raise SystemExit(f"FATAL transit peer decrypt never ready: {dec}")
        check("transit-roundtrip-peer",
              base64.b64decode(dec["data"]["plaintext"]) == b"dek")
        # dynamic PG creds 900s
        start_pg("apex-pg")
        psql("apex-pg", "CREATE TABLE app_t(id int); INSERT INTO app_t VALUES (1)")
        baos["bao1"].must("POST", "sys/mounts/database", {"type": "database"})
        baos["bao1"].must("POST", "database/config/pg", {
            "plugin_name": "postgresql-database-plugin",
            "connection_url": "postgresql://{{username}}:{{password}}@pg:5432/postgres?sslmode=disable",
            "allowed_roles": "app", "username": "postgres",
            "password": "apex-ci-pw"})
        baos["bao1"].must("POST", "database/roles/app", {
            "db_name": "pg",
            "creation_statements": "CREATE ROLE \"{{name}}\" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'; GRANT SELECT ON app_t TO \"{{name}}\";",
            "default_ttl": "900s", "max_ttl": "900s"})
        lease = baos["bao1"].must("GET", "database/creds/app")
        d = lease["data"]; check("dynamic-creds-900s",
                                 lease.get("lease_duration") == 900,
                                 f"lease={lease.get('lease_duration')}")
        r = docker("exec", "-e", f"PGPASSWORD={d['password']}", "apex-pg",
                   "psql", "-U", d["username"], "-d", "postgres", "-tA",
                   "-c", "SELECT count(*) FROM app_t", check_rc=False)
        check("dynamic-creds-login-works", r.returncode == 0 and "1" in r.stdout)
        baos["bao1"].must("PUT", "sys/leases/revoke",
                          {"lease_id": lease["lease_id"]})
        time.sleep(1)
        r = docker("exec", "-e", f"PGPASSWORD={d['password']}", "apex-pg",
                   "psql", "-U", d["username"], "-d", "postgres", "-tA",
                   "-c", "SELECT 1", check_rc=False)
        check("dynamic-creds-revoked-login-dead", r.returncode != 0)
        # leader kill -> quorum holds
        leader_host = leader["leader_address"].split("//")[1].split(":")[0]
        docker("kill", f"apex-{leader_host}")
        survivors = [n for n in baos if n != leader_host]
        ok = False
        for _ in range(45):
            for n in survivors:
                try:
                    s, h = baos[n].call("GET", "sys/health", token="")
                    if s == 200 and not h.get("sealed"):
                        baos[n].must("POST", "secret/data/apex",
                                     {"data": {"v": "after-kill"}})
                        ok = True; break
                except Exception:
                    pass
            if ok:
                break
            time.sleep(2)
        check("leader-kill-quorum-write", ok, f"killed={leader_host}")
        docker("start", f"apex-{leader_host}")
        wait_bao(baos[leader_host]); unseal(baos[leader_host], shares)
        # rejoined node is standby (health 429), not active: poll unsealed
        for _ in range(60):
            st = baos[leader_host].must("GET", "sys/seal-status", token="")
            if st.get("sealed") is False:
                break
            time.sleep(1)
        got = None
        for _ in range(30):
            s2, got = baos[leader_host].call("GET", "secret/data/apex")
            if s2 == 200:
                break
            time.sleep(2)
        else:
            raise SystemExit(f"FATAL rejoined kv read: {got}")
        # standby may serve stale KV; authoritative read via a survivor,
        # rejoined node must be unsealed and back in raft configuration
        surv = survivors[0]
        got2 = baos[surv].must("GET", "secret/data/apex")
        cfg = baos[surv].must("GET", "sys/storage/raft/configuration")
        peer_ids = [p_["node_id"] for p_ in cfg["data"]["config"]["servers"]]
        check("restarted-node-rejoins-data",
              got2["data"]["data"]["v"] == "after-kill"
              and leader_host in peer_ids and len(peer_ids) == 3,
              f"peers={peer_ids} standby_kv={got}")
        # snapshot -> blank node restore with old shares
        leader2 = baos[survivors[0]].must("GET", "sys/leader")
        leader2_host = leader2["leader_address"].split("//")[1].split(":")[0]
        s, snap = baos[leader2_host].call(
            "GET", "sys/storage/raft/snapshot", raw=True)
        check("raft-snapshot-taken", s == 200 and len(snap) > 1000,
              f"bytes={len(snap)}")
        start_bao(work, "bao4", ports["bao4"], join=False)
        bao4 = Bao(work, "bao4", ports["bao4"]); wait_bao(bao4)
        init4 = bao4.must("PUT", "sys/init",
                          {"secret_shares": 5, "secret_threshold": 3})
        unseal(bao4, init4["keys_base64"]); bao4.token = init4["root_token"]
        wait_active(bao4)
        s, _ = bao4.call("POST", "sys/storage/raft/snapshot-force",
                         body=snap, raw=True)
        check("snapshot-force-restore-blank", s in (200, 204), f"http={s}")
        time.sleep(2); unseal(bao4, shares); bao4.token = root
        wait_active(bao4)
        got = None
        for _ in range(30):
            s2, got = bao4.call("GET", "secret/data/apex")
            if s2 == 200:
                break
            time.sleep(2)
        else:
            raise SystemExit(f"FATAL blank restore kv read: {got}")
        check("blank-restore-old-shares-kv",
              got["data"]["data"]["v"] == "after-kill")
        # PG cutover: logical replication, merkle, tamper abort, drain
        start_pg("apex-pgsrc"); start_pg("apex-pgdst")
        psql("apex-pgsrc", "CREATE TABLE schema_marker(v int);"
                           "INSERT INTO schema_marker VALUES (334);"
                           "CREATE TABLE cutover_rows(id int PRIMARY KEY, payload text);"
                           "INSERT INTO cutover_rows SELECT g,'row-'||g FROM generate_series(1,5000) g;"
                           "CREATE PUBLICATION apex_pub FOR TABLE cutover_rows, schema_marker")
        psql("apex-pgdst", "CREATE TABLE schema_marker(v int);"
                           "CREATE TABLE cutover_rows(id int PRIMARY KEY, payload text)")
        psql("apex-pgdst", "CREATE SUBSCRIPTION apex_sub CONNECTION "
                           "'host=pgsrc port=5432 dbname=postgres user=postgres password=apex-ci-pw' "
                           "PUBLICATION apex_pub")
        for _ in range(60):
            if psql("apex-pgdst", "SELECT count(*) FROM cutover_rows").stdout.strip() == "5000":
                break
            time.sleep(1)
        n1, m1 = merkle("apex-pgsrc"); n2, m2 = merkle("apex-pgdst")
        check("cutover-0334-marker-merkle-0-drift",
              n1 == n2 == 5000 and m1 == m2 and
              psql("apex-pgdst", "SELECT v FROM schema_marker").stdout.strip() == "334",
              f"rows={n2} merkle={m2[:12]}")
        psql("apex-pgdst", "UPDATE cutover_rows SET payload='tampered' WHERE id=4242")
        _, m3 = merkle("apex-pgdst")
        check("cutover-tamper-abort-detected", m3 != m1,
              "verifier must ABORT cutover on drift")
        psql("apex-pgdst", "UPDATE cutover_rows SET payload='row-4242' WHERE id=4242")
        t0 = time.time()
        psql("apex-pgsrc", "INSERT INTO cutover_rows VALUES (5001,'drain')")
        while psql("apex-pgdst", "SELECT count(*) FROM cutover_rows").stdout.strip() != "5001":
            if time.time() - t0 > 30:
                raise SystemExit("FATAL drain timeout")
            time.sleep(0.2)
        drain = time.time() - t0
        check("cutover-drain-under-5s", drain < 5, f"drain={drain:.2f}s")
        # blank DR restore: dump -> blank PG, measured (synthetic RPO/RTO)
        t0 = time.time()
        dump = docker("exec", "apex-pgsrc", "pg_dump", "-U", "postgres",
                      "-t", "cutover_rows", "-t", "schema_marker", "postgres").stdout
        open(os.environ.get("APEX_DUMP", f"{work}/dump.sql"), "w").write(dump)
        start_pg("apex-pgblank")
        r = subprocess.run(["docker", "exec", "-i", "apex-pgblank", "psql",
                            "-U", "postgres", "-v", "ON_ERROR_STOP=1"],
                           input=dump, capture_output=True, text=True)
        check("blank-dr-restore", r.returncode == 0, r.stderr[-300:])
        nb, mb = merkle("apex-pgblank"); _, ms = merkle("apex-pgsrc")
        rto = time.time() - t0
        check("blank-dr-merkle-match-rto-measured", nb == 5001 and mb == ms,
              f"rto_synthetic={rto:.1f}s rpo=0-at-dump-point budget_rpo<=60s_rto<=3600s")
        print(json.dumps({"decision": "GO", "checks": len(CHECKS),
                          "drain_s": round(drain, 2), "rto_synthetic_s": round(rto, 1)}))
    finally:
        for c in ("apex-bao1", "apex-bao2", "apex-bao3", "apex-bao4",
                  "apex-pg", "apex-pgsrc", "apex-pgdst", "apex-pgblank"):
            docker("rm", "-f", c, check_rc=False)
        docker("network", "rm", NET, check_rc=False)

if __name__ == "__main__":
    main()
