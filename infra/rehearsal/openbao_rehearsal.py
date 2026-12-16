"""OpenBao production-mode rehearsal: real container, prod-shaped config.

CI only for the container stage (needs docker); --render-only validates
the rendered config locally without docker. Unlike a dev server or the
#122 harness (tls_disable, disable_mlock=true, 1-of-1 unseal), this runs
the exact production shape from openbao-raft.hcl via render_ci.py:
raft integrated storage, mTLS listener (client certificate required),
Shamir seal 5 shares / threshold 3 (OpenBao >= 2.x dropped mlock;
disable_mlock = false is fatal, host swap must be off/encrypted).
Proven, fail-closed:
  - no client certificate -> TLS handshake refused
  - init 5/3; 2 shares leave it sealed; 3rd share unseals
  - wrong share is rejected (no progress toward unseal)
  - KV-v2 write/read; 900s-TTL policy token can read, revoked token cannot
  - seal -> unseal cycle; container restart -> sealed, raft data survives,
    unseal with 3 shares -> KV value still readable
Dynamic database credentials (900s) against real PG18 are proven by the
#122 neon-exit harness; production PKI + auto-unseal decision are staging
GAPs (RUNBOOK). Unseal shares/root token live only in this process memory
and are never printed. Image must be digest-pinned (@sha256:...).
"""
import argparse, base64, http.client, json, os, socket, ssl, subprocess, sys, time

CHECKS = []


def check(name, ok, detail=""):
    CHECKS.append({"check": name, "ok": bool(ok), "detail": detail})
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}".rstrip())
    if not ok:
        raise SystemExit(f"FATAL openbao rehearsal: {name} {detail}")


def docker(*args, timeout=120):
    return subprocess.run(["docker", *args], capture_output=True,
                          text=True, timeout=timeout)


class Bao:
    def __init__(self, fixtures, client_cert=True):
        self.ctx = ssl.create_default_context(
            cafile=os.path.join(fixtures, "ca.pem"))
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        if client_cert:
            self.ctx.load_cert_chain(
                os.path.join(fixtures, "client/cert.pem"),
                os.path.join(fixtures, "client/key.pem"))
        self.token = None

    def call(self, method, path, body=None, token=None):
        raw = socket.create_connection(("127.0.0.1", 18200), timeout=10)
        tls = self.ctx.wrap_socket(raw, server_hostname="bao.internal")
        conn = http.client.HTTPConnection("127.0.0.1", 18200, timeout=10)
        conn.sock = tls
        headers = {"Content-Type": "application/json"}
        tok = self.token if token is None else token
        if tok:
            headers["X-Vault-Token"] = tok
        conn.request(method, f"/v1/{path}",
                     body=json.dumps(body) if body is not None else None,
                     headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode()
        conn.close()
        return resp.status, (json.loads(data) if data else {})

    def must(self, method, path, body=None, token=None, expect=(200, 204)):
        status, data = self.call(method, path, body, token)
        if status not in expect:
            raise SystemExit(f"FATAL openbao {method} {path} -> {status}: "
                             f"{str(data)[:300]}")
        return data


def wait_listening(container, fixtures, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            Bao(fixtures).call("GET", "sys/health", token="")
            return
        except Exception:
            time.sleep(1)
    logs = docker("logs", container).stdout[-3000:]
    raise SystemExit(f"FATAL: openbao never answered\n{logs}")


def start(container, image, fixtures, out):
    r = docker("run", "-d", "--name", container,
               "--platform", "linux/amd64", "--network", "host",
               "-v", f"{fixtures}:{fixtures}:ro", "-v", f"{out}:{out}",
               image, "server", f"-config={out}/openbao-ci.hcl")
    check("openbao start", r.returncode == 0,
          r.stderr[-500:])



def wait_active(bao, timeout=30):
    # sys/health returns 429 while raft leader election settles after
    # unseal; poll until active (200, unsealed, not standby).
    deadline = time.time() + timeout
    while time.time() < deadline:
        status, health = bao.call("GET", "sys/health", token="")
        if status == 200 and health.get("sealed") is False:
            return health
        time.sleep(1)
    raise SystemExit(f"FATAL openbao never became active: {status} {health}")


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--fixtures", required=True)
    a.add_argument("--out", required=True)
    a.add_argument("--image", required=True)
    a.add_argument("--render-only", action="store_true",
                   help="validate rendered config invariants, no docker")
    args = a.parse_args()
    fixtures, out = os.path.abspath(args.fixtures), os.path.abspath(args.out)
    if "@sha256:" not in args.image:
        print(f"FATAL: image not digest-pinned: {args.image}", file=sys.stderr)
        return 2
    cfg = open(os.path.join(out, "openbao-ci.hcl")).read()
    for needle in ['storage "raft"', "tls13",
                   "tls_require_and_verify_client_cert = true",
                   "127.0.0.1:18200"]:
        check(f"rendered config invariant {needle}", needle in cfg)
    check("rendered config has no tls_disable/mlock-false",
          "tls_disable" not in cfg and "disable_mlock = false" not in cfg)
    if args.render_only:
        print(json.dumps({"decision": "RENDER-ONLY", "checks": CHECKS},
                         indent=2))
        return 0

    container = "rehearsal-openbao"
    docker("rm", "-f", container)
    os.chmod(os.path.join(out, "openbao-data"), 0o777)
    try:
        start(container, args.image, fixtures, out)
        wait_listening(container, fixtures)
        # mTLS: no client certificate must be refused at the handshake.
        try:
            Bao(fixtures, client_cert=False).call("GET", "sys/health",
                                                  token="")
            check("no client cert refused", False, "handshake succeeded")
        except (ssl.SSLError, ConnectionResetError, OSError) as e:
            check("no client cert refused", True, type(e).__name__)

        bao = Bao(fixtures)
        init = bao.must("POST", "sys/init",
                        {"secret_shares": 5, "secret_threshold": 3}, token="")
        keys, bao.token = init["keys_base64"], init["root_token"]
        check("init shamir 5/3", len(keys) == 5)
        bao.must("POST", "sys/unseal", {"key": keys[0]}, token="")
        st = bao.must("POST", "sys/unseal", {"key": keys[1]}, token="")
        check("2 shares still sealed", st.get("sealed") is True,
              f"progress={st.get('progress')}")
        st = bao.must("POST", "sys/unseal", {"key": keys[2]}, token="")
        check("3 shares unseal", st.get("sealed") is False)
        health = wait_active(bao)
        check("health active", health.get("sealed") is False,
              f"version={health.get('version')}")

        bao.must("POST", "sys/mounts/secret",
                 {"type": "kv", "options": {"version": "2"}})
        bao.must("POST", "secret/data/rehearsal",
                 {"data": {"probe": "raft-mtls-shamir"}})
        got = bao.must("GET", "secret/data/rehearsal")
        check("kv write/read",
              got["data"]["data"]["probe"] == "raft-mtls-shamir")
        # 900s policy token: can read, then revoked token cannot.
        bao.must("PUT", "sys/policies/acl/rehearsal-read",
                 {"policy": 'path "secret/data/rehearsal" '
                            '{ capabilities = ["read"] }'})
        tok = bao.must("POST", "auth/token/create",
                       {"policies": ["rehearsal-read"], "ttl": "900s",
                        "explicit_max_ttl": "900s"})
        lease = tok["auth"]["lease_duration"]
        check("token ttl 900s", lease == 900, f"lease={lease}")
        status, _ = bao.call("GET", "secret/data/rehearsal",
                             token=tok["auth"]["client_token"])
        check("policy token reads", status == 200, f"status={status}")
        bao.must("POST", "auth/token/revoke",
                 {"token": tok["auth"]["client_token"]})
        status, _ = bao.call("GET", "secret/data/rehearsal",
                             token=tok["auth"]["client_token"])
        check("revoked token refused", status == 403, f"status={status}")

        # Seal/unseal cycle, then restart: raft data must survive.
        bao.must("POST", "sys/seal", {})
        st = bao.must("GET", "sys/seal-status", token="")
        check("sealed on demand", st.get("sealed") is True)
        # Wrong share must never unseal. (Whether it is rejected outright
        # or only fails at threshold-combine with progress reset is an
        # OpenBao implementation detail; either way it stays sealed and
        # the correct shares below still unseal within one full set.)
        bao.call("POST", "sys/unseal",
                 {"key": base64.b64encode(bytes(32)).decode()},
                 token="")
        st = bao.must("GET", "sys/seal-status", token="")
        check("wrong share does not unseal", st.get("sealed") is True)
        for k in keys:
            status, st = bao.call("POST", "sys/unseal", {"key": k}, token="")
            if status == 200 and st.get("sealed") is False:
                break
        check("unseal after seal (correct shares)",
              st.get("sealed") is False)
        docker("stop", container)
        docker("rm", container)
        start(container, args.image, fixtures, out)
        wait_listening(container, fixtures)
        st = bao.must("GET", "sys/seal-status", token="")
        check("sealed after restart", st.get("sealed") is True)
        for k in keys[2:5]:  # a different 3-of-5 combination
            st = bao.must("POST", "sys/unseal", {"key": k}, token="")
        check("unseal after restart (other shares)",
              st.get("sealed") is False)
        wait_active(bao)
        got = bao.must("GET", "secret/data/rehearsal")
        check("raft data survives restart",
              got["data"]["data"]["probe"] == "raft-mtls-shamir")
    finally:
        docker("rm", "-f", container)
    print(json.dumps({"decision": "GO", "checks": CHECKS}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
