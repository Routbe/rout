"""Live edge probe: real Envoy + real Caddy containers, digest-pinned.

CI only (needs docker). For each edge, in order, fail-closed:
  1. `<binary> validate` on the rendered probe config (render_ci.py).
  2. Start the container (host network, fixture certs, unix-socket
     upstreams served by this script) and probe over real TLS 1.3:
     - rout.be: 200 from upstream, Private-Token / X-Forwarded-For /
       X-Real-Ip sent by the client must NOT reach the upstream.
     - rout.dlp.li without a client certificate: handshake must fail.
     - rout.dlp.li with the fixture client certificate: 200.
  3. Access logs must contain zero IP addresses (soak.zero_ip_scan).

Honest limits: PQ group (X25519MLKEM768) wire negotiation and the HTTP/3
data plane are NOT probed here -- the runner's TLS client may not support
either; config acceptance by the pinned binaries is proven, negotiation is
a staging probe (RUNBOOK). Images must be digest-pinned (@sha256:...);
a floating tag is refused before docker is even invoked.
"""
import argparse, http.client, json, os, socket, ssl, subprocess, sys
import threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import soak  # zero_ip_scan

CHECKS = []


def check(name, ok, detail=""):
    CHECKS.append({"check": name, "ok": bool(ok), "detail": detail})
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}".rstrip())
    if not ok:
        raise SystemExit(f"FATAL edge probe: {name} {detail}")


def docker(*args, timeout=120):
    return subprocess.run(["docker", *args], capture_output=True,
                          text=True, timeout=timeout)


def upstream(sock_path, label):
    """Tiny HTTP/1.1 echo server on a unix socket (headers as JSON)."""
    os.makedirs(os.path.dirname(sock_path), exist_ok=True)
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    os.chmod(sock_path, 0o777)
    srv.listen(16)

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                data = b""
                while b"\r\n\r\n" not in data and len(data) < 65536:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                headers = {}
                for line in data.decode("latin1").split("\r\n")[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        headers[k.strip().lower()] = v.strip()
                body = json.dumps({"upstream": label,
                                   "headers": headers}).encode()
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: "
                             b"application/json\r\nContent-Length: "
                             + str(len(body)).encode()
                             + b"\r\nConnection: close\r\n\r\n" + body)
    threading.Thread(target=serve, daemon=True).start()
    return srv


def tls_get(port, sni, ca, client=None, headers=None):
    ctx = ssl.create_default_context(cafile=ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if client:
        ctx.load_cert_chain(client[0], client[1])
    raw = socket.create_connection(("127.0.0.1", port), timeout=10)
    tls = ctx.wrap_socket(raw, server_hostname=sni)
    version = tls.version()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.sock = tls
    conn.request("GET", "/probe", headers={"Host": sni, **(headers or {})})
    resp = conn.getresponse()
    body = resp.read().decode()
    conn.close()
    return resp.status, version, body


def wait_port(port, container, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2):
                return True
        except OSError:
            time.sleep(0.5)
    logs = docker("logs", container).stdout[-3000:]
    raise SystemExit(f"FATAL: {container} never listened on {port}\n{logs}")


def probe_edge(label, public_port, admin_port, fixtures):
    ca = os.path.join(fixtures, "ca.pem")
    client = (os.path.join(fixtures, "client/cert.pem"),
              os.path.join(fixtures, "client/key.pem"))
    status, version, body = tls_get(
        public_port, "rout.be", ca,
        headers={"Private-Token": "probe-token",
                 "X-Forwarded-For": "203.0.113.7",
                 "X-Real-Ip": "203.0.113.7"})
    check(f"{label} rout.be TLS1.3 200", status == 200 and version == "TLSv1.3",
          f"status={status} tls={version}")
    seen = json.loads(body)["headers"]
    for h in ("private-token", "x-forwarded-for", "x-real-ip"):
        check(f"{label} strips {h}", h not in seen, f"upstream saw {sorted(seen)}")
    try:
        tls_get(admin_port, "rout.dlp.li", ca)
        check(f"{label} admin without client cert refused", False,
              "handshake unexpectedly succeeded")
    except (ssl.SSLError, ConnectionResetError, OSError) as e:
        check(f"{label} admin without client cert refused", True,
              type(e).__name__)
    status, version, _ = tls_get(admin_port, "rout.dlp.li", ca, client=client)
    check(f"{label} admin mTLS 200", status == 200 and version == "TLSv1.3",
          f"status={status} tls={version}")


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--fixtures", required=True)
    a.add_argument("--out", required=True)
    a.add_argument("--envoy-image", required=True)
    a.add_argument("--caddy-image", required=True)
    args = a.parse_args()
    fixtures, out = os.path.abspath(args.fixtures), os.path.abspath(args.out)
    for img in (args.envoy_image, args.caddy_image):
        if "@sha256:" not in img:
            print(f"FATAL: image not digest-pinned: {img}", file=sys.stderr)
            return 2
    run_dir = os.path.join(out, "run")
    upstream(os.path.join(run_dir, "rout-app/app.sock"), "rout-app")
    upstream(os.path.join(run_dir, "rout-admin/app.sock"), "rout-admin")
    for d in (os.path.join(out, "logs"), os.path.join(out, "envoy-admin"),
              os.path.join(run_dir, "rout-app"),
              os.path.join(run_dir, "rout-admin")):
        os.makedirs(d, exist_ok=True)
        os.chmod(d, 0o777)
    # Pre-create log files world-writable: containers run as root/envoy
    # and would otherwise leave 0600 logs the probe cannot scan.
    for log in ("access.log", "access-h3.log", "caddy.log"):
        lp = os.path.join(out, "logs", log)
        open(lp, "a").close()
        os.chmod(lp, 0o666)
    mounts = ["-v", f"{fixtures}:{fixtures}:ro", "-v", f"{out}:{out}",
              "-v", f"{run_dir}/rout-app:/run/rout-app",
              "-v", f"{run_dir}/rout-admin:/run/rout-admin"]
    containers = []
    try:
        # --- Envoy: validate, then live probe ---
        r = docker("run", "--rm", "--platform", "linux/amd64", *mounts,
                   args.envoy_image, "envoy", "--mode", "validate",
                   "-c", f"{out}/envoy-ci.yaml")
        check("envoy validate", r.returncode == 0,
              (r.stdout + r.stderr)[-500:])
        r = docker("run", "-d", "--name", "rehearsal-envoy",
                   "--platform", "linux/amd64", "--network", "host",
                   *mounts, args.envoy_image, "envoy",
                   "-c", f"{out}/envoy-ci.yaml", "--disable-hot-restart")
        check("envoy start", r.returncode == 0, r.stderr[-500:])
        containers.append("rehearsal-envoy")
        wait_port(18443, "rehearsal-envoy")
        probe_edge("envoy", 18443, 18444, fixtures)
        docker("stop", "rehearsal-envoy")
        containers.remove("rehearsal-envoy")
        path = os.path.join(out, "logs", "access.log")
        check("envoy access.log written",
              os.path.exists(path) and os.path.getsize(path) > 0, path)
        hits = soak.zero_ip_scan(path)
        check("envoy access.log zero-IP", hits == [], f"hits={hits[:3]}")

        # --- Caddy: validate, then live probe ---
        r = docker("run", "--rm", "--platform", "linux/amd64", *mounts,
                   "-e", f"HOME={out}", "-e", f"XDG_DATA_HOME={out}/caddy-data",
                   args.caddy_image, "caddy", "validate",
                   "--config", f"{out}/Caddyfile.ci", "--adapter", "caddyfile")
        check("caddy validate", r.returncode == 0,
              (r.stdout + r.stderr)[-500:])
        r = docker("run", "-d", "--name", "rehearsal-caddy",
                   "--platform", "linux/amd64", "--network", "host",
                   *mounts, "-e", f"HOME={out}",
                   "-e", f"XDG_DATA_HOME={out}/caddy-data",
                   args.caddy_image, "caddy", "run",
                   "--config", f"{out}/Caddyfile.ci", "--adapter", "caddyfile")
        check("caddy start", r.returncode == 0, r.stderr[-500:])
        containers.append("rehearsal-caddy")
        wait_port(18453, "rehearsal-caddy")
        probe_edge("caddy", 18453, 18454, fixtures)
        docker("stop", "rehearsal-caddy")
        containers.remove("rehearsal-caddy")
        path = os.path.join(out, "logs", "caddy.log")
        check("caddy log written",
              os.path.exists(path) and os.path.getsize(path) > 0, path)
        hits = soak.zero_ip_scan(path)
        check("caddy log zero-IP", hits == [], f"hits={hits[:3]}")
    finally:
        for c in containers:
            docker("rm", "-f", c)
    print(json.dumps({"decision": "GO", "checks": CHECKS}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
