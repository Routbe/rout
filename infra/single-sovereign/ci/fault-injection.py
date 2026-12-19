#!/usr/bin/env python3
"""ADR-13 fault injection against the REAL edge snippet.

Extracts the `(rout_proxy)` snippet verbatim from the production
Caddyfile, serves it with a real Caddy 2.10.2 (CADDY_BIN, `caddy` on
PATH, or the pinned compose image via docker --network host), and
injects real faults into real upstream processes:

1. healthy passthrough + proxy-image returns real PNG bytes, never an
   image/svg+xml placeholder (both hosts);
2. SIGKILL of the upstream mid-login-request -> structured JSON 503,
   bounded, never raw HTML;
3. half-TCP: upstream RSTs mid-headers -> same JSON contract;
4. stalled upstream (edge analogue of a slow DB lock: headers never
   arrive) -> response_header_timeout bound -> same JSON contract.
   This proves the edge bound, NOT real Neon lock behaviour;
5. upstream dead: page route -> standalone 503 HTML with strict
   headers and zero external references; API + proxy-image -> JSON,
   never SVG.

Expired-OTP-across-drain is covered at the app boundary in
src/lib/auth-degradation.test.ts (OTP-send mutation refused while
DRAINING, so no mail is sent and no expiry is extended); a real
mailbox OTP e2e across a production drain stays a staging gate.
"""
import http.client
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
CADDY_IMAGE = ("caddy:2.10.2-alpine@sha256:"
               "d8c17a862962def15cde69863a3a463f25a2664942eafd7bdbf050e9c3116b83")
EDGE_PORT = 18080
ROUT_UPSTREAM = 13000
ADMIN_UPSTREAM = 13001
PNG = b"\x89PNG\r\n\x1a\n" + b"rout-real-image-bytes" * 4

FAILURES = []


def check(name, fn):
    try:
        fn()
        print(f"ok {name}", flush=True)
    except Exception as exc:  # noqa: BLE001
        FAILURES.append(name)
        print(f"FAIL {name}: {exc}", flush=True)


def extract_snippet(caddyfile_text):
    start = caddyfile_text.index("(rout_proxy) {")
    depth = 0
    for i in range(start, len(caddyfile_text)):
        if caddyfile_text[i] == "{":
            depth += 1
        elif caddyfile_text[i] == "}":
            depth -= 1
            if depth == 0:
                return caddyfile_text[start:i + 1]
    raise AssertionError("rout_proxy snippet not closed")


def test_caddyfile():
    snippet = extract_snippet((ROOT / "Caddyfile").read_text())
    return f"""{{
\tadmin off
\tauto_https off
}}
{snippet}
http://rout.be:{EDGE_PORT} {{
\timport rout_proxy 127.0.0.1:{ROUT_UPSTREAM}
}}
http://rout.dlp.li:{EDGE_PORT} {{
\timport rout_proxy 127.0.0.1:{ADMIN_UPSTREAM}
}}
"""


def start_caddy(config_path):
    env = dict(os.environ, ROUT_UPSTREAM_RESPONSE_HEADER_TIMEOUT="2s",
               ACME_EMAIL="ci@example.invalid")
    binary = os.environ.get("CADDY_BIN") or shutil.which("caddy")
    if binary:
        return subprocess.Popen(
            [binary, "run", "--config", str(config_path), "--adapter", "caddyfile"],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if shutil.which("docker"):
        return subprocess.Popen(
            ["docker", "run", "--rm", "--network", "host",
             "-e", "ROUT_UPSTREAM_RESPONSE_HEADER_TIMEOUT=2s",
             "-e", "ACME_EMAIL=ci@example.invalid",
             "-v", f"{config_path}:/etc/caddy/Caddyfile:ro",
             CADDY_IMAGE, "caddy", "run", "--config", "/etc/caddy/Caddyfile",
             "--adapter", "caddyfile"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    raise AssertionError("no caddy binary and no docker available")


UPSTREAM_SRC = r"""
import socket, sys, threading, time
port, mode = int(sys.argv[1]), sys.argv[2]
PNG = b"\x89PNG\r\n\x1a\n" + b"rout-real-image-bytes" * 4
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(16)
def handle(conn):
    try:
        req = b""
        while b"\r\n\r\n" not in req:
            chunk = conn.recv(4096)
            if not chunk: return
            req += chunk
        # Read the full body before deciding: headers and body may
        # arrive in separate packets (CI race that returned 200).
        head, _, body = req.partition(b"\r\n\r\n")
        length = 0
        for line in head.split(b"\r\n")[1:]:
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":",1)[1])
        while len(body) < length:
            chunk = conn.recv(4096)
            if not chunk: break
            body += chunk
        req = head + b"\r\n\r\n" + body
        path = req.split(b" ")[1].decode()
        if mode == "hang" or (mode == "healthy" and "sign-in" in path and b"hang" in req):
            time.sleep(30); return
        if mode == "rst":
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Len")
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
            conn.close(); return
        if mode == "stall":
            time.sleep(10)
        if "proxy-image" in path:
            body, ctype = PNG, "image/png"
        else:
            body, ctype = b'{"ok":true}', "application/json"
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: " + ctype.encode() +
                     b"\r\nContent-Length: " + str(len(body)).encode() +
                     b"\r\nConnection: close\r\n\r\n" + body)
    except OSError:
        pass
    finally:
        try: conn.close()
        except OSError: pass
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
"""


def start_upstream(port, mode):
    proc = subprocess.Popen([sys.executable, "-c", UPSTREAM_SRC, str(port), mode],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return proc
        except OSError:
            time.sleep(0.1)
    proc.kill()
    raise AssertionError(f"upstream {port} never listened")


def request(host, method, path, body=None, timeout=15):
    conn = http.client.HTTPConnection("127.0.0.1", EDGE_PORT, timeout=timeout)
    start = time.time()
    conn.request(method, path, body=body, headers={"host": host})
    resp = conn.getresponse()
    data = resp.read()
    elapsed = time.time() - start
    headers = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, headers, data, elapsed


def assert_json_contract(status, headers, data, elapsed, bound=10):
    assert status == 503, f"status {status} body {data[:200]!r}"
    assert "application/json" in headers.get("content-type", ""), headers
    assert headers.get("cache-control") == "no-store", headers
    assert headers.get("retry-after") == "30", headers
    body = json.loads(data)
    assert set(body) == {"state", "error_code", "drain_deadline",
                         "retry_after_seconds", "retryable"}, body
    assert body["state"] == "MAINTENANCE", body
    assert body["error_code"] == "upstream_unavailable", body
    assert body["retryable"] is True and body["retry_after_seconds"] == 30, body
    assert elapsed < bound, f"took {elapsed:.1f}s, bound {bound}s"


def main():
    with tempfile.TemporaryDirectory() as td:
        config = pathlib.Path(td) / "Caddyfile"
        config.write_text(test_caddyfile())
        caddy = start_caddy(config)
        upstreams = []
        try:
            # Wait for the edge itself (upstream dead -> contract page).
            deadline = time.time() + 30
            while True:
                try:
                    request("rout.be", "GET", "/", timeout=3)
                    break
                except OSError:
                    if time.time() > deadline:
                        raise AssertionError("caddy edge never came up")
                    time.sleep(0.25)

            def dead_upstream_contract():
                status, headers, data, elapsed = request(
                    "rout.be", "POST", "/api/auth/sign-in/email-otp", body=b"{}")
                assert_json_contract(status, headers, data, elapsed)
                status, headers, data, elapsed = request("rout.be", "GET", "/")
                assert status == 503, status
                assert "text/html" in headers.get("content-type", ""), headers
                assert "default-src 'none'" in headers.get("content-security-policy", ""), headers
                assert headers.get("x-content-type-options") == "nosniff", headers
                assert headers.get("referrer-policy") == "no-referrer", headers
                assert headers.get("cache-control") == "no-store", headers
                assert b"data-rout-maintenance" in data, data[:200]
                assert b"http://" not in data and b"https://" not in data, data[:200]
                assert b"<script" not in data and b"<form" not in data, data[:200]
                # proxy-image with dead upstream: JSON, never SVG placeholder.
                status, headers, data, elapsed = request(
                    "rout.dlp.li", "GET", "/api/public/proxy-image?u=x")
                assert_json_contract(status, headers, data, elapsed)
                assert b"svg" not in headers.get("content-type", "").encode(), headers

            check("dead_upstream_contract", dead_upstream_contract)

            def healthy_and_proxy_image():
                upstreams.append(start_upstream(ROUT_UPSTREAM, "healthy"))
                upstreams.append(start_upstream(ADMIN_UPSTREAM, "healthy"))
                for host in ("rout.be", "rout.dlp.li"):
                    status, headers, data, _ = request(host, "GET", "/api/auth/get-session")
                    assert status == 200 and json.loads(data) == {"ok": True}, (status, data)
                    status, headers, data, _ = request(
                        host, "GET", "/api/public/proxy-image?u=real")
                    assert status == 200, status
                    assert headers.get("content-type") == "image/png", headers
                    assert data == PNG, data[:60]

            check("healthy_and_proxy_image_both_hosts", healthy_and_proxy_image)

            def sigkill_mid_login():
                # Rout upstream hangs on the login POST; SIGKILL it
                # mid-request. Client must get the JSON contract.
                result = {}

                def do_request():
                    try:
                        result["r"] = request(
                            "rout.be", "POST", "/api/auth/sign-in/email-otp",
                            body=b'{"hang":true}', timeout=20)
                    except Exception as exc:  # noqa: BLE001
                        result["error"] = exc

                thread = threading.Thread(target=do_request)
                thread.start()
                time.sleep(1.0)
                upstreams[0].kill()  # SIGKILL
                upstreams[0].wait()
                thread.join(timeout=20)
                assert "r" in result, result.get("error")
                assert_json_contract(*result["r"])

            check("sigkill_mid_login", sigkill_mid_login)

            def rst_mid_headers():
                upstreams[0] = start_upstream(ROUT_UPSTREAM, "rst")
                status, headers, data, elapsed = request(
                    "rout.be", "POST", "/api/auth/sign-in/email-otp", body=b"{}")
                assert_json_contract(status, headers, data, elapsed)
                upstreams[0].kill(); upstreams[0].wait()

            check("half_tcp_rst_mid_headers", rst_mid_headers)

            def stalled_upstream_bounded():
                upstreams[0] = start_upstream(ROUT_UPSTREAM, "stall")
                status, headers, data, elapsed = request(
                    "rout.be", "POST", "/api/auth/sign-in/email-otp", body=b"{}",
                    timeout=20)
                # 2s response_header_timeout in the test env (60s prod).
                assert_json_contract(status, headers, data, elapsed, bound=8)
                upstreams[0].kill(); upstreams[0].wait()

            check("stalled_upstream_bounded", stalled_upstream_bounded)
        finally:
            for proc in upstreams:
                try:
                    proc.kill()
                except Exception:  # noqa: BLE001
                    pass
            caddy.terminate()
            try:
                caddy.wait(timeout=10)
            except subprocess.TimeoutExpired:
                caddy.kill()
    if FAILURES:
        print(f"fault_injection_failed {FAILURES}")
        return 1
    print("fault_injection_ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
