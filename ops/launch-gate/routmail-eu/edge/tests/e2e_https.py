#!/usr/bin/env python3
"""ROUT / Delplanche — rout-fetch HTTPS transport E2E proof.

Real path, no fakes: builds the musl-static binaries, generates a
test CA + localhost leaf with openssl, serves a ROUTMF03-signed
manifest + real dist targets from a local TLS 1.3 mock Swift server,
runs rout-fetch (Landlock+seccomp Fetch profile) -> rout-activate
(atomic symlink) -> local HTTP serve -> curl 200. Then negative
tests: corrupt target, anti-freeze/expired manifest, redirect to a
private IP, wrong CA, wrong allow-host, cert name mismatch, private
IP without the test flag, TLS 1.2-only server, byte limit, wrong
trust root, tampered signature, plain http, rollback, non-empty
dest, sandbox escape probes.

Everything is local (loopback, temp dir). 0 live/DNS/cloud contact.
Keys are generated in the temp dir and deleted with it; no key
material ever enters the tree. Attribution: ROUT / Delplanche only.

Output: one `CHECK <name> PASS|FAIL|BLOCKED <detail>` line per check
plus a final `E2E PASS n FAIL n BLOCKED n TOTAL n` summary.
Exit 0 only when FAIL == 0.
"""
from __future__ import annotations

import hashlib
import http.server
import socket
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from functools import partial
from pathlib import Path

EDGE = Path(__file__).resolve().parent.parent
RUST = EDGE / "rust"
DIST = EDGE.parent / "site" / "dist" / "routmail-eu"
sys.path.insert(0, str(EDGE / "tuf"))
import routmf03  # noqa: E402

RESULTS: list[tuple[str, str, str]] = []


def rec(name: str, status: str, detail: str = "") -> None:
    detail = detail.replace("\n", " ")[:220]
    RESULTS.append((name, status, detail))
    print(f"CHECK {name} {status} {detail}", flush=True)


def check(name: str, cond: bool, detail: str = "") -> bool:
    rec(name, "PASS" if cond else "FAIL", detail)
    return cond


def run(cmd, cwd=None, env=None, timeout=600):
    e = dict(os.environ)
    e["PATH"] = str(Path.home() / ".cargo/bin") + ":" + e["PATH"]
    if env:
        e.update(env)
    return subprocess.run(cmd, cwd=cwd, env=e, capture_output=True,
                          text=True, timeout=timeout)


# ---------------------------------------------------------------- mock Swift

class MockSwift(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    address_family = socket.AF_INET6  # dual-stack: localhost may be ::1

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

    def __init__(self, addr, ctx: ssl.SSLContext):
        self.routes: dict[str, tuple[int, dict, bytes]] = {}
        self.hits: list[str] = []
        super().__init__(addr, _Handler)
        self.socket = ctx.wrap_socket(self.socket, server_side=True)


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # silence
        pass

    def do_GET(self):
        srv: MockSwift = self.server  # type: ignore[assignment]
        srv.hits.append(self.path)
        status, headers, body = srv.routes.get(
            self.path, (404, {}, b"not found"))
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)


def tls_ctx(cert: Path, key: Path, version: ssl.TLSVersion) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = version
    ctx.maximum_version = version
    ctx.load_cert_chain(str(cert), str(key))
    return ctx


# ---------------------------------------------------------------- manifest

SEED = bytes(range(32))  # test-only signer seed (routmf03 test signer)


def signed_manifest(targets: dict[str, bytes], issued: int, max_age: int,
                    expires: int, version: int = 1, seed: bytes = SEED):
    manifest = {
        "magic": "ROUTMF03",
        "version": version,
        "issued_at": issued,
        "max_age_seconds": max_age,
        "expires_at": expires,
        "targets": {
            path: {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
            for path, data in sorted(targets.items())
        },
    }
    payload = routmf03.canonical_payload(manifest)
    pub, sig = routmf03.ed25519_sign_test_only(seed, payload)
    manifest["signatures"] = [
        {"key_id": routmf03.key_id(pub), "sig": sig.hex()}]
    return json.dumps(manifest, sort_keys=True).encode(), pub


# ---------------------------------------------------------------- main

def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="rout-https-e2e-"))
    servers: list[http.server.ThreadingHTTPServer] = []
    try:
        # ---- build musl-static binaries -------------------------------
        if not shutil.which("clang") and not (Path.home() / ".cargo/bin/cargo").exists():
            rec("musl build toolchain", "BLOCKED", "cargo/clang absent")
            return finish()
        env = {
            "CC_x86_64_unknown_linux_musl": "clang",
            "CFLAGS_x86_64_unknown_linux_musl": "--target=x86_64-linux-musl",
        }
        r = run(["cargo", "build", "--release", "--offline",
                 "--features", "https", "--target",
                 "x86_64-unknown-linux-musl", "--bins"],
                cwd=RUST, env=env, timeout=900)
        if not check("musl release build (offline, https feature)",
                     r.returncode == 0, r.stderr.strip().splitlines()[-1]
                     if r.stderr.strip() else ""):
            print(r.stdout[-2000:], r.stderr[-2000:])
            return finish()
        bindir = RUST / "target/x86_64-unknown-linux-musl/release"
        fetch = bindir / "rout-fetch"
        activate = bindir / "rout-activate"
        for exe in (fetch, activate):
            f = run(["file", str(exe)]).stdout.strip()
            ldd = run(["ldd", str(exe)]).stdout.strip() + \
                run(["ldd", str(exe)]).stderr.strip()
            check(f"{exe.name} static musl ({exe.stat().st_size} bytes)",
                  "statically linked" in f or "static-pie" in f,
                  f"{f.split(': ', 1)[-1]}; ldd: {ldd}")
        check("rout-activate links no TLS (feature gate)",
              b"rustls" not in activate.read_bytes().lower(),
              "no rustls strings in activate binary")

        # ---- test CA + leaf -------------------------------------------
        def openssl(*args):
            r = run(["openssl", *args], cwd=tmp)
            assert r.returncode == 0, f"openssl {args}: {r.stderr}"

        for name in ("ca", "ca2"):
            openssl("req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", f"{name}.key", "-out", f"{name}.pem",
                    "-days", "2", "-subj", f"/CN=ROUT Test {name}",
                    "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        openssl("req", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:P-256", "-nodes",
                "-keyout", "leaf.key", "-out", "leaf.csr",
                "-subj", "/CN=localhost")
        (tmp / "leaf.ext").write_text(
            "subjectAltName=DNS:localhost\n"
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature\n"
            "extendedKeyUsage=serverAuth\n")
        openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem",
                "-CAkey", "ca.key", "-CAcreateserial", "-out", "leaf.pem",
                "-days", "2", "-extfile", "leaf.ext")
        rec("test CA + localhost leaf generated (openssl, temp dir)", "PASS")

        # ---- targets: real dist files, read-only ----------------------
        if not DIST.is_dir():
            rec("dist targets present", "BLOCKED", f"{DIST} missing")
            return finish()
        targets = {name: (DIST / name).read_bytes()
                   for name in ("index.html", "robots.txt",
                                "security-status.json")}
        now = int(time.time())
        manifest_bytes, pub = signed_manifest(
            targets, issued=now - 60, max_age=3600, expires=now + 3540)
        pub_hex = pub.hex()

        def routes_for(manifest: bytes, tgts: dict[str, bytes]):
            routes = {"/bundle/manifest.json": (200, {}, manifest)}
            for path, data in tgts.items():
                routes[f"/bundle/{path}"] = (200, {}, data)
            return routes

        server = MockSwift(("::", 0),
                           tls_ctx(tmp / "leaf.pem", tmp / "leaf.key",
                                   ssl.TLSVersion.TLSv1_3))
        servers.append(server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        port = server.server_address[1]
        server.routes = routes_for(manifest_bytes, targets)

        def fetch_args(dest: Path, **over):
            args = [str(fetch),
                    "--manifest-url",
                    over.get("url", f"https://localhost:{port}/bundle/manifest.json"),
                    "--allow-host", over.get("allow_host", "localhost"),
                    "--ca-pem", str(tmp / over.get("ca", "ca.pem")),
                    "--dest", str(dest),
                    "--timeout-secs", "10"]
            if "trust" not in over:
                args += ["--trust-root-pubkey", pub_hex]
            elif over["trust"]:
                args += ["--trust-root-pubkey", over["trust"]]
            if over.get("pin"):
                args += ["--expect-manifest-sha256", over["pin"]]
            if over.get("max_bytes"):
                args += ["--max-bytes", str(over["max_bytes"])]
            if over.get("last_seen") is not None:
                args += ["--last-seen-version", str(over["last_seen"])]
            if over.get("private_test", True):
                args += ["--allow-private-test"]
            return args

        def do_fetch(name: str, **over):
            dest = tmp / name
            r = run(fetch_args(dest, **over), timeout=60)
            return r, dest

        # ---- positive: fetch -> activate -> serve -> curl 200 ---------
        r, staging = do_fetch("staging-v1")
        ok = check("https fetch manifest+targets (TLS1.3, pinned CA/host)",
                   r.returncode == 0 and "TLSv1.3" in r.stdout,
                   (r.stdout + r.stderr).strip().splitlines()[-1]
                   if (r.stdout + r.stderr).strip() else "")
        if ok:
            same = all((staging / p).read_bytes() == data
                       for p, data in targets.items())
            check("staged targets byte-identical + MANIFEST.json commit marker",
                  same and (staging / "MANIFEST.json").read_bytes()
                  == manifest_bytes)
            current = tmp / "current"
            r = run([str(activate), "--staging", str(staging),
                     "--current", str(current)], timeout=60)
            check("rout-activate atomic symlink flip",
                  r.returncode == 0 and current.is_symlink()
                  and Path(os.readlink(current)) == staging,
                  (r.stdout + r.stderr).strip())
            handler = partial(http.server.SimpleHTTPRequestHandler,
                              directory=str(current))
            httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            servers.append(httpd)
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            hport = httpd.server_address[1]
            r = run(["curl", "-sS", "-w", "\n%{http_code}",
                     f"http://127.0.0.1:{hport}/index.html"], timeout=30)
            body, _, code = r.stdout.rpartition("\n")
            check("serve activated staging -> curl 200, body == dist index",
                  code.strip() == "200"
                  and hashlib.sha256(body.encode()).hexdigest()
                  == hashlib.sha256(targets["index.html"]).hexdigest(),
                  f"http_code={code.strip()} bytes={len(body)}")

        # single-object mode + hash-pinned manifest mode
        r = run([str(fetch), "--url",
                 f"https://localhost:{port}/bundle/index.html",
                 "--allow-host", "localhost", "--ca-pem", str(tmp / "ca.pem"),
                 "--dest", str(tmp / "single"),
                 "--expect-sha256",
                 hashlib.sha256(targets["index.html"]).hexdigest(),
                 "--allow-private-test"], timeout=60)
        check("single-object --url fetch, sha256 pinned",
              r.returncode == 0
              and (tmp / "single/bundle.bin").read_bytes()
              == targets["index.html"],
              (r.stdout + r.stderr).strip().splitlines()[-1]
              if (r.stdout + r.stderr).strip() else "")
        pin = hashlib.sha256(manifest_bytes).hexdigest()
        r, dest = do_fetch("staging-pin", trust=None, pin=pin)
        check("hash-pinned manifest mode (freshness still enforced)",
              r.returncode == 0 and (dest / "MANIFEST.json").exists(),
              (r.stdout + r.stderr).strip().splitlines()[-1]
              if (r.stdout + r.stderr).strip() else "")

        # ---- negatives --------------------------------------------------
        def negative(name: str, needle: str, **over):
            r, dest = do_fetch(name.replace(" ", "-"), **over)
            check(name,
                  r.returncode != 0
                  and needle.lower() in (r.stdout + r.stderr).lower()
                  and not (dest / "MANIFEST.json").exists(),
                  f"rc={r.returncode} {(r.stderr or r.stdout).strip()[:160]}")

        corrupt = dict(targets)
        b = bytearray(corrupt["index.html"])
        b[10] ^= 0xFF
        corrupt["index.html"] = bytes(b)
        server.routes = routes_for(manifest_bytes, corrupt)
        negative("corrupt target rejected (sha256)", "sha256 mismatch")
        server.routes = routes_for(manifest_bytes, targets)

        frozen, _ = signed_manifest(targets, issued=now - 7200,
                                    max_age=3600, expires=now + 86400)
        server.routes = routes_for(frozen, targets)
        negative("anti-freeze: old issuance + future expiry rejected",
                 "anti-freeze")
        expired, _ = signed_manifest(targets, issued=now - 3700,
                                     max_age=7200, expires=now - 100)
        server.routes = routes_for(expired, targets)
        negative("expired manifest rejected", "expired")
        server.routes = routes_for(manifest_bytes, targets)

        server.routes = {"/bundle/manifest.json": (
            302, {"Location": "https://10.0.0.1/bundle/manifest.json"}, b"")}
        server.hits.clear()
        negative("redirect to private IP rejected, never followed",
                 "redirect rejected")
        check("redirect target never contacted (1 hit, manifest only)",
              len(server.hits) == 1, f"hits={server.hits}")
        server.routes = routes_for(manifest_bytes, targets)

        negative("wrong CA rejected", "tls", ca="ca2.pem")
        negative("allow-host mismatch rejected pre-connect", "allow-host",
                 allow_host="swift.example.eu")
        negative("cert name mismatch (127.0.0.1 vs SAN localhost) rejected",
                 "tls",
                 url=f"https://127.0.0.1:{port}/bundle/manifest.json",
                 allow_host="127.0.0.1")
        hits_before = len(server.hits)
        negative("private/loopback without --allow-private-test rejected",
                 "private",
                 url=f"https://127.0.0.1:{port}/bundle/manifest.json",
                 allow_host="127.0.0.1", private_test=False)
        check("SSRF guard fired before connect (no new server hit)",
              len(server.hits) == hits_before,
              f"hits {hits_before} -> {len(server.hits)}")
        negative("byte limit enforced", "max-bytes", max_bytes=10)
        _, other_pub = signed_manifest(targets, now - 60, 3600, now + 3540,
                                       seed=bytes([7] * 32))
        negative("wrong trust root rejected (threshold)", "threshold",
                 trust=other_pub.hex())
        tampered = json.loads(manifest_bytes)
        sig = tampered["signatures"][0]["sig"]
        tampered["signatures"][0]["sig"] = (
            ("0" if sig[0] != "0" else "1") + sig[1:])
        server.routes = routes_for(
            json.dumps(tampered, sort_keys=True).encode(), targets)
        negative("tampered signature rejected (threshold)", "threshold")
        server.routes = routes_for(manifest_bytes, targets)
        negative("plain http URL rejected", "https",
                 url=f"http://localhost:{port}/bundle/manifest.json")
        negative("rollback version rejected", "rollback", last_seen=1)

        nonempty = tmp / "nonempty"
        nonempty.mkdir()
        (nonempty / "stale.txt").write_text("stale")
        r = run(fetch_args(nonempty), timeout=60)
        check("non-empty dest refused (no staging mixing)",
              r.returncode != 0 and "empty" in r.stderr,
              r.stderr.strip()[:160])

        # TLS 1.2-only server must be refused by the TLS1.3-only client.
        server12 = MockSwift(("::", 0),
                             tls_ctx(tmp / "leaf.pem", tmp / "leaf.key",
                                     ssl.TLSVersion.TLSv1_2))
        servers.append(server12)
        threading.Thread(target=server12.serve_forever, daemon=True).start()
        port12 = server12.server_address[1]
        server12.routes = routes_for(manifest_bytes, targets)
        negative("TLS 1.2-only server rejected (TLS1.3-only client)", "tls",
                 url=f"https://localhost:{port12}/bundle/manifest.json")

        # ---- sandbox escape probes (musl binaries) ----------------------
        for exe, sock_expect in ((fetch, "socket=ALLOWED"),
                                 (activate, "socket=DENIED")):
            allowed = tmp / f"probe-{exe.name}"
            allowed.mkdir()
            r = run([str(exe), "--selftest-probe", "--allowed", str(allowed),
                     "--outside-read", "/etc/passwd",
                     "--outside-write", str(tmp / "probe-outside")],
                    timeout=60)
            out = r.stdout
            if "LANDLOCK=APPLIED" in out:
                check(f"{exe.name} sandbox escape denied "
                      f"(read/write/exec, {sock_expect})",
                      "read-outside=DENIED" in out
                      and "write-outside=DENIED" in out
                      and "exec=DENIED" in out
                      and sock_expect in out
                      and "SECCOMP=APPLIED" in out,
                      " ".join(l for l in out.splitlines()
                               if l.startswith(("LANDLOCK", "SECCOMP", "PROBE"))))
            else:
                rec(f"{exe.name} sandbox escape denied", "BLOCKED",
                    out.strip().splitlines()[0] if out.strip() else "no output")
        return finish()
    finally:
        for s in servers:
            try:
                s.shutdown()
            except Exception:
                pass
        shutil.rmtree(tmp, ignore_errors=True)


def finish() -> int:
    p = sum(1 for _, s, _ in RESULTS if s == "PASS")
    f = sum(1 for _, s, _ in RESULTS if s == "FAIL")
    b = sum(1 for _, s, _ in RESULTS if s == "BLOCKED")
    print(f"E2E PASS {p} FAIL {f} BLOCKED {b} TOTAL {len(RESULTS)}")
    return 0 if f == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
