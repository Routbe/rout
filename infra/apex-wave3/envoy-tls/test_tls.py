#!/usr/bin/env python3
"""Envoy TLS staging-prep assertions (Apex wave3).

Against the digest-pinned Envoy running envoy-tls.yaml with
throwaway certs: TLS 1.3 accepted (ALPN h2 negotiated),
TLS 1.2 refused, plaintext HTTP to the TLS port refused,
admin listener refuses no-cert and wrong-CA clients and
accepts the pinned client CA, header flood over TLS -> 431
with upstream untouched, underscore header -> 400, and
config parity vs production infra/edge/envoy.yaml for the
anti-abuse bounds + TLS params. Prints metrics JSON.
"""
import json
import socket
import ssl
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
WORK = Path("/tmp/rout-envoy-tls")
RESULTS = {}


def check(name, cond, detail=""):
    RESULTS[name] = bool(cond)
    print(f"{'PASS' if cond else 'FAIL'} {name} {detail}")
    if not cond:
        raise SystemExit(f"ENVOY_TLS_FAIL {name} {detail}")


def parity():
    prod = (ROOT / "infra/edge/envoy.yaml").read_text()
    staging = (ROOT / "infra/apex-wave3/envoy-tls/envoy-tls.yaml").read_text()
    keys = [
        "per_connection_buffer_limit_bytes: 1048576",
        "request_timeout: 10s",
        "max_request_headers_kb: 64",
        "headers_with_underscores_action: REJECT_REQUEST",
        "max_concurrent_streams: 100",
        "tls_minimum_protocol_version: TLSv1_3",
        "ecdh_curves: [X25519MLKEM768, X25519, P-256]",
    ]
    for k in keys:
        check(f"parity:{k}", k in prod and k in staging)


def ctx(min_v=ssl.TLSVersion.TLSv1_3, cert=None, alpn=("http/1.1",)):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.minimum_version = min_v
    c.maximum_version = ssl.TLSVersion.TLSv1_3
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    c.set_alpn_protocols(list(alpn))
    if cert:
        c.load_cert_chain(cert[0], cert[1])
    return c


def https(port, context, request=b"GET / HTTP/1.1\r\nHost: staging\r\nConnection: close\r\n\r\n"):
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    tls = context.wrap_socket(raw, server_hostname="staging.rout.be")
    version = tls.version()
    alpn = tls.selected_alpn_protocol()
    tls.sendall(request)
    data = b""
    while True:
        chunk = tls.recv(65536)
        if not chunk:
            break
        data += chunk
    tls.close()
    return version, alpn, data


def expect_tls_refused(port, context, name):
    try:
        version, _, data = https(port, context)
    except (ssl.SSLError, ConnectionResetError, socket.timeout, OSError) as e:
        check(name, True, f"refused: {type(e).__name__}")
        return
    check(name, b"200" not in data.split(b"\r\n")[0],
          f"version={version} status={data[:40]!r}")


def main():
    parity()
    hits_before = int((WORK / "upstream-hits").read_text() or 0) \
        if (WORK / "upstream-hits").exists() else 0

    t0 = time.time()
    version, alpn, data = https(10443, ctx())
    check("tls13-accepted", version == "TLSv1.3" and b" 200" in data.split(b"\r\n")[0],
          f"version={version} alpn={alpn} {time.time()-t0:.3f}s")
    check("alpn-negotiated", alpn == "http/1.1", f"alpn={alpn}")
    # h2 is offered by the listener too (handshake-only check;
    # speaking HTTP/2 frames is the wave2 attack harness's job).
    raw = socket.create_connection(("127.0.0.1", 10443), timeout=5)
    tls = ctx(alpn=("h2",)).wrap_socket(raw, server_hostname="staging.rout.be")
    check("alpn-h2-offered", tls.selected_alpn_protocol() == "h2",
          f"alpn={tls.selected_alpn_protocol()}")
    tls.close()

    c12 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c12.minimum_version = ssl.TLSVersion.TLSv1_2
    c12.maximum_version = ssl.TLSVersion.TLSv1_2
    c12.check_hostname = False
    c12.verify_mode = ssl.CERT_NONE
    expect_tls_refused(10443, c12, "tls12-refused")

    # Plaintext HTTP to the TLS port must not reach upstream.
    raw = socket.create_connection(("127.0.0.1", 10443), timeout=5)
    raw.sendall(b"GET / HTTP/1.1\r\nHost: staging\r\n\r\n")
    raw.settimeout(3)
    try:
        got = raw.recv(4096)
    except socket.timeout:
        got = b""
    raw.close()
    check("plaintext-refused", b" 200" not in got, f"got={got[:40]!r}")

    # Admin mTLS: no cert and wrong CA refused, pinned CA accepted.
    expect_tls_refused(10444, ctx(), "mtls-no-cert-refused")
    expect_tls_refused(
        10444,
        ctx(cert=(str(WORK / "rogue.crt"), str(WORK / "rogue.key"))),
        "mtls-wrong-ca-refused",
    )
    version, _, data = https(
        10444,
        ctx(cert=(str(WORK / "client.crt"), str(WORK / "client.key"))),
    )
    check("mtls-client-cert-accepted",
          b" 200" in data.split(b"\r\n")[0], f"version={version}")

    # Anti-abuse bounds hold over TLS too.
    flood = (b"GET / HTTP/1.1\r\nHost: staging\r\nX-Flood: "
             + b"a" * 200_000 + b"\r\nConnection: close\r\n\r\n")
    _, _, data = https(10443, ctx(), flood)
    check("header-flood-431-over-tls", b" 431" in data.split(b"\r\n")[0],
          data[:40].decode(errors="replace"))
    _, _, data = https(
        10443, ctx(),
        b"GET / HTTP/1.1\r\nHost: staging\r\nX_Bad: 1\r\nConnection: close\r\n\r\n",
    )
    check("underscore-400-over-tls", b" 400" in data.split(b"\r\n")[0],
          data[:40].decode(errors="replace"))

    hits_after = int((WORK / "upstream-hits").read_text() or 0)
    # Exactly the 2 accepted requests (public + mTLS) may hit upstream.
    check("upstream-hits-exact", hits_after - hits_before == 2,
          f"before={hits_before} after={hits_after}")
    print(json.dumps({"envoy_tls": RESULTS,
                      "upstream_hits": hits_after - hits_before},
                     sort_keys=True))
    print("ENVOY_TLS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
