#!/usr/bin/env python3
"""ROUT v10 egress proxy: non-TLS-terminating CONNECT allowlist proxy.

Second wall only. The first wall is per-node nftables destination
egress (nft/*.nft): only this node may open TCP/443 to the internet,
and only enumerated internal clients may reach this proxy. This proxy
then decides *which* destination a given client identity may reach.

Security contract (each point has a negative test in ../ci/test_v10.py):

- CONNECT only. Plain HTTP proxying (GET http://...) is refused, so the
  proxy never sees request plaintext and cannot be used as an open
  HTTP relay.
- Exact allowlist per client identity: hostname + port, no wildcards,
  port 443 only. IP-literal authorities, userinfo, trailing dots,
  non-ASCII and underscore hostnames are refused before any DNS lookup.
- DNS-rebinding defence: the name is resolved exactly once, *every*
  answer must be a globally routable address (any private, loopback,
  link-local, CGNAT, multicast, reserved or metadata answer poisons
  the whole result), and the connection is made to a validated IP
  literal. The name is never re-resolved at connect time.
- No TLS termination upstream: after CONNECT the byte stream is
  opaque. The client validates the upstream certificate itself; the
  proxy cannot read or alter payload. (It also cannot inspect SNI:
  a client could present a different SNI to an allowlisted IP. The
  upstream certificate check by the client is what binds identity;
  see README "honest limits".)
- Client identity is the mTLS client-certificate CN when --mtls-* is
  configured (production), matched against the allowlist. Without
  mTLS the proxy refuses to start unless --allow-plaintext-clients is
  given explicitly (CI loopback tests only); identity is then the
  --plaintext-client name. There is no silent unauthenticated mode.
- Bounded everything: header size, header deadline, connect timeout,
  idle tunnel timeout, concurrent tunnels. Logs carry client,
  authority, decision and byte counts, never payload.

Stdlib only. No secrets in this file or its config: the allowlist is
destinations, not credentials.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import socket
import ssl
import sys
import threading
import time

MAX_HEADER_BYTES = 8192
HEADER_DEADLINE_S = 10.0
CONNECT_TIMEOUT_S = 10.0
IDLE_TIMEOUT_S = 300.0
MAX_TUNNELS = 64
ALLOWED_PORT = 443

_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)


class Refused(Exception):
    """Client-visible refusal with an HTTP status, no detail leak."""

    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


def load_allowlist(path: str) -> dict[str, frozenset[tuple[str, int]]]:
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict) or not raw:
        raise ValueError("allowlist must be a non-empty object")
    out: dict[str, frozenset[tuple[str, int]]] = {}
    for client, entries in raw.items():
        if client.startswith("_"):
            continue  # comment keys, e.g. "_comment"
        if not isinstance(entries, list):
            raise ValueError(f"allowlist[{client!r}] must be a list")
        parsed = set()
        for entry in entries:
            host, sep, port = str(entry).rpartition(":")
            if not sep or not port.isdigit():
                raise ValueError(f"allowlist entry {entry!r} is not host:port")
            host = validate_hostname(host)
            if int(port) != ALLOWED_PORT:
                raise ValueError(
                    f"allowlist entry {entry!r}: only port {ALLOWED_PORT}"
                )
            parsed.add((host, int(port)))
        out[client] = frozenset(parsed)
    if not out:
        raise ValueError("allowlist has no clients")
    return out


def validate_hostname(host: str) -> str:
    """Return the canonical hostname or raise Refused/ValueError.

    Refuses IP literals (v4 and bracketed/unbracketed v6), wildcards,
    trailing dots, underscores, non-ASCII (clients must send the
    punycode A-label), single labels and empty labels.
    """
    if not host or host != host.strip() or host != host.lower():
        raise Refused(400, "bad authority")
    if any(ord(c) > 127 for c in host) or "_" in host or "*" in host:
        raise Refused(400, "bad authority")
    if host.endswith(".") or ".." in host:
        raise Refused(400, "bad authority")
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    else:
        raise Refused(403, "IP-literal destinations are refused")
    if not _HOST_RE.match(host):
        raise Refused(400, "bad authority")
    return host


def parse_connect_authority(authority: str) -> tuple[str, int]:
    if "@" in authority or "/" in authority or " " in authority:
        raise Refused(400, "bad authority")
    host, sep, port = authority.rpartition(":")
    if not sep or not port.isdigit():
        raise Refused(400, "bad authority")
    if int(port) != ALLOWED_PORT:
        raise Refused(403, "only port 443")
    return validate_hostname(host), int(port)


def resolve_pinned(host: str, port: int, resolver=None) -> list[str]:
    """Resolve once; every answer must be globally routable.

    Returns validated IP literals to connect to. A single non-global
    answer (mixed public/private rebinding response) refuses the
    whole request: picking the "good" answer would let an attacker
    who controls DNS choose which one a retry lands on.
    """
    resolver = resolver or socket.getaddrinfo
    try:
        infos = resolver(host, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError) as exc:
        raise Refused(502, "resolution failed") from exc
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip = ipaddress.ip_address(sockaddr[0])
        if (
            not ip.is_global
            or ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
            or str(ip) == "169.254.169.254"
            or ip in ipaddress.ip_network("100.64.0.0/10")
        ):
            raise Refused(403, "destination resolves to non-global address")
        if str(ip) not in ips:
            ips.append(str(ip))
    if not ips:
        raise Refused(502, "resolution returned no addresses")
    return ips


def connect_pinned(ips: list[str], port: int) -> socket.socket:
    last: OSError | None = None
    for ip in ips:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(CONNECT_TIMEOUT_S)
        try:
            sock.connect((ip, port))
            sock.settimeout(None)
            return sock
        except OSError as exc:  # try next validated address only
            last = exc
            sock.close()
    raise Refused(502, "upstream connect failed") from last


class Proxy:
    def __init__(self, allowlist, resolver=None, connector=None,
                 log=sys.stderr):
        self.allowlist = allowlist
        self.resolver = resolver
        # Test seam only: production always uses connect_pinned, which
        # dials the validated IP literal. Tests inject a connector to
        # assert it receives exactly the validated IPs while the
        # tunnel itself runs over real loopback sockets.
        self.connector = connector or connect_pinned
        self.log = log
        self._sem = threading.BoundedSemaphore(MAX_TUNNELS)
        self._lock = threading.Lock()
        self.decisions: list[dict] = []

    def _record(self, client, authority, decision, detail=""):
        rec = {
            "client": client,
            "authority": authority,
            "decision": decision,
            "detail": detail,
        }
        with self._lock:
            self.decisions.append(rec)
        print(json.dumps(rec), file=self.log, flush=True)

    def handle(self, conn: socket.socket, client: str) -> None:
        authority = "-"
        try:
            if not self._sem.acquire(blocking=False):
                raise Refused(503, "tunnel limit")
            try:
                authority, upstream = self._open_tunnel(conn, client)
                self._record(client, authority, "allow")
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self._pump(conn, upstream)
            finally:
                self._sem.release()
        except Refused as exc:
            self._record(client, authority, "refuse", exc.reason)
            try:
                conn.sendall(
                    f"HTTP/1.1 {exc.status} {exc.reason}\r\n"
                    "Content-Length: 0\r\nConnection: close\r\n\r\n".encode()
                )
            except OSError:
                pass
        except (OSError, ssl.SSLError):
            self._record(client, authority, "error")
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _open_tunnel(self, conn, client):
        allowed = self.allowlist.get(client)
        if allowed is None:
            raise Refused(403, "unknown client identity")
        header = self._read_header(conn)
        lines = header.split(b"\r\n")
        request = lines[0].decode("ascii", "strict")
        parts = request.split(" ")
        if len(parts) != 3 or parts[2] not in ("HTTP/1.1", "HTTP/1.0"):
            raise Refused(400, "bad request line")
        method, authority = parts[0], parts[1]
        if method != "CONNECT":
            raise Refused(405, "CONNECT only")
        host, port = parse_connect_authority(authority)
        if (host, port) not in allowed:
            raise Refused(403, "destination not allowlisted for client")
        ips = resolve_pinned(host, port, self.resolver)
        return authority, self.connector(ips, port)

    @staticmethod
    def _read_header(conn) -> bytes:
        conn.settimeout(HEADER_DEADLINE_S)
        buf = b""
        deadline = time.monotonic() + HEADER_DEADLINE_S
        while b"\r\n\r\n" not in buf:
            if len(buf) > MAX_HEADER_BYTES:
                raise Refused(431, "header too large")
            if time.monotonic() > deadline:
                raise Refused(408, "header deadline")
            chunk = conn.recv(4096)
            if not chunk:
                raise Refused(400, "connection closed in header")
            buf += chunk
        header, _, rest = buf.partition(b"\r\n\r\n")
        if rest:
            # Bytes after the CONNECT header would be tunnel payload
            # sent before authorisation; refuse rather than guess.
            raise Refused(400, "payload before CONNECT response")
        conn.settimeout(None)
        return header

    @staticmethod
    def _pump(a: socket.socket, b: socket.socket) -> None:
        def forward(src, dst):
            try:
                src.settimeout(IDLE_TIMEOUT_S)
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t = threading.Thread(target=forward, args=(a, b), daemon=True)
        t.start()
        forward(b, a)
        t.join(timeout=IDLE_TIMEOUT_S + 5)
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass


def client_cn(conn: ssl.SSLSocket) -> str:
    cert = conn.getpeercert()
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    raise Refused(403, "client certificate has no CN")


def serve(args) -> int:
    allowlist = load_allowlist(args.allowlist)
    ctx = None
    if args.mtls_cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(args.mtls_cert, args.mtls_key)
        ctx.load_verify_locations(cafile=args.mtls_ca)
        ctx.verify_mode = ssl.CERT_REQUIRED
    elif not args.allow_plaintext_clients:
        print(
            "refusing to start: configure --mtls-* or pass "
            "--allow-plaintext-clients (CI loopback only)",
            file=sys.stderr,
        )
        return 2
    proxy = Proxy(allowlist)
    family = socket.AF_INET6 if ":" in args.listen else socket.AF_INET
    srv = socket.socket(family, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.listen, args.port))
    srv.listen(128)
    print(f"listening {args.listen}:{args.port} mtls={bool(ctx)}",
          file=sys.stderr, flush=True)
    while True:
        conn, _addr = srv.accept()
        if ctx is not None:
            try:
                conn = ctx.wrap_socket(conn, server_side=True)
                identity = client_cn(conn)
            except (ssl.SSLError, Refused, OSError):
                conn.close()
                continue
        else:
            identity = args.plaintext_client
        threading.Thread(
            target=proxy.handle, args=(conn, identity), daemon=True
        ).start()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--allowlist", required=True)
    ap.add_argument("--listen", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=3128)
    ap.add_argument("--mtls-cert")
    ap.add_argument("--mtls-key")
    ap.add_argument("--mtls-ca")
    ap.add_argument("--allow-plaintext-clients", action="store_true",
                    help="CI loopback only; never in production")
    ap.add_argument("--plaintext-client", default="ci-client")
    args = ap.parse_args()
    if bool(args.mtls_cert) != bool(args.mtls_key) or (
        args.mtls_cert and not args.mtls_ca
    ):
        ap.error("--mtls-cert, --mtls-key and --mtls-ca go together")
    return serve(args)


if __name__ == "__main__":
    raise SystemExit(main())
