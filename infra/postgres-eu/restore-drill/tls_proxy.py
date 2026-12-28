#!/usr/bin/env python3
"""Tiny TLS-terminating proxy for the PITR/WORM CI drill.

pgBackRest speaks HTTPS to its S3 repository; the local CI object
store speaks plain HTTP on loopback. This proxy terminates TLS
with a drill-generated CA-signed certificate (SAN 127.0.0.1) and
forwards bytes to the store, so pgBackRest verifies a real
certificate chain via repo1-storage-ca-file instead of running
with TLS verification disabled. Stdlib only, loopback only.
"""
import socket
import ssl
import sys
import threading

LISTEN = ("127.0.0.1", int(sys.argv[1]))
TARGET = ("127.0.0.1", int(sys.argv[2]))
CERT, KEY = sys.argv[3], sys.argv[4]


def pump(src, dst):
    try:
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


def handle(client):
    try:
        upstream = socket.create_connection(TARGET, timeout=10)
    except OSError:
        client.close()
        return
    threading.Thread(target=pump, args=(client, upstream), daemon=True).start()
    pump(upstream, client)
    client.close()
    upstream.close()


def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(LISTEN)
    srv.listen(64)
    print(f"tls-proxy {LISTEN} -> {TARGET}", flush=True)
    while True:
        raw, _ = srv.accept()
        try:
            client = ctx.wrap_socket(raw, server_side=True)
        except (ssl.SSLError, OSError):
            raw.close()
            continue
        threading.Thread(target=handle, args=(client,), daemon=True).start()


if __name__ == "__main__":
    main()
