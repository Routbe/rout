#!/usr/bin/env python3
"""Counting upstream for the Envoy TLS staging-prep harness."""
import http.server
import pathlib

HITS = pathlib.Path("/tmp/rout-envoy-tls/upstream-hits")


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        n = int(HITS.read_text() or 0) + 1 if HITS.exists() else 1
        HITS.write_text(str(n))
        body = b"ok\n"
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    HITS.write_text("0")
    http.server.ThreadingHTTPServer(("127.0.0.1", 18084), H).serve_forever()
