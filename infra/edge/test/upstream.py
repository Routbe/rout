#!/usr/bin/env python3
"""Throwaway blue/green upstream for the Envoy CI traffic proof.

Usage: upstream.py <colour> <port>. Answers every path with the
colour name; /health is the Envoy health-check path.
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

COLOUR = sys.argv[1]
PORT = int(sys.argv[2])


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server API
        body = (COLOUR + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # keep CI logs clean
        pass


ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
