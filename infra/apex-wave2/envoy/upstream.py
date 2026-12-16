#!/usr/bin/env python3
"""Counting upstream for the Envoy attack/soak harness."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HITS = [0]
LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path == "/hits":
            body = json.dumps({"hits": HITS[0]}).encode()
        else:
            with LOCK:
                HITS[0] += 1
            body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256
    allow_reuse_address = True


if __name__ == "__main__":
    Server(("127.0.0.1", 18083), Handler).serve_forever()
