#!/usr/bin/env python3
"""Real-logic tests for rout-storage-check.py.

Real: resolver precedence mirrored from s3.server.ts, SigV4 signing
verified independently by a local fake S3 HTTP server (path-style
PUT/GET/DELETE + policy/acl status), names-only output (dummy secret
and access-key id must never appear). Stubbed boundary, named
honestly: the fake S3 is not Scaleway; live proof is the per-
generation console marker on v9.
"""
import hashlib
import hmac
import http.server
import importlib.util
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

BUNDLE = Path(__file__).resolve().parent.parent
SCRIPT = BUNDLE / "scripts/rout-storage-check.py"

spec = importlib.util.spec_from_file_location("storage_check", SCRIPT)
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

DUMMY = {
    "S3_ACCESS_KEY_ID": "dummy-s3-id-0001",
    "S3_SECRET_ACCESS_KEY": "dummy-s3-secret-0001",
    "SCALEWAY_ACCESS_KEY": "dummy-scw-id-0002",
    "SCALEWAY_SECRET_KEY": "dummy-scw-secret-0002",
    "S3_CLIENT_BUCKET": "rout-client-storage-prod",
    "S3_INTERNAL_BUCKET": "rout-internal-prod",
    "S3_BUCKET_NAME": "rout-storage-prod",
}
SECRETS = {DUMMY["S3_ACCESS_KEY_ID"]: DUMMY["S3_SECRET_ACCESS_KEY"],
           DUMMY["SCALEWAY_ACCESS_KEY"]: DUMMY["SCALEWAY_SECRET_KEY"]}


def sign(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


class FakeS3(http.server.BaseHTTPRequestHandler):
    objects = {}
    seen = []

    def log_message(self, *args):
        pass

    def _handle(self, method):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        auth = self.headers.get("Authorization", "")
        # Independent SigV4 verification: recompute from the wire.
        credential = auth.split("Credential=")[1].split(",")[0]
        access_id, date_stamp, region, service, _ = credential.split("/")
        signed_headers = auth.split("SignedHeaders=")[1].split(",")[0]
        signature = auth.split("Signature=")[1].strip()
        path, _, query = self.path.partition("?")
        canonical_headers = "".join(
            f"{name}:{self.headers[name]}\n"
            for name in signed_headers.split(";"))
        assert self.headers["x-amz-content-sha256"] == "UNSIGNED-PAYLOAD"
        canonical = "\n".join([
            method, path, query, canonical_headers, signed_headers,
            "UNSIGNED-PAYLOAD"])
        scope = f"{date_stamp}/{region}/{service}/aws4_request"
        to_sign = "\n".join([
            "AWS4-HMAC-SHA256", self.headers["x-amz-date"], scope,
            hashlib.sha256(canonical.encode()).hexdigest()])
        key = sign(sign(sign(sign(
            ("AWS4" + SECRETS[access_id]).encode(), date_stamp),
            region), service), "aws4_request")
        expected = hmac.new(key, to_sign.encode(),
                            hashlib.sha256).hexdigest()
        assert hmac.compare_digest(expected, signature), "bad SigV4"
        assert service == "s3" and region == "fr-par"
        FakeS3.seen.append((method, self.path, access_id))
        if query in ("policy", "acl"):
            payload = b"<Error><Code>NoSuchBucketPolicy</Code></Error>"
            self.send_response(404)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if method == "PUT":
            FakeS3.objects[path] = body
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif method == "GET":
            if path not in FakeS3.objects:
                payload = b"<Error><Code>NoSuchKey</Code></Error>"
                self.send_response(404)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            payload = FakeS3.objects[path]
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif method == "DELETE":
            FakeS3.objects.pop(path, None)
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()

    do_PUT = lambda self: self._handle("PUT")
    do_GET = lambda self: self._handle("GET")
    do_DELETE = lambda self: self._handle("DELETE")


def run_check(env_values, endpoint):
    with tempfile.NamedTemporaryFile(
            "w", suffix=".env", delete=False) as handle:
        for name, value in env_values.items():
            handle.write(f"{name}='{value}'\n")
        path = handle.name
    try:
        result = subprocess.run(
            [sys.executable, str(SCRIPT)], capture_output=True, text=True,
            timeout=60, env={**os.environ,
                             "ROUT_STORAGE_CHECK_RUNTIME": path,
                             "ROUT_STORAGE_CHECK_ENDPOINT": endpoint})
    finally:
        os.unlink(path)
    assert result.returncode == 0, result.stderr
    for value in SECRETS.keys() | set(SECRETS.values()):
        assert value not in result.stdout, "secret material in output"
        assert value not in result.stderr, "secret material in stderr"
    return result.stdout


def main():
    # Resolver precedence, mirrored from s3.server.ts.
    resolved = check.resolve(DUMMY)
    assert resolved["source"] == "s3", resolved["source"]
    assert resolved["region"] == "fr-par"
    assert resolved["endpoint"] == "https://s3.fr-par.scw.cloud"
    forced = check.resolve({**DUMMY, "STORAGE_PROVIDER": "scaleway"})
    assert forced["source"] == "scaleway"
    assert forced["id"] == DUMMY["SCALEWAY_ACCESS_KEY"]
    legacy_only = {k: v for k, v in DUMMY.items()
                   if not k.startswith("S3_ACCESS")
                   and not k.startswith("S3_SECRET")}
    assert check.resolve(legacy_only)["source"] == "scaleway"
    assert check.resolve({**DUMMY, "STORAGE_PROVIDER": "bogus"}) is None
    assert check.resolve_bucket(DUMMY, "client") == \
        "rout-client-storage-prod"
    assert check.resolve_bucket(DUMMY, "default") == "rout-storage-prod"

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeS3)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    endpoint = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        out = run_check(DUMMY, endpoint)
        assert "provider=legacy" in out, out
        assert "resolved_source=s3" in out, out
        assert "resolved_is_scaleway_pair=no" in out, out
        assert "S3_ACCESS_KEY_ID" in out and "SCALEWAY_SECRET_KEY" in out
        for pair in ("resolved", "scaleway"):
            for bucket in check.BUCKETS:
                for op in ("get-missing", "put", "get", "delete"):
                    want = "status=404" if op == "get-missing" else "status=2"
                    assert (f"pair={pair} op={op} bucket={bucket} "
                            f"{want}") in out, out
        assert "body_match=yes" in out, out
        assert "op=get-policy" in out and "code=NoSuchBucketPolicy" in out
        assert "verdict=PASS failures=0" in out, out
        assert FakeS3.objects == {}, FakeS3.objects
        # Path-style on the wire: /{bucket}/diag/... for both pairs.
        puts = [path for method, path, _ in FakeS3.seen if method == "PUT"]
        assert len(puts) == 12, puts
        assert all(p.startswith(("/rout-client-storage-prod/diag/",
                                 "/rout-internal-prod/diag/",
                                 "/rout-storage-prod/diag/"))
                   for p in puts), puts
        # Negative: invalid provider fails closed, no requests.
        before = len(FakeS3.seen)
        out = run_check({**DUMMY, "STORAGE_PROVIDER": "bogus"}, endpoint)
        assert "verdict=FAIL reason=not_configured" in out, out
        assert len(FakeS3.seen) == before
    finally:
        server.shutdown()
    print("storage-check resolver+sigv4+names-only+negative ok")


if __name__ == "__main__":
    main()
