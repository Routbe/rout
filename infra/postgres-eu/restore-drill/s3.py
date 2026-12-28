#!/usr/bin/env python3
"""Minimal SigV4 S3 client for the PITR/WORM CI drill (stdlib only).

Speaks just enough S3 to prove Object Lock behaviour against the
local CI object store: create a lock-enabled bucket, set/read the
default COMPLIANCE retention, put/get objects and versions, list
versions, and attempt the operations that must be refused
(delete a locked version, shorten its retention). Credentials
arrive via environment and are never printed. Exit code is the
HTTP status class: 0 for 2xx, 1 otherwise, with the S3 error code
on stdout so the drill can assert on it.
"""
import hashlib
import hmac
import http.client
import os
import sys
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

ENDPOINT = os.environ.get("S3_ENDPOINT", "127.0.0.1:8333")
ACCESS = os.environ["S3_ACCESS_KEY"]
SECRET = os.environ["S3_SECRET_KEY"]
REGION = os.environ.get("S3_REGION", "us-east-1")
BUCKET = os.environ.get("S3_BUCKET", "rout-worm-drill")


def _sign(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def request(method, path, query="", body=b"", headers=None):
    now = datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body).hexdigest()
    hdrs = {
        "host": ENDPOINT,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if headers:
        hdrs.update(headers)
    if query:
        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
        query = urllib.parse.urlencode(
            sorted(pairs), quote_via=urllib.parse.quote, safe="-_.~")
    signed = ";".join(sorted(hdrs))
    canonical_headers = "".join(f"{k}:{hdrs[k].strip()}\n" for k in sorted(hdrs))
    canonical = "\n".join(
        [method, path, query, canonical_headers, signed, payload_hash]
    )
    scope = f"{date}/{REGION}/s3/aws4_request"
    to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", amz_date, scope,
         hashlib.sha256(canonical.encode()).hexdigest()]
    )
    k = _sign(("AWS4" + SECRET).encode(), date)
    k = _sign(k, REGION)
    k = _sign(k, "s3")
    k = _sign(k, "aws4_request")
    signature = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    hdrs["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={ACCESS}/{scope}, "
        f"SignedHeaders={signed}, Signature={signature}"
    )
    host, _, port = ENDPOINT.partition(":")
    conn = http.client.HTTPConnection(host, int(port or 80), timeout=30)
    url = path + (("?" + query) if query else "")
    conn.request(method, url, body=body, headers=hdrs)
    resp = conn.getresponse()
    data = resp.read()
    resp_headers = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, resp_headers, data


def error_code(data):
    try:
        root = ET.fromstring(data)
        for el in root.iter():
            if el.tag.endswith("Code"):
                return el.text or ""
    except ET.ParseError:
        pass
    return ""


def emit(status, data, extra=""):
    code = error_code(data) if status >= 300 else ""
    print(f"HTTP {status}" + (f" {code}" if code else "") + (f" {extra}" if extra else ""))
    return 0 if 200 <= status < 300 else 1


def q(**kw):
    return urllib.parse.urlencode(kw)


def main(argv):
    cmd = argv[1]
    b = f"/{BUCKET}"
    if cmd == "create-bucket-lock":
        status, _, data = request(
            "PUT", b, headers={"x-amz-bucket-object-lock-enabled": "true"})
        return emit(status, data)
    if cmd == "put-lock-config":
        days = argv[2]
        body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>"
            "<Rule><DefaultRetention><Mode>COMPLIANCE</Mode>"
            f"<Days>{days}</Days></DefaultRetention></Rule></ObjectLockConfiguration>"
        ).encode()
        status, _, data = request("PUT", b, "object-lock=", body)
        return emit(status, data)
    if cmd == "get-lock-config":
        status, _, data = request("GET", b, "object-lock=")
        sys.stdout.write(data.decode(errors="ignore") + "\n")
        return emit(status, data)
    if cmd == "put":
        key, text = argv[2], argv[3].encode()
        status, hdrs, data = request("PUT", f"{b}/{key}", body=text)
        return emit(status, data, f"version={hdrs.get('x-amz-version-id', '')}")
    if cmd == "get":
        key = argv[2]
        query = q(versionId=argv[3]) if len(argv) > 3 else ""
        status, _, data = request("GET", f"{b}/{key}", query)
        if status < 300:
            sys.stdout.write(data.decode(errors="ignore") + "\n")
        return emit(status, data)
    if cmd == "get-sha256":
        key = argv[2]
        query = q(versionId=argv[3]) if len(argv) > 3 else ""
        status, _, data = request("GET", f"{b}/{key}", query)
        if status < 300:
            print(hashlib.sha256(data).hexdigest())
        return emit(status, data)
    if cmd == "list-versions":
        prefix = argv[2] if len(argv) > 2 else ""
        status, _, data = request("GET", b, q(versions="", prefix=prefix))
        if status < 300:
            root = ET.fromstring(data)
            for ver in root.iter():
                if ver.tag.endswith("Version"):
                    fields = {el.tag.split("}")[-1]: el.text for el in ver}
                    print(f"{fields.get('Key')} {fields.get('VersionId')} "
                          f"latest={fields.get('IsLatest')}")
        return emit(status, data)
    if cmd == "delete-version":
        key, version = argv[2], argv[3]
        status, _, data = request("DELETE", f"{b}/{key}", q(versionId=version))
        return emit(status, data)
    if cmd == "get-retention":
        key, version = argv[2], argv[3]
        status, _, data = request(
            "GET", f"{b}/{key}", q(retention="", versionId=version))
        sys.stdout.write(data.decode(errors="ignore") + "\n")
        return emit(status, data)
    if cmd == "shorten-retention":
        # Attempt to move retain-until into the past: COMPLIANCE
        # must refuse this even for the bucket owner.
        key, version = argv[2], argv[3]
        body = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<Retention><Mode>COMPLIANCE</Mode>"
            "<RetainUntilDate>2020-01-01T00:00:00.000Z</RetainUntilDate></Retention>"
        ).encode()
        status, _, data = request(
            "PUT", f"{b}/{key}", q(retention="", versionId=version), body)
        return emit(status, data)
    print(f"unknown command {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
