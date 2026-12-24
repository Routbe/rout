#!/usr/bin/env python3
"""Blind per-generation Object Storage proof (names/status only).

Reads the rout runtime env (tmpfs, 0600), replicates the resolver in
src/lib/storage/s3.server.ts exactly (generic S3_* pair wins over the
SCALEWAY_* pair in legacy mode; STORAGE_PROVIDER=scaleway forces the
SCALEWAY_* pair; unknown provider fails closed), and proves write /
read / delete of a throwaway object, path-style, in each production
bucket with (a) the pair the live code resolves and (b) the explicit
SCALEWAY_* pair when it differs. Bucket policy/ACL reads are reported
as status + error code only.

No secret value, access-key id, signature or policy body is ever
printed: output is env NAMES, the resolved source family, region,
endpoint host, bucket names, HTTP status and S3 error codes. Pair
equality is a boolean. Exit is always 0 (log-only, like the custody
export); the verdict line carries PASS/FAIL for the console.

Strict pre-install mode (--pair-test-overlay-patch <age-file>):
decrypts a candidate Scaleway-pair overlay patch with the node age
identity, proves throwaway PUT/GET/DELETE (plus get-missing 404) in
every production bucket with exactly that pair, and exits nonzero
on any failure. rout-pull runs it before the patch may replace the
installed state, so a bad pair never reaches the live env. Endpoint
and region come from the rout runtime env (names only in output);
the pair itself never leaves this process.
"""
import hashlib
import hmac
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

RUNTIME_ENV = Path(os.environ.get(
    "ROUT_STORAGE_CHECK_RUNTIME", "/run/rout-app/runtime.env"))
# Endpoint override exists for the CI fixture only (local fake S3);
# production always uses the resolver endpoint.
ENDPOINT_OVERRIDE = os.environ.get("ROUT_STORAGE_CHECK_ENDPOINT")
BUCKETS = ("rout-client-storage-prod", "rout-internal-prod",
           "rout-storage-prod")
NAME_PREFIXES = ("STORAGE_PROVIDER", "S3_", "SCALEWAY_", "INFOMANIAK_S3_")
BUCKET_ENV = {
    "client": ("S3_CLIENT_BUCKET", "SCALEWAY_CLIENT_BUCKET"),
    "internal": ("S3_INTERNAL_BUCKET", "SCALEWAY_INTERNAL_BUCKET"),
    "default": ("S3_DEFAULT_BUCKET", "SCALEWAY_DEFAULT_BUCKET"),
}
SHARED_BUCKET_ENV = ("S3_BUCKET_NAME", "SCALEWAY_DEFAULT_BUCKET")
KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
CODE_RE = re.compile(r"<Code>([^<]{1,80})</Code>")


def log(msg):
    print(f"ROUT_STORAGE_CHECK {msg}", flush=True)


def parse_runtime(path):
    values = {}
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or not KEY_RE.fullmatch(key):
            continue
        if len(value) >= 2 and value[0] == value[-1] == "'":
            value = value[1:-1]
        elif len(value) >= 2 and value[0] == value[-1] == '"':
            value = (value[1:-1].replace("\\$", "$")
                     .replace('\\"', '"').replace("\\\\", "\\"))
        values[key] = value
    return values


def first(env, names):
    for name in names:
        value = env.get(name)
        if isinstance(value, str) and value.strip() != "":
            return value.strip()
    return None


def provider(env):
    value = (env.get("STORAGE_PROVIDER") or "").strip().lower()
    if value == "":
        return "legacy"
    if value in ("infomaniak", "scaleway"):
        return value
    return "invalid"


def resolve(env):
    """Mirror resolveStorageConfig() in s3.server.ts. Returns dict with
    id/secret/region/endpoint/source or None. Values stay in-process."""
    mode = provider(env)
    if mode == "invalid":
        return None
    if mode == "infomaniak":
        access = first(env, ["INFOMANIAK_S3_ACCESS_KEY_ID"])
        secret = first(env, ["INFOMANIAK_S3_SECRET_ACCESS_KEY"])
        endpoint = first(env, ["INFOMANIAK_S3_ENDPOINT"])
        region = first(env, ["INFOMANIAK_S3_REGION"])
        if not access or not secret or not endpoint or not region:
            return None
        return {"id": access, "secret": secret, "region": region,
                "endpoint": endpoint.rstrip("/"), "source": "infomaniak"}
    if mode == "scaleway":
        access = first(env, ["SCALEWAY_ACCESS_KEY"])
        secret = first(env, ["SCALEWAY_SECRET_KEY"])
        if not access or not secret:
            return None
        region = first(env, ["SCALEWAY_REGION"]) or "fr-par"
        endpoint = (first(env, ["SCALEWAY_ENDPOINT"])
                    or f"https://s3.{region}.scw.cloud").rstrip("/")
        return {"id": access, "secret": secret, "region": region,
                "endpoint": endpoint, "source": "scaleway"}
    generic = (first(env, ["S3_ACCESS_KEY_ID"]),
               first(env, ["S3_SECRET_ACCESS_KEY"]))
    legacy = (first(env, ["SCALEWAY_ACCESS_KEY"]),
              first(env, ["SCALEWAY_SECRET_KEY"]))
    if generic[0] and generic[1]:
        pair, source = generic, "s3"
    elif legacy[0] and legacy[1]:
        pair, source = legacy, "scaleway"
    else:
        return None
    region = first(env, ["S3_REGION", "SCALEWAY_REGION"]) or "fr-par"
    endpoint = (first(env, ["S3_ENDPOINT", "SCALEWAY_ENDPOINT"])
                or f"https://s3.{region}.scw.cloud").rstrip("/")
    return {"id": pair[0], "secret": pair[1], "region": region,
            "endpoint": endpoint, "source": source}


def scaleway_pair(env):
    access = first(env, ["SCALEWAY_ACCESS_KEY"])
    secret = first(env, ["SCALEWAY_SECRET_KEY"])
    if not access or not secret:
        return None
    region = first(env, ["SCALEWAY_REGION"]) or "fr-par"
    endpoint = (first(env, ["SCALEWAY_ENDPOINT"])
                or f"https://s3.{region}.scw.cloud").rstrip("/")
    return {"id": access, "secret": secret, "region": region,
            "endpoint": endpoint, "source": "scaleway"}


def resolve_bucket(env, kind):
    if provider(env) == "infomaniak":
        return first(env, [f"INFOMANIAK_S3_{kind.upper()}_BUCKET",
                           "INFOMANIAK_S3_DEFAULT_BUCKET"])
    return first(env, BUCKET_ENV[kind]) or first(env, SHARED_BUCKET_ENV)


def _sign(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def s3_request(cfg, method, bucket, key="", query="", body=b"",
               style="path", sign_mode="full"):
    """One path-style SigV4 request. Returns (status, error_code, body).
    Status 0 = transport failure, error_code = exception class name."""
    endpoint = (ENDPOINT_OVERRIDE or cfg["endpoint"]).rstrip("/")
    if style == "virtual" and not ENDPOINT_OVERRIDE:
        parsed = urllib.parse.urlparse(endpoint)
        endpoint = f"{parsed.scheme}://{bucket}.{parsed.netloc}"
        path = f"/{key}" if key else "/"
    else:
        path = f"/{bucket}" + (f"/{key}" if key else "")
    url = endpoint + path + (f"?{query}" if query else "")
    now = datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    # Match the live wire shape (aws4fetch in s3.server.ts): payload
    # is UNSIGNED-PAYLOAD and content-type/content-length are signed.
    # A signed payload hash got SignatureDoesNotMatch from Scaleway
    # on PUT while body-less GETs authenticated (gen44 proof).
    payload_hash = "UNSIGNED-PAYLOAD"
    host = urllib.parse.urlparse(endpoint).netloc
    headers = {"content-length": str(len(body)),
               "content-type": "text/plain", "host": host,
               "x-amz-content-sha256": payload_hash,
               "x-amz-date": amz_date}
    if sign_mode == "minimal":
        headers = {"host": host, "x-amz-content-sha256": payload_hash,
                   "x-amz-date": amz_date}
    signed = ";".join(sorted(headers))
    canonical_headers = "".join(
        f"{name}:{headers[name]}\n" for name in sorted(headers))
    canonical = "\n".join([
        method, urllib.parse.quote(path, safe="/~"), query,
        canonical_headers, signed, payload_hash])
    scope = f"{date_stamp}/{cfg['region']}/s3/aws4_request"
    to_sign = "\n".join([
        "AWS4-HMAC-SHA256", amz_date, scope,
        hashlib.sha256(canonical.encode()).hexdigest()])
    signing_key = _sign(
        _sign(_sign(_sign(("AWS4" + cfg["secret"]).encode(), date_stamp),
                    cfg["region"]), "s3"), "aws4_request")
    signature = hmac.new(signing_key, to_sign.encode(),
                         hashlib.sha256).hexdigest()
    request = urllib.request.Request(url, data=body, method=method)
    request.add_header("Content-Type", "text/plain")
    request.add_header("x-amz-date", amz_date)
    request.add_header("x-amz-content-sha256", payload_hash)
    request.add_header(
        "Authorization",
        f"AWS4-HMAC-SHA256 Credential={cfg['id']}/{scope}, "
        f"SignedHeaders={signed}, Signature={signature}")
    request.add_header("User-Agent", "rout-storage-check")
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, "-", response.read()
    except urllib.error.HTTPError as error:
        payload = error.read()[:4096].decode("utf-8", "replace")
        match = CODE_RE.search(payload)
        return error.code, match.group(1) if match else "-", b""
    except Exception as error:  # transport: class name only, no detail
        return 0, type(error).__name__, b""


def prove_pair(label, cfg, stamp, style="path", sign_mode="full"):
    """Throwaway PUT/GET/DELETE per bucket. Returns failure count."""
    failures = 0
    marker = f"rout-storage-check {stamp}".encode()
    for bucket in BUCKETS:
        key = f"diag/storage-check-{stamp}-{secrets.token_hex(4)}.txt"
        status, code, _ = s3_request(cfg, "GET", bucket, key, style=style,
                           sign_mode=sign_mode)
        log(f"pair={label} op=get-missing bucket={bucket} "
            f"status={status} code={code}")
        if status != 404:
            failures += 1
        status, code, _ = s3_request(cfg, "PUT", bucket, key, body=marker,
                           style=style, sign_mode=sign_mode)
        log(f"pair={label} op=put bucket={bucket} status={status} "
            f"code={code}")
        if status not in (200, 201):
            failures += 1
            continue
        status, code, body = s3_request(cfg, "GET", bucket, key, style=style,
                           sign_mode=sign_mode)
        match = "yes" if body == marker else "no"
        log(f"pair={label} op=get bucket={bucket} status={status} "
            f"code={code} body_match={match}")
        if status != 200 or body != marker:
            failures += 1
        status, code, _ = s3_request(cfg, "DELETE", bucket, key, style=style,
                           sign_mode=sign_mode)
        log(f"pair={label} op=delete bucket={bucket} status={status} "
            f"code={code}")
        if status not in (200, 204):
            failures += 1
    return failures


PATCH_SET_KEYS = {"SCALEWAY_ACCESS_KEY", "SCALEWAY_SECRET_KEY"}


def parse_patch(data):
    """Patch plaintext -> exactly the Scaleway pair, or None.

    Same allowlist as rout-secrets.py parse_overlay_patch: the two
    pair keys required non-empty, SMTP_PASS_* only empty, every
    other key refused. Names only, never values, in any output.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    values = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or not re.fullmatch(r"[A-Z_][A-Z0-9_]*", key):
            return None
        if key in values or value != value.strip():
            return None
        values[key] = value
    for key, value in values.items():
        if key in PATCH_SET_KEYS:
            if not value or any(c.isspace() for c in value):
                return None
        elif key.startswith("SMTP_PASS_"):
            if value:
                return None
        else:
            return None
    if set(values) & PATCH_SET_KEYS != PATCH_SET_KEYS:
        return None
    return {key: values[key] for key in sorted(PATCH_SET_KEYS)}


def pair_test_overlay_patch(path):
    """Strict blind pair-test of a candidate patch. Returns exit code."""
    age_bin = os.environ.get("ROUT_STORAGE_CHECK_AGE_BIN", "/usr/bin/age")
    identity = os.environ.get(
        "ROUT_STORAGE_CHECK_AGE_KEY", "/etc/rout/secrets/age.key")
    try:
        proc = subprocess.run(
            [age_bin, "--decrypt", "--identity", identity, str(path)],
            capture_output=True, timeout=30, check=False,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                 "HOME": "/root" if os.geteuid() == 0
                 else os.environ.get("HOME", "/tmp")})
    except (OSError, subprocess.TimeoutExpired) as error:
        log(f"pair=patch verdict=FAIL reason=decrypt_unavailable "
            f"error={type(error).__name__}")
        return 1
    if proc.returncode != 0 or not proc.stdout:
        # Never echo age stderr: it must not become a secret-bearing log.
        log("pair=patch verdict=FAIL reason=decrypt_failed")
        return 1
    pair = parse_patch(proc.stdout)
    if pair is None:
        log("pair=patch verdict=FAIL reason=patch_allowlist")
        return 1
    try:
        env = parse_runtime(RUNTIME_ENV)
    except Exception:
        env = {}
    region = first(env, ["SCALEWAY_REGION", "S3_REGION"]) or "fr-par"
    endpoint = (first(env, ["SCALEWAY_ENDPOINT", "S3_ENDPOINT"])
                or f"https://s3.{region}.scw.cloud").rstrip("/")
    cfg = {"id": pair["SCALEWAY_ACCESS_KEY"],
           "secret": pair["SCALEWAY_SECRET_KEY"],
           "region": region, "endpoint": endpoint,
           "source": "overlay-patch"}
    host = urllib.parse.urlparse(
        (ENDPOINT_OVERRIDE or endpoint)).netloc
    log(f"pair=patch region={region} endpoint_host={host} "
        f"buckets={','.join(BUCKETS)}")
    failures = prove_pair("patch", cfg, str(int(time.time())))
    log(f"pair=patch verdict={'PASS' if failures == 0 else 'FAIL'} "
        f"failures={failures}")
    return 0 if failures == 0 else 1


def main():
    try:
        env = parse_runtime(RUNTIME_ENV)
    except Exception as error:
        log(f"verdict=FAIL reason=runtime_unreadable "
            f"error={type(error).__name__}")
        return 0
    names = sorted(
        name for name in env
        if any(name == prefix or name.startswith(prefix)
               for prefix in NAME_PREFIXES))
    log(f"env_names={','.join(names) if names else 'none'}")
    log(f"provider={provider(env)}")
    for kind in ("client", "internal", "default"):
        log(f"bucket_kind={kind} bucket={resolve_bucket(env, kind) or 'none'}")
    resolved = resolve(env)
    explicit = scaleway_pair(env)
    if resolved is None:
        log("resolved_source=none")
        log("verdict=FAIL reason=not_configured")
        return 0
    host = urllib.parse.urlparse(resolved["endpoint"]).netloc
    same = bool(explicit and explicit["id"] == resolved["id"]
                and explicit["secret"] == resolved["secret"])
    log(f"resolved_source={resolved['source']} region={resolved['region']} "
        f"endpoint_host={host} scaleway_pair_present="
        f"{'yes' if explicit else 'no'} resolved_is_scaleway_pair="
        f"{'yes' if same else 'no'}")
    for name in ("S3_REGION", "SCALEWAY_REGION"):
        log(f"region_name={name} value={first(env, [name]) or 'none'}")
    for name in ("S3_ENDPOINT", "SCALEWAY_ENDPOINT"):
        value = first(env, [name])
        host = urllib.parse.urlparse(value).netloc if value else "none"
        log(f"endpoint_name={name} host={host}")
    log(f"resolved_id_len={len(resolved['id'])} "
        f"resolved_secret_len={len(resolved['secret'])}")
    legacy_id = first(env, ["S3_ACCESS_KEY"])
    legacy_secret = first(env, ["S3_SECRET_KEY"])
    legacy = None
    if legacy_id and legacy_secret:
        region = first(env, ["S3_REGION"]) or "fr-par"
        endpoint = (first(env, ["S3_ENDPOINT"])
                    or f"https://s3.{region}.scw.cloud").rstrip("/")
        legacy = {"id": legacy_id, "secret": legacy_secret,
                  "region": region, "endpoint": endpoint,
                  "source": "legacy-names"}
        log(f"legacy_names_pair_present=yes id_len={len(legacy_id)} "
            f"secret_len={len(legacy_secret)} "
            f"same_as_resolved="
            f"{'yes' if legacy_id == resolved['id'] and legacy_secret == resolved['secret'] else 'no'}")
    else:
        log("legacy_names_pair_present=no")
    stamp = str(int(time.time()))
    failures = prove_pair("resolved", resolved, stamp)
    # Signing-shape variants (gen44/45 object ops SignatureDoesNotMatch
    # while policy/acl authenticated): virtual-host and minimal
    # signed headers, plus the legacy-names pair the resolver ignores.
    failures += prove_pair("resolved-virtual", resolved, stamp,
                           style="virtual")
    failures += prove_pair("resolved-minimal", resolved, stamp,
                           sign_mode="minimal")
    if legacy:
        failures += prove_pair("legacy-names", legacy, stamp)
    if explicit and not same:
        failures += prove_pair("scaleway", explicit, stamp)
    if explicit:
        # Read-only bucket policy/ACL status with the explicit pair;
        # bodies (principal ids) are never printed.
        for bucket in BUCKETS:
            for query in ("policy", "acl"):
                status, code, _ = s3_request(
                    explicit, "GET", bucket, query=query)
                log(f"pair=scaleway op=get-{query} bucket={bucket} "
                    f"status={status} code={code}")
    log(f"verdict={'PASS' if failures == 0 else 'FAIL'} "
        f"failures={failures}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--pair-test-overlay-patch":
        sys.exit(pair_test_overlay_patch(sys.argv[2]))
    if len(sys.argv) != 1:
        log("verdict=FAIL reason=usage")
        sys.exit(2)
    sys.exit(main())
