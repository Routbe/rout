#!/usr/bin/env python3
"""TLS session-ticket key rotation for the active-active edge.

Both edge nodes must encrypt new session tickets with the same key
and decrypt each other's, or resumption breaks whenever DNS sends a
returning client to the other node. The key set therefore lives in
OpenBao KV (`secret/data/rout/edge/ticket-keys`, read-only policy
for edge nodes, write policy for the rotator job) and is materialised
on each edge node RAM-only:

- files land on tmpfs only; a target directory on any other
  filesystem is refused, so keys can never reach disk by accident,
- mode 0600, atomic rename, previous key retained for one rotation
  interval so in-flight tickets keep decrypting,
- each key is exactly 80 bytes (Envoy/BoringSSL ticket key size),
- version rollback and stale sets are refused: a node that cannot
  fetch a fresh set keeps the old files and alarms, it never
  invents a local key (that would split the active-active pair).

Rotation cadence: hourly by the rotator job, previous key dropped
after two hours, session timeout one hour. Caddy/Go manages its own
ticket keys in process memory per node and cannot take external
keys; the shared-key contract applies to the Envoy edge variant,
and the asymmetry is recorded in infra/edge/README.md rather than
papered over.

This script never prints key material. Fetching uses HTTPS with a
token read from a tmpfs file and a CA file; tests exercise the pure
validation/planning functions without network.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

KEY_BYTES = 80
MAX_AGE_SECONDS = 2 * 3600
KV_PATH = "secret/data/rout/edge/ticket-keys"


class RotationRefused(Exception):
    """The key set or target would break the RAM-only contract."""


def decode_key(value: str, label: str) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise RotationRefused(f"{label} key is not valid base64") from exc
    if len(raw) != KEY_BYTES:
        raise RotationRefused(
            f"{label} key is {len(raw)} bytes; ticket keys are exactly "
            f"{KEY_BYTES} bytes")
    return raw


def validate_key_set(doc: dict, now: float | None = None) -> dict:
    """Validate an OpenBao KV response body; return the parsed set."""
    now = time.time() if now is None else now
    data = doc.get("data", {}).get("data", {})
    metadata = doc.get("data", {}).get("metadata", {})
    version = metadata.get("version")
    if not isinstance(version, int) or version < 1:
        raise RotationRefused("key set has no positive KV version")
    issued_at = data.get("issued_at")
    if not isinstance(issued_at, (int, float)):
        raise RotationRefused("key set has no issued_at timestamp")
    if now - issued_at > MAX_AGE_SECONDS:
        raise RotationRefused(
            f"key set is {int(now - issued_at)}s old; refusing a stale "
            "set instead of extending ticket-key lifetime silently")
    if issued_at > now + 300:
        raise RotationRefused("key set issued_at is in the future; clock or forgery")
    current = decode_key(str(data.get("current_b64", "")), "current")
    previous_raw = data.get("previous_b64")
    previous = decode_key(str(previous_raw), "previous") if previous_raw else None
    if previous is not None and previous == current:
        raise RotationRefused("previous key equals current key; rotation did not rotate")
    return {"version": version, "issued_at": issued_at,
            "current": current, "previous": previous}


def check_version_not_rolled_back(new_version: int, state_file: Path) -> None:
    if state_file.exists():
        try:
            seen = int(state_file.read_text().strip())
        except ValueError:
            raise RotationRefused("ticket-key version state file is corrupt")
        if new_version < seen:
            raise RotationRefused(
                f"KV version rolled back {seen} -> {new_version}; refusing")


def is_tmpfs(path: Path, mounts_text: str | None = None) -> bool:
    """True when the longest matching mount for path is tmpfs."""
    mounts = mounts_text if mounts_text is not None else Path(
        "/proc/mounts").read_text()
    target = str(path.resolve())
    best_len = -1
    best_type = ""
    for line in mounts.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        mount_point = parts[1].replace("\\040", " ")
        if target == mount_point or target.startswith(mount_point.rstrip("/") + "/"):
            if len(mount_point) > best_len:
                best_len = len(mount_point)
                best_type = parts[2]
    return best_type == "tmpfs"


def write_key_set(key_set: dict, target_dir: Path,
                  mounts_text: str | None = None) -> None:
    if not is_tmpfs(target_dir, mounts_text):
        raise RotationRefused(
            f"{target_dir} is not on tmpfs; ticket keys are RAM-only "
            "and must never be written to disk")
    target_dir.mkdir(parents=True, exist_ok=True)
    state_file = target_dir / "ticket-key-version"
    check_version_not_rolled_back(key_set["version"], state_file)
    for name, raw in (("ticket-key-current", key_set["current"]),
                      ("ticket-key-previous", key_set["previous"])):
        dest = target_dir / name
        if raw is None:
            dest.unlink(missing_ok=True)
            continue
        tmp = target_dir / f".{name}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, raw)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
    state_tmp = target_dir / ".ticket-key-version.tmp"
    state_tmp.write_text(f"{key_set['version']}\n")
    os.chmod(state_tmp, 0o600)
    os.replace(state_tmp, state_file)


def fetch_key_set(bao_addr: str, token_file: Path, ca_file: Path) -> dict:
    token = token_file.read_text().strip()
    if not token:
        raise RotationRefused("OpenBao token file is empty")
    request = urllib.request.Request(
        f"{bao_addr.rstrip('/')}/v1/{KV_PATH}",
        headers={"X-Vault-Token": token})
    import ssl
    context = ssl.create_default_context(cafile=str(ca_file))
    with urllib.request.urlopen(request, timeout=10, context=context) as resp:
        return json.loads(resp.read().decode())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bao-addr", default=os.environ.get("BAO_ADDR", ""))
    parser.add_argument("--token-file", default="/run/rout-secrets/openbao/edge-token")
    parser.add_argument("--ca-file", default="/run/rout-secrets/service-ca/chain.crt")
    parser.add_argument("--target-dir", default="/run/rout-secrets/edge")
    parser.add_argument("--check-only", action="store_true",
                        help="fetch and validate, write nothing")
    args = parser.parse_args()
    if not args.bao_addr.startswith("https://"):
        print("FAIL ticket-key rotation: BAO_ADDR must be https", file=sys.stderr)
        return 1
    try:
        doc = fetch_key_set(args.bao_addr, Path(args.token_file), Path(args.ca_file))
        key_set = validate_key_set(doc)
        if not args.check_only:
            write_key_set(key_set, Path(args.target_dir))
    except RotationRefused as exc:
        print(f"FAIL ticket-key rotation: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # network, TLS, JSON: fail closed, keep old keys
        print(f"FAIL ticket-key rotation: fetch failed ({type(exc).__name__}); "
              "keeping previous key files", file=sys.stderr)
        return 1
    print(f"ticket keys ok: version={key_set['version']} "
          f"previous={'yes' if key_set['previous'] else 'no'} "
          f"written={'no' if args.check_only else 'tmpfs'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
