#!/usr/bin/env python3
"""`/proc/<pid>/environ` drift check against the runtime env file.

Design: docs/security/ADR-12-ZERO-TRUST-ROTATION.md §12.3. The runtime
env file on tmpfs is what rout-secrets installed; the environ of the
running process is what actually holds the keys. If the two disagree —
a container restarted with a stale env, an overlay applied to the file
but not the process, a hand-edited runtime file — rotation state is a
lie and every later proof built on it is worthless.

Contract:
- compares names and value equality only; output is drifted NAMES
  (missing / extra / changed), never values and never value hashes;
- bounded reads (1 MiB) on both inputs — the gen39 lesson: an
  unbounded read in a small-cgroup checker is a self-inflicted OOM;
- duplicate keys in either input are drift, not last-wins;
- `--ignore` names (container-injected PATH/HOME/...) are excluded
  from the extra set; ignored names present in the env file are still
  compared, so the ignore list cannot hide a changed secret;
- exit 0 = no drift, 1 = drift or unreadable input (fail closed).

Typical timer use (not wired by this change; own GO/generation):
    rout-environ-drift.py --env-file /run/rout-app/runtime.env \
        --pid "$(systemctl show -p MainPID --value rout-single)" \
        --ignore PATH,HOME,HOSTNAME,TERM
"""
from __future__ import annotations

import argparse
import re
import stat
import sys
from pathlib import Path

KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
MAX_BYTES = 1024 * 1024


class DriftError(RuntimeError):
    pass


def read_bounded(path: Path, label: str) -> bytes:
    try:
        with path.open("rb") as fh:
            data = fh.read(MAX_BYTES + 1)
    except OSError as exc:
        raise DriftError(f"{label} unreadable: {path}") from exc
    if len(data) > MAX_BYTES:
        raise DriftError(f"{label} larger than {MAX_BYTES} bytes: {path}")
    return data


def parse_environ(data: bytes) -> tuple[dict[str, str], set[str]]:
    """NUL-separated KEY=value entries, as in /proc/<pid>/environ."""
    values: dict[str, str] = {}
    duplicates: set[str] = set()
    for entry in data.split(b"\x00"):
        if not entry:
            continue
        key, sep, value = entry.partition(b"=")
        if not sep:
            raise DriftError("environ entry without '='")
        try:
            name = key.decode("utf-8")
            text = value.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DriftError("environ entry is not UTF-8") from exc
        if not KEY_RE.fullmatch(name):
            raise DriftError(f"environ entry with invalid name {name!r}")
        if name in values:
            duplicates.add(name)
        values[name] = text
    return values, duplicates


def unquote(value: str, label: str, key: str) -> str:
    """Inverse of rout-secrets.render_runtime quoting, fail-closed."""
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        inner = value[1:-1]
        if "'" in inner:
            raise DriftError(f"{label}: malformed single-quoted value for {key}")
        return inner
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        inner = value[1:-1]
        out: list[str] = []
        i = 0
        while i < len(inner):
            ch = inner[i]
            if ch == "\\":
                if i + 1 >= len(inner) or inner[i + 1] not in ("\\", '"', "$"):
                    raise DriftError(f"{label}: bad escape in value for {key}")
                out.append(inner[i + 1])
                i += 2
            elif ch == '"':
                raise DriftError(f"{label}: malformed double-quoted value for {key}")
            else:
                out.append(ch)
                i += 1
        return "".join(out)
    return value


def parse_env_file(data: bytes, label: str) -> tuple[dict[str, str], set[str]]:
    if b"\x00" in data or b"\r" in data:
        raise DriftError(f"{label}: NUL or CR byte in env file")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DriftError(f"{label}: env file is not UTF-8") from exc
    values: dict[str, str] = {}
    duplicates: set[str] = set()
    for lineno, raw in enumerate(text.splitlines(), 1):
        if not raw or raw.startswith("#"):
            continue
        key, sep, value = raw.partition("=")
        if not sep or not KEY_RE.fullmatch(key):
            raise DriftError(f"{label}:{lineno}: invalid dotenv line")
        if key in values:
            duplicates.add(key)
        values[key] = unquote(value.strip(), label, key)
    return values, duplicates


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--env-file", type=Path, required=True)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--pid", type=int, help="read /proc/<pid>/environ")
    source.add_argument("--environ-file", type=Path,
                        help="NUL-separated environ capture (CI/tests)")
    parser.add_argument("--ignore", default="",
                        help="comma-separated names allowed as extra in environ")
    args = parser.parse_args(argv)

    ignore = {n.strip() for n in args.ignore.split(",") if n.strip()}
    for name in ignore:
        if not KEY_RE.fullmatch(name):
            print(f"rout-environ-drift: FAIL invalid ignore name {name!r}", file=sys.stderr)
            return 1
    try:
        st = args.env_file.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise DriftError(f"env file must be a regular file, not a symlink: {args.env_file}")
        if stat.S_IMODE(st.st_mode) & ~0o600:
            raise DriftError(f"env file mode wider than 0600: {args.env_file}")
        expected, env_dupes = parse_env_file(
            read_bounded(args.env_file, "env file"), str(args.env_file))
        environ_path = (
            Path(f"/proc/{args.pid}/environ") if args.pid is not None else args.environ_file
        )
        actual, environ_dupes = parse_environ(read_bounded(environ_path, "environ"))
    except DriftError as exc:
        print(f"rout-environ-drift: FAIL {exc}", file=sys.stderr)
        return 1

    missing = sorted(set(expected) - set(actual))
    extra = sorted((set(actual) - set(expected)) - ignore)
    changed = sorted(
        name for name in set(expected) & set(actual) if expected[name] != actual[name]
    )
    duplicates = sorted(env_dupes | environ_dupes)
    drift = bool(missing or extra or changed or duplicates)
    print(
        "environ_drift "
        f"expected={len(expected)} actual={len(actual)} "
        f"missing={','.join(missing) or 'none'} "
        f"extra={','.join(extra) or 'none'} "
        f"changed={','.join(changed) or 'none'} "
        f"duplicates={','.join(duplicates) or 'none'} "
        f"verdict={'DRIFT' if drift else 'OK'}"
    )
    return 1 if drift else 0


if __name__ == "__main__":
    raise SystemExit(main())
