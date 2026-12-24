#!/usr/bin/env python3
"""Transactional shadow-slot (`_NEXT`) rotation harness.

Design: docs/security/ADR-12-ZERO-TRUST-ROTATION.md. This harness is the
mechanical half of a rotation; it never calls a provider and never
prints a secret value. The provider canary (a real call on a throwaway
resource, e.g. the storage pair-test) stays with the caller, which
records its verdict in a canary file this harness gates on.

Slot lifecycle for an active key NAME in a decrypted dotenv file:

    stage     NAME_NEXT=<new> added beside NAME=<old>   (state: staged)
    canary    caller proves NAME_NEXT against the provider and writes
              {slot, result:"pass", probe, checked_at}  (gate, not code)
    promote   requires a fresh canary pass; NAME_PREV=<old>,
              NAME=<new>, NAME_NEXT removed            (state: promoted)
    verify    caller proves the promoted value live, then
              NAME_PREV removed                        (state: verified)
    rollback  from staged: NAME_NEXT removed. From promoted:
              NAME=<old from NAME_PREV>, slots removed (state: rolled-back)

Rules that exist because of gen41 (a mismatched pair installed with no
pre-install proof, live storage broken until gen48):
- promote without a canary file, with a failing/stale canary, or with a
  canary for a different slot is refused and changes nothing;
- the old value survives promote as NAME_PREV until verify, so rollback
  inside the window needs no custody bundle and no provider console;
- parsing is strict and round-trips the runtime.env shape
  (rout-secrets.render_runtime): CR bytes, duplicate keys, export
  prefixes, surrounding whitespace, bare values containing whitespace
  or # and malformed quoting are hard fails (shell-sensitive parsing
  of critical keys is how values corrupt);
- every write is atomic (tempfile + fsync + rename) at mode 0600, and
  the input file must already be a regular non-symlink file no wider
  than 0600;
- output is names, states and counts only. No values, no value hashes.

State is derived from slot presence, not stored: NAME_NEXT present =
staged, NAME_PREV present = promoted, neither = resting. A file with
both slots present is refused as ambiguous rather than guessed at.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import tempfile
import time
from pathlib import Path

KEY_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
MAX_ENV_BYTES = 1024 * 1024
CANARY_MAX_AGE_SEC = 900


class RotationError(RuntimeError):
    pass


def parse_env(data: bytes, label: str) -> dict[str, str]:
    if len(data) > MAX_ENV_BYTES:
        raise RotationError(f"{label}: env larger than {MAX_ENV_BYTES} bytes")
    if b"\x00" in data:
        raise RotationError(f"{label}: NUL byte in env")
    if b"\r" in data:
        raise RotationError(f"{label}: CR byte in env (strict LF only)")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RotationError(f"{label}: env is not UTF-8") from exc
    values: dict[str, str] = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        if not raw or raw.startswith("#"):
            continue
        if raw != raw.strip():
            raise RotationError(f"{label}:{lineno}: surrounding whitespace on line")
        if raw.startswith("export "):
            raise RotationError(f"{label}:{lineno}: export prefix is not allowed")
        key, sep, value = raw.partition("=")
        if not sep or not KEY_RE.fullmatch(key):
            raise RotationError(f"{label}:{lineno}: invalid dotenv line")
        if key in values:
            raise RotationError(f"{label}:{lineno}: duplicate key {key}")
        if value != value.strip():
            raise RotationError(f"{label}:{lineno}: surrounding whitespace in value for {key}")
        values[key] = unquote_value(value, label, lineno, key)
    return values


def unquote_value(value: str, label: str, lineno: int, key: str) -> str:
    """Inverse of render_env / rout-secrets.render_runtime, fail-closed."""
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        inner = value[1:-1]
        if "'" in inner:
            raise RotationError(f"{label}:{lineno}: malformed single-quoted value for {key}")
        return inner
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        inner = value[1:-1]
        out = []
        i = 0
        while i < len(inner):
            ch = inner[i]
            if ch == "\\":
                if i + 1 >= len(inner) or inner[i + 1] not in ('\\', '"', "$"):
                    raise RotationError(f"{label}:{lineno}: bad escape in value for {key}")
                out.append(inner[i + 1])
                i += 2
            elif ch == '"':
                raise RotationError(f"{label}:{lineno}: malformed double-quoted value for {key}")
            else:
                out.append(ch)
                i += 1
        return "".join(out)
    if value[:1] in ("'", '"') or value[-1:] in ("'", '"'):
        raise RotationError(f"{label}:{lineno}: malformed quoted value for {key}")
    if any(ch.isspace() for ch in value) or "#" in value:
        raise RotationError(
            f"{label}:{lineno}: bare value for {key} contains whitespace or #; quote it"
        )
    return value


def check_slot_value(name: str, value: str) -> None:
    if not value:
        raise RotationError(f"{name}: empty slot value")
    if value != value.strip():
        raise RotationError(f"{name}: slot value has surrounding whitespace")


def render_env(values: dict[str, str]) -> bytes:
    # Same rendering contract as rout-secrets.render_runtime: single
    # quotes are literal in dotenv, double-quote fallback escapes.
    lines = []
    for key, value in values.items():
        if "'" not in value:
            lines.append(f"{key}='{value}'")
        else:
            escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")
            lines.append(f'{key}="{escaped}"')
    return ("\n".join(lines) + "\n").encode()


def read_env_file(path: Path) -> dict[str, str]:
    try:
        st = path.lstat()
    except FileNotFoundError as exc:
        raise RotationError(f"env file missing: {path}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RotationError(f"env file must be a regular file, not a symlink: {path}")
    if stat.S_IMODE(st.st_mode) & ~0o600:
        raise RotationError(
            f"env file mode {stat.S_IMODE(st.st_mode):04o} is wider than 0600: {path}"
        )
    with path.open("rb") as fh:
        data = fh.read(MAX_ENV_BYTES + 1)
    return parse_env(data, str(path))


def write_env_file(path: Path, values: dict[str, str]) -> None:
    data = render_env(values)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".rout-rotation-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def slot_state(values: dict[str, str], name: str) -> str:
    has_next = f"{name}_NEXT" in values
    has_prev = f"{name}_PREV" in values
    if has_next and has_prev:
        raise RotationError(f"{name}: both _NEXT and _PREV present; refusing to guess")
    if has_next:
        return "staged"
    if has_prev:
        return "promoted"
    return "resting"


def check_canary(path: Path, name: str, now: float) -> str:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise RotationError(f"canary file unreadable: {path}") from exc
    if len(raw) > 65536:
        raise RotationError("canary file too large")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RotationError("canary file is not valid JSON") from exc
    if not isinstance(doc, dict):
        raise RotationError("canary file must be a JSON object")
    if doc.get("slot") != name:
        raise RotationError(f"canary slot mismatch: expected {name}")
    if doc.get("result") != "pass":
        raise RotationError(f"canary result is not pass for {name}")
    probe = doc.get("probe")
    if not isinstance(probe, str) or not probe.strip():
        raise RotationError("canary probe name missing")
    checked_at = doc.get("checked_at")
    if not isinstance(checked_at, (int, float)):
        raise RotationError("canary checked_at (epoch seconds) missing")
    age = now - float(checked_at)
    if age < -60 or age > CANARY_MAX_AGE_SEC:
        raise RotationError(
            f"canary for {name} is stale or future-dated (age {int(age)}s, max {CANARY_MAX_AGE_SEC}s)"
        )
    return probe.strip()


def cmd_stage(args: argparse.Namespace) -> int:
    values = read_env_file(args.env_file)
    name = args.slot
    if name not in values:
        raise RotationError(f"{name}: active key not present; nothing to rotate")
    if slot_state(values, name) != "resting":
        raise RotationError(f"{name}: slot not resting; finish or roll back first")
    check_slot_value(name, values[name])
    candidate = read_env_file(args.candidate_file)
    if set(candidate) != {f"{name}_NEXT"}:
        raise RotationError(
            f"candidate file must contain exactly {name}_NEXT, got {','.join(sorted(candidate)) or 'none'}"
        )
    check_slot_value(f"{name}_NEXT", candidate[f"{name}_NEXT"])
    if candidate[f"{name}_NEXT"] == values[name]:
        raise RotationError(f"{name}: candidate equals active value; rotation would be a no-op")
    values[f"{name}_NEXT"] = candidate[f"{name}_NEXT"]
    write_env_file(args.env_file, values)
    print(f"rotation slot={name} state=staged keys={len(values)}")
    return 0


def cmd_promote(args: argparse.Namespace) -> int:
    values = read_env_file(args.env_file)
    name = args.slot
    if slot_state(values, name) != "staged":
        raise RotationError(f"{name}: not staged; promote refused")
    probe = check_canary(args.canary_file, name, time.time())
    check_slot_value(name, values[name])
    check_slot_value(f"{name}_NEXT", values[f"{name}_NEXT"])
    values[f"{name}_PREV"] = values[name]
    values[name] = values.pop(f"{name}_NEXT")
    write_env_file(args.env_file, values)
    print(f"rotation slot={name} state=promoted probe={probe} keys={len(values)}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    values = read_env_file(args.env_file)
    name = args.slot
    if slot_state(values, name) != "promoted":
        raise RotationError(f"{name}: not promoted; verify refused")
    probe = check_canary(args.canary_file, name, time.time())
    del values[f"{name}_PREV"]
    write_env_file(args.env_file, values)
    print(f"rotation slot={name} state=verified probe={probe} keys={len(values)}")
    return 0


def cmd_rollback(args: argparse.Namespace) -> int:
    values = read_env_file(args.env_file)
    name = args.slot
    state = slot_state(values, name)
    if state == "staged":
        del values[f"{name}_NEXT"]
    elif state == "promoted":
        values[name] = values.pop(f"{name}_PREV")
    else:
        raise RotationError(f"{name}: resting; nothing to roll back")
    write_env_file(args.env_file, values)
    print(f"rotation slot={name} state=rolled-back from={state} keys={len(values)}")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    values = read_env_file(args.env_file)
    name = args.slot
    print(f"rotation slot={name} state={slot_state(values, name)} keys={len(values)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for command, func in (
        ("stage", cmd_stage),
        ("promote", cmd_promote),
        ("verify", cmd_verify),
        ("rollback", cmd_rollback),
        ("status", cmd_status),
    ):
        p = sub.add_parser(command)
        p.add_argument("--env-file", type=Path, required=True)
        p.add_argument("--slot", required=True, help="active key name, e.g. BREVO_API_KEY")
        if command == "stage":
            p.add_argument("--candidate-file", type=Path, required=True,
                           help="0600 dotenv file containing exactly <SLOT>_NEXT")
        if command in ("promote", "verify"):
            p.add_argument("--canary-file", type=Path, required=True,
                           help='JSON {slot, result:"pass", probe, checked_at}')
        p.set_defaults(func=func)
    args = parser.parse_args(argv)
    if not KEY_RE.fullmatch(args.slot) or args.slot.endswith(("_NEXT", "_PREV")):
        print("rout-rotation: FAIL invalid slot name", file=sys.stderr)
        return 1
    try:
        return args.func(args)
    except RotationError as exc:
        print(f"rout-rotation: FAIL {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
