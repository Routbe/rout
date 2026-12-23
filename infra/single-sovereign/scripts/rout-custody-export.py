#!/usr/bin/env python3
"""Blind secrets-custody export for the single-sovereign node.

Reads the three tmpfs runtime env files (app, admin, cron) in memory
only, merges them under ROUT_/ADMIN_/CRON_ key prefixes (exact key
names preserved after the prefix, so the same key in two sections
cannot collide), and pipes the merged plaintext via stdin -- never
argv, never a file, never the log -- to `age` for dual-recipient
encryption:

  1. the v9 node's own age recipient (decryptable on-node with the
     identity in /etc/rout/secrets), and
  2. the operator's offline SSH ed25519 key (decryptable off-node
     with `age -d -i <ssh private key>`), so custody survives loss
     of the node and of its age identity.

Recipients are constants in this file, deliberately not configurable
by environment or argv: a custody export that can be re-pointed at
another recipient by configuration is not custody. The SSH key blob
is checked against its pinned SHA256 fingerprint at runtime, and the
ciphertext header must carry exactly two recipient stanzas
(X25519 + ssh-ed25519) before anything is written or printed.

Ciphertext lands atomically at
/var/lib/rout/custody/rout-all-secrets-custody.env.age (0600). Only
metadata and the ciphertext itself reach stdout (journal+console):
key counts per section, ciphertext sha256/size, and base64 chunks of
the ciphertext between markers, so the export can be retrieved
blind from the console log without SSH and without any plaintext
ever leaving the node. Any failure is fail-closed: no markers, no
partial ciphertext, the previous good export stays untouched.
"""
from __future__ import annotations

import base64
import hashlib
import os
import re
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

# v9 node age recipient (public key; identity stays on-node).
NODE_AGE_RECIPIENT = (
    "age1txx04nrnnka777tp6wmd05ynjxew5229nxt8u3unnfrjzqnqx9cqn6404t"
)
# Operator offline SSH recipient (public key only).
OPERATOR_SSH_RECIPIENT = (
    "ssh-ed25519 "
    "AAAAC3NzaC1lZDI1NTE5AAAAIF1WVzOO7wkk12RcvRz595wkkDWpZuEe5UV3WrqCuEKl"
)
OPERATOR_SSH_FINGERPRINT = "SHA256:SDOMotyuBltBjO1gbzgBPOHxM7VJ4TWBHIqfUj41gfo"
RECIPIENTS = (NODE_AGE_RECIPIENT, OPERATOR_SSH_RECIPIENT)

SECTIONS = (
    # (label, key prefix, env override, default runtime path)
    ("rout", "ROUT_", "ROUT_CUSTODY_APP_RUNTIME", "/run/rout-app/runtime.env"),
    ("admin", "ADMIN_", "ROUT_CUSTODY_ADMIN_RUNTIME",
     "/run/rout-admin/runtime.env"),
    ("cron", "CRON_", "ROUT_CUSTODY_CRON_RUNTIME", "/run/rout-cron/runtime.env"),
)
KEY_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
AGE_HEADER = b"age-encryption.org/v1\n"
EXPECTED_STANZAS = ("X25519", "ssh-ed25519")
B64_CHUNK = 256


class CustodyError(RuntimeError):
    pass


def env_path(name: str, default: str) -> Path:
    return Path(os.environ.get(name, default))


def check_recipients() -> None:
    if len(RECIPIENTS) != 2:
        raise CustodyError(f"recipient count must be 2, got {len(RECIPIENTS)}")
    node, ssh = RECIPIENTS
    if not re.fullmatch(r"age1[0-9a-z]{58}", node):
        raise CustodyError("node age recipient malformed")
    parts = ssh.split()
    if len(parts) != 2 or parts[0] != "ssh-ed25519":
        raise CustodyError("operator ssh recipient malformed")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except ValueError as exc:
        raise CustodyError("operator ssh recipient not base64") from exc
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode()
    if "SHA256:" + digest.rstrip("=") != OPERATOR_SSH_FINGERPRINT:
        raise CustodyError("operator ssh recipient fingerprint mismatch")


def check_runtime_file(path: Path, label: str) -> bytes:
    try:
        st = path.lstat()
    except FileNotFoundError as exc:
        raise CustodyError(f"{label} runtime env missing: {path}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise CustodyError(f"{label} runtime env must be a regular file: {path}")
    if stat.S_IMODE(st.st_mode) & ~0o600:
        raise CustodyError(
            f"{label} runtime env mode {stat.S_IMODE(st.st_mode):04o} "
            f"is wider than 0600: {path}")
    if os.geteuid() == 0 and st.st_uid not in (0, 10001, 10002):
        raise CustodyError(f"{label} runtime env has unexpected owner: {path}")
    # O_NOFOLLOW closes the lstat->open symlink swap window.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def unquote(value: str, label: str, lineno: int) -> str:
    """Inverse of rout-secrets.py render_runtime quoting."""
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        inner = value[1:-1]
        if "'" in inner:
            raise CustodyError(f"{label}:{lineno}: stray single quote in value")
        return inner
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        inner = value[1:-1]
        out = []
        i = 0
        while i < len(inner):
            char = inner[i]
            if char == "\\" and i + 1 < len(inner) and inner[i + 1] in '\\"$':
                out.append(inner[i + 1])
                i += 2
            elif char == '"':
                raise CustodyError(f"{label}:{lineno}: stray double quote in value")
            else:
                out.append(char)
                i += 1
        return "".join(out)
    if value != value.strip():
        raise CustodyError(f"{label}:{lineno}: surrounding whitespace in value")
    return value


def parse_dotenv(data: bytes, label: str) -> dict[str, str]:
    if b"\x00" in data:
        raise CustodyError(f"{label}: NUL byte in runtime env")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CustodyError(f"{label}: runtime env is not UTF-8") from exc
    values: dict[str, str] = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            raise CustodyError(f"{label}:{lineno}: export prefix is not allowed")
        key, sep, value = line.partition("=")
        if not sep or not KEY_RE.fullmatch(key):
            raise CustodyError(f"{label}:{lineno}: invalid dotenv line")
        if key in values:
            raise CustodyError(f"{label}:{lineno}: duplicate key {key}")
        values[key] = unquote(value, label, lineno)
    if not values:
        raise CustodyError(f"{label}: runtime env has no keys")
    return values


def render_value(value: str) -> str:
    # Same literal-dotenv quoting as rout-secrets.py render_runtime:
    # single-quoted unless the value carries a single quote.
    if "'" not in value:
        return f"'{value}'"
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")
    return f'"{escaped}"'


def build_plaintext(sections: list[tuple[str, str, dict[str, str]]]) -> bytearray:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    counts = " ".join(f"{label}={len(values)}" for label, _, values in sections)
    lines = [
        "# ROUT secrets custody export v1",
        f"# generated_utc={stamp} counts {counts}",
        "# Keys are <SECTION>_<exact runtime key>; strip the first",
        "# ROUT_/ADMIN_/CRON_ prefix to recover the runtime env files.",
    ]
    for label, prefix, values in sections:
        lines.append(f"# section {label} prefix {prefix} keys {len(values)}")
        for key, value in values.items():
            lines.append(f"{prefix}{key}={render_value(value)}")
    return bytearray(("\n".join(lines) + "\n").encode())


def encrypt(age_bin: str, plaintext: bytearray) -> bytes:
    argv = [age_bin, "--encrypt"]
    for recipient in RECIPIENTS:
        argv += ["--recipient", recipient]
    env = {"PATH": "/usr/bin:/bin",
           "HOME": "/root" if os.geteuid() == 0 else os.environ.get("HOME", "/tmp")}
    try:
        proc = subprocess.run(
            argv,
            input=bytes(plaintext),  # stdin only; never argv/file/log
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
            check=False,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CustodyError("age encrypt could not run") from exc
    if proc.returncode != 0:
        # Never echo age stderr into the journal.
        raise CustodyError(f"age encrypt failed (exit {proc.returncode})")
    ciphertext = proc.stdout
    if not ciphertext.startswith(AGE_HEADER):
        raise CustodyError("age output is not an age v1 file")
    header = ciphertext.split(b"\n---", 1)[0]
    stanzas = tuple(
        line.split()[1].decode("ascii", "replace")
        for line in header.splitlines()
        if line.startswith(b"-> ")
    )
    if stanzas != EXPECTED_STANZAS:
        raise CustodyError(
            f"ciphertext recipient stanzas {stanzas} != {EXPECTED_STANZAS}")
    return ciphertext


def write_ciphertext(path: Path, ciphertext: bytes) -> None:
    parent = path.parent
    try:
        os.mkdir(parent, 0o700)
    except FileExistsError:
        pass
    except OSError as exc:
        raise CustodyError(f"custody directory cannot be created: {parent}") from exc
    st = parent.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise CustodyError(f"custody parent must be a directory: {parent}")
    if stat.S_IMODE(st.st_mode) & ~0o700:
        raise CustodyError(
            f"custody directory mode {stat.S_IMODE(st.st_mode):04o} "
            f"is wider than 0700: {parent}")
    fd, tmp_name = tempfile.mkstemp(prefix=".custody.", dir=str(parent))
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(ciphertext)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        dir_fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
        raise


def main() -> int:
    try:
        if os.geteuid() != 0 and os.environ.get(
                "ROUT_CUSTODY_ALLOW_NON_ROOT") != "1":
            raise CustodyError("custody export must run as root")
        check_recipients()
        age_bin = os.environ.get("ROUT_CUSTODY_AGE_BIN", "/usr/bin/age")
        if not os.path.isabs(age_bin):
            raise CustodyError("age binary path must be absolute")
        sections = []
        for label, prefix, override, default in SECTIONS:
            data = check_runtime_file(env_path(override, default), label)
            sections.append((label, prefix, parse_dotenv(data, label)))
        counts = {label: len(values) for label, _, values in sections}
        plaintext = build_plaintext(sections)
        try:
            ciphertext = encrypt(age_bin, plaintext)
        finally:
            # Best-effort wipe of the merged buffer; per-value Python
            # strings are not erasable and are not claimed to be.
            for i in range(len(plaintext)):
                plaintext[i] = 0
            del plaintext, sections
        output = env_path(
            "ROUT_CUSTODY_OUTPUT",
            "/var/lib/rout/custody/rout-all-secrets-custody.env.age")
        write_ciphertext(output, ciphertext)
    except (CustodyError, OSError) as exc:
        print(f"ROUT_CUSTODY_FAIL {exc}", file=sys.stderr, flush=True)
        return 1
    digest = hashlib.sha256(ciphertext).hexdigest()
    counts_text = " ".join(f"{label}={count}" for label, count in counts.items())
    print("ROUT_CUSTODY_BEGIN v1", flush=True)
    print(f"ROUT_CUSTODY counts {counts_text} total={sum(counts.values())}",
          flush=True)
    print(f"ROUT_CUSTODY sha256={digest} size={len(ciphertext)} recipients=2",
          flush=True)
    encoded = base64.b64encode(ciphertext).decode()
    for i in range(0, len(encoded), B64_CHUNK):
        print(f"ROUT_CUSTODY_B64 {encoded[i:i + B64_CHUNK]}", flush=True)
    print(f"ROUT_CUSTODY_END sha256={digest}", flush=True)
    return 0



if __name__ == "__main__":
    sys.exit(main())
