#!/usr/bin/env python3
"""Blind, offline verification of a ROUT custody export plaintext.

Reads decrypted plaintext ONLY from stdin (pipe from `age -d`), prints
counts and key NAMES only -- never a value, never a digest of a value
except in the explicit opt-in parity mode below.

    age -d -i ~/.ssh/id_ed25519 rout-all-secrets-custody-20261224.env.age \
        | python3 rout-verify.py

Format checked is the exact inverse of rout-custody-export.py
(build_plaintext/render_value): comment header, three ordered sections
(rout/admin/cron), every value canonically single-quoted (double-quoted
with \\\\, \\" and \\$ escapes only when the value contains a single
quote). Anything else is a failure, reported by name/count only.

Optional ephemeral HMAC parity (offline, no network):
  * v9 side and this side share a one-time key (>=32 bytes, hex) via
    env ROUT_CUSTODY_HMAC_KEY_HEX -- never argv, never a file here.
  * `--parity-out FILE` writes {"NAME": hmac_sha256_hex, ...} where
    the HMAC input is NAME + NUL + unquoted value. Names+digests only.
  * `--parity-in FILE` compares such a file against this plaintext and
    reports match/mismatch/missing/extra NAMES only.
  * Delete the parity file and the key after use; a parity file plus a
    leaked key would allow offline guessing of low-entropy values.
Without a parity flag nothing is emitted and no key is read.

Exit 0 = PASS, 1 = FAIL (revoke nothing), 2 = usage/input error.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys

EXPECTED = {"rout": 135, "admin": 25, "cron": 2}
PREFIX = {"rout": "ROUT_", "admin": "ADMIN_", "cron": "CRON_"}
ORDER = ("rout", "admin", "cron")
BRIDGING = ("ROUT_BREVO_API_KEY", "ROUT_SCALEWAY_ACCESS_KEY",
            "ROUT_SCALEWAY_SECRET_KEY")
# Unset from rout by the gen41 overlay; must stay absent in this export.
FORBIDDEN = ("ROUT_SMTP_PASS_AUTH", "ROUT_SMTP_PASS_SYSTEM")
KEY_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
HEADER_COUNTS_RE = re.compile(
    r"^# generated_utc=\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z counts "
    r"rout=(\d+) admin=(\d+) cron=(\d+)$")
SECTION_RE = re.compile(r"^# section (rout|admin|cron) prefix "
                        r"(ROUT_|ADMIN_|CRON_) keys (\d+)$")
FIXED_HEADER = (
    "# ROUT secrets custody export v1",
    None,  # generated_utc/counts line, regex-checked
    "# Keys are <SECTION>_<exact runtime key>; strip the first",
    "# ROUT_/ADMIN_/CRON_ prefix to recover the runtime env files.",
)


def render_value(value: str) -> str:
    """Canonical quoting, identical to the exporter."""
    if "'" not in value:
        return f"'{value}'"
    escaped = value.replace("\\", "\\\\").replace('"', '\\"') \
                   .replace("$", "\\$")
    return f'"{escaped}"'


def unquote(token: str) -> str | None:
    """Inverse of render_value; None if not canonically quoted."""
    if len(token) >= 2 and token[0] == "'" and token[-1] == "'":
        inner = token[1:-1]
        if "'" in inner:
            return None
        value = inner
    elif len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        inner, out, i = token[1:-1], [], 0
        while i < len(inner):
            ch = inner[i]
            if ch == "\\" and i + 1 < len(inner) and inner[i + 1] in '\\"$':
                out.append(inner[i + 1])
                i += 2
            elif ch in '"\\':
                return None
            else:
                out.append(ch)
                i += 1
        value = "".join(out)
    else:
        return None
    # Canonical form must reproduce the token byte-for-byte: catches
    # needless double-quoting, stray escapes and quoting drift.
    return value if render_value(value) == token else None


def verify(data: bytes) -> tuple[dict[str, str], list[str], dict]:
    """Return (entries, problems, stats). Problems carry names only."""
    problems: list[str] = []
    stats = {"cr_bytes": data.count(b"\r"), "nul_bytes": data.count(b"\x00"),
             "bom": data.startswith(b"\xef\xbb\xbf"),
             "final_newline": data.endswith(b"\n"),
             "blank_lines": 0, "unparsable_lines": 0}
    if stats["cr_bytes"]:
        problems.append(f"CR bytes present: {stats['cr_bytes']}")
    if stats["nul_bytes"]:
        problems.append(f"NUL bytes present: {stats['nul_bytes']}")
    if stats["bom"]:
        problems.append("UTF-8 BOM present")
    if not stats["final_newline"]:
        problems.append("missing final newline")
    if data.endswith(b"\n\n"):
        problems.append("trailing blank line(s)")
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError:
        problems.append("plaintext is not strict UTF-8")
        return {}, problems, stats

    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()  # the single final newline
    stats["blank_lines"] = sum(1 for ln in lines if ln == "")
    if stats["blank_lines"]:
        problems.append(f"blank lines: {stats['blank_lines']}")

    if len(lines) < len(FIXED_HEADER):
        problems.append("header truncated")
        return {}, problems, stats
    for idx, want in enumerate(FIXED_HEADER):
        if want is not None and lines[idx] != want:
            problems.append(f"header line {idx + 1} mismatch")
    m = HEADER_COUNTS_RE.match(lines[1])
    if not m:
        problems.append("header generated_utc/counts line malformed")
        header_counts = {}
    else:
        header_counts = dict(zip(ORDER, (int(g) for g in m.groups())))
        if header_counts != EXPECTED:
            problems.append(f"header counts {header_counts} != {EXPECTED}")

    entries: dict[str, str] = {}
    counts = {label: 0 for label in ORDER}
    empty, edge_ws, control, bad_quote, duplicates = [], [], [], [], []
    section_idx = -1
    current: str | None = None
    for lineno, line in enumerate(lines[len(FIXED_HEADER):],
                                  len(FIXED_HEADER) + 1):
        if line == "":
            continue  # already counted/reported above
        sm = SECTION_RE.match(line)
        if sm:
            label, prefix, declared = sm.group(1), sm.group(2), int(sm.group(3))
            section_idx += 1
            if section_idx >= len(ORDER) or ORDER[section_idx] != label:
                problems.append(f"line {lineno}: section {label} out of order")
            if prefix != PREFIX[label]:
                problems.append(f"line {lineno}: section {label} prefix mismatch")
            if declared != EXPECTED[label]:
                problems.append(
                    f"section {label} declares {declared} != {EXPECTED[label]}")
            current = label
            continue
        if line.startswith("#") or current is None:
            stats["unparsable_lines"] += 1
            problems.append(f"line {lineno}: unexpected comment/content line")
            continue
        name, sep, token = line.partition("=")
        prefix = PREFIX[current]
        if not sep or not name.startswith(prefix) \
                or not KEY_RE.fullmatch(name[len(prefix):]):
            stats["unparsable_lines"] += 1
            problems.append(f"line {lineno}: malformed entry in section {current}")
            continue
        counts[current] += 1
        if name in entries:
            duplicates.append(name)
            continue
        value = unquote(token)
        if value is None:
            bad_quote.append(name)
            entries[name] = ""  # keep name for counts; value unusable
            continue
        entries[name] = value
        if value == "":
            empty.append(name)
        if value != value.strip():
            edge_ws.append(name)
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
            control.append(name)

    if section_idx != len(ORDER) - 1:
        problems.append(f"sections seen: {section_idx + 1} != 3")
    if counts != EXPECTED:
        problems.append(f"per-source counts {counts} != {EXPECTED}")
    for label, names in (("empty values", empty),
                         ("leading/trailing whitespace in value", edge_ws),
                         ("control characters in value", control),
                         ("non-canonical quoting", bad_quote),
                         ("duplicate names", duplicates)):
        if names:
            problems.append(f"{label}: {sorted(names)}")
    missing_bridging = [n for n in BRIDGING if n not in entries]
    if missing_bridging:
        problems.append(f"bridging keys missing: {missing_bridging}")
    present_forbidden = [n for n in FORBIDDEN if n in entries]
    if present_forbidden:
        problems.append(f"must-be-absent keys present: {present_forbidden}")
    stats.update(counts=counts, total=sum(counts.values()),
                 bridging=sum(1 for n in BRIDGING if n in entries),
                 empty=len(empty), edge_ws=len(edge_ws),
                 control=len(control), bad_quote=len(bad_quote),
                 duplicates=len(duplicates))
    return entries, problems, stats


def parity_digests(entries: dict[str, str]) -> dict[str, str] | None:
    raw = os.environ.get("ROUT_CUSTODY_HMAC_KEY_HEX", "")
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        print("parity: ROUT_CUSTODY_HMAC_KEY_HEX is not hex", file=sys.stderr)
        return None
    if len(key) < 32:
        print("parity: ephemeral key must be >=32 bytes hex", file=sys.stderr)
        return None
    return {name: hmac.new(key, name.encode() + b"\x00" + value.encode(),
                           hashlib.sha256).hexdigest()
            for name, value in entries.items()}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--parity-out", metavar="FILE",
                       help="write name->HMAC map (ephemeral key via env)")
    group.add_argument("--parity-in", metavar="FILE",
                       help="compare name->HMAC map, report names only")
    args = ap.parse_args()

    data = sys.stdin.buffer.read()
    if not data:
        print("no plaintext on stdin (pipe `age -d ...` into this script)",
              file=sys.stderr)
        return 2
    entries, problems, stats = verify(data)
    c = stats.get("counts", {})
    print(f"counts rout={c.get('rout', 0)} admin={c.get('admin', 0)} "
          f"cron={c.get('cron', 0)} total={stats.get('total', 0)} "
          f"(expected 135/25/2 total=162)")
    print(f"bridging={stats.get('bridging', 0)}/3 "
          f"empty={stats.get('empty', 0)} edge_whitespace={stats.get('edge_ws', 0)} "
          f"control_chars={stats.get('control', 0)} "
          f"bad_quoting={stats.get('bad_quote', 0)} "
          f"duplicates={stats.get('duplicates', 0)} "
          f"cr_bytes={stats['cr_bytes']} nul_bytes={stats['nul_bytes']} "
          f"blank_lines={stats['blank_lines']} "
          f"unparsable={stats['unparsable_lines']}")
    for problem in problems:
        print(f"FAIL {problem}")

    parity_ok = True
    if args.parity_out or args.parity_in:
        digests = parity_digests(entries) if not problems else None
        if problems:
            print("parity: skipped, structural verification failed")
            parity_ok = False
        elif digests is None:
            parity_ok = False
        elif args.parity_out:
            if os.path.exists(args.parity_out):
                print("parity: refusing to overwrite existing file",
                      file=sys.stderr)
                parity_ok = False
            else:
                fd = os.open(args.parity_out,
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as fh:
                    json.dump(digests, fh, sort_keys=True)
                    fh.write("\n")
                print(f"parity: wrote {len(digests)} name/HMAC pairs "
                      "(delete after use)")
        else:
            try:
                with open(args.parity_in) as fh:
                    theirs = json.load(fh)
                if not isinstance(theirs, dict) or not all(
                        isinstance(k, str) and isinstance(v, str)
                        for k, v in theirs.items()):
                    raise ValueError
            except (OSError, ValueError):
                print("parity: input is not a name->digest JSON object",
                      file=sys.stderr)
                parity_ok = False
            else:
                mismatch = sorted(n for n in digests.keys() & theirs.keys()
                                  if not hmac.compare_digest(digests[n],
                                                             theirs[n]))
                missing = sorted(theirs.keys() - digests.keys())
                extra = sorted(digests.keys() - theirs.keys())
                match = len(digests) - len(mismatch) - len(extra)
                print(f"parity match={match} mismatch={mismatch} "
                      f"missing_here={missing} extra_here={extra}")
                parity_ok = not (mismatch or missing or extra)

    ok = not problems and parity_ok
    print("VERDICT:", "PASS 162 + 3" if ok else
          "FAIL - stop, revoke nothing, report counts/names only")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
