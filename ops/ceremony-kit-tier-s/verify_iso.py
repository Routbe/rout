#!/usr/bin/env python3
"""Deterministic Live ISO / USB verifier — fail-closed.

ROUT / Delplanche. Ceremony use: before booting the air-gapped
machine, verify the Live ISO (or a prepared USB tree) against a
pinned OpenPGP fingerprint + SHA-256, offline, with no trust in
filenames, keyservers, or the medium itself.

Fail-closed rules:
  * every required input must exist as a regular file (symlinks
    refused for ISO/sig/hash/key inputs);
  * the .sha256 file must be exactly one line
    "<64-hex>  <iso-basename>" (or " *<basename>") and match;
  * the pinned key file must contain exactly the pinned fingerprint
    (40 hex, compared after import via --with-colons);
  * detached signature verification must emit VALIDSIG with the
    pinned fingerprint; BADSIG/ERRSIG/EXPKEYSIG/REVKEYSIG/EXPSIG
    or a missing VALIDSIG is a failure, never a warning;
  * USB tree manifest: sorted "<sha256>  <relpath>" lines, exact
    set equality with the tree, no symlinks, no traversal, no
    duplicates, no extra/missing files.
Output is deterministic JSON (sorted keys, no timestamps).
Exit 0 = PASS, 1 = FAIL with reasons. Fake keys only in tests.
"""
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_FPR = re.compile(r"^[0-9A-F]{40}$")


def _sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _regular_file(path: pathlib.Path, label: str, reasons: list) -> bool:
    if path.is_symlink():
        reasons.append(f"{label}: symlink refused")
        return False
    if not path.is_file():
        reasons.append(f"{label}: missing or not a regular file")
        return False
    return True


def normalize_fingerprint(fpr: str) -> str:
    return re.sub(r"\s+", "", fpr).upper()


def verify_iso(iso, sha256_file, sig_file, key_file, pinned_fingerprint) -> dict:
    iso, sha256_file, sig_file, key_file = (
        pathlib.Path(iso), pathlib.Path(sha256_file),
        pathlib.Path(sig_file), pathlib.Path(key_file))
    pinned = normalize_fingerprint(pinned_fingerprint)
    reasons = []
    if not _FPR.match(pinned):
        reasons.append("pinned fingerprint: not 40 hex chars")
    ok = all([
        _regular_file(iso, "iso", reasons),
        _regular_file(sha256_file, "sha256 file", reasons),
        _regular_file(sig_file, "signature", reasons),
        _regular_file(key_file, "pinned key", reasons),
    ])
    digest = None
    if ok:
        if iso.stat().st_size == 0:
            reasons.append("iso: empty")
        digest = _sha256_file(iso)
        lines = sha256_file.read_text(encoding="utf-8", errors="strict").splitlines()
        if len(lines) != 1:
            reasons.append("sha256 file: must contain exactly one line")
        else:
            m = re.match(r"^([0-9a-f]{64}) [ *](.+)$", lines[0])
            if not m:
                reasons.append("sha256 file: malformed line")
            else:
                if m.group(2) != iso.name:
                    reasons.append("sha256 file: filename does not match iso basename")
                if m.group(1) != digest:
                    reasons.append("sha256: digest mismatch")
        reasons.extend(_verify_signature(iso, sig_file, key_file, pinned))
    return {
        "verdict": "PASS" if not reasons else "FAIL",
        "iso": iso.name,
        "sha256": digest,
        "pinned_fingerprint": pinned,
        "reasons": sorted(reasons),
    }


def _gpg(args, homedir):
    env = dict(os.environ, GNUPGHOME=str(homedir), LC_ALL="C")
    return subprocess.run(
        ["gpg", "--batch", "--yes", "--homedir", str(homedir)] + args,
        capture_output=True, text=True, env=env, timeout=120)


def _verify_signature(iso, sig_file, key_file, pinned) -> list:
    reasons = []
    with tempfile.TemporaryDirectory(prefix="rout-ceremony-gnupg-") as tmp:
        homedir = pathlib.Path(tmp)
        os.chmod(homedir, 0o700)
        imp = _gpg(["--import", str(key_file)], homedir)
        if imp.returncode != 0:
            return ["gpg: pinned key import failed"]
        listing = _gpg(["--with-colons", "--with-fingerprint",
                        "--list-keys"], homedir)
        fprs = [line.split(":")[9] for line in listing.stdout.splitlines()
                if line.startswith("fpr:")]
        if fprs != [pinned]:
            reasons.append(
                f"gpg: key file fingerprints {fprs} != pinned [{pinned}]")
            return reasons
        ver = _gpg(["--status-fd", "1", "--verify",
                    str(sig_file), str(iso)], homedir)
        status = [line for line in ver.stdout.splitlines()
                  if line.startswith("[GNUPG:]")]
        bad = [s for s in status if any(
            tag in s for tag in
            ("BADSIG", "ERRSIG", "EXPKEYSIG", "REVKEYSIG", "EXPSIG",
             "KEYEXPIRED", "KEYREVOKED"))]
        if bad:
            reasons.append(f"gpg: bad signature status {bad}")
        valid = [s.split()[2] for s in status
                 if s.startswith("[GNUPG:] VALIDSIG ") and len(s.split()) > 2]
        if valid != [pinned]:
            reasons.append(f"gpg: VALIDSIG {valid} != pinned [{pinned}]")
        if ver.returncode != 0 and not reasons:
            reasons.append(f"gpg: verify exit {ver.returncode}")
    return reasons


def make_manifest(root) -> str:
    """Deterministic manifest text for a USB tree (sorted relpaths)."""
    root = pathlib.Path(root)
    lines = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"symlink in tree: {path}")
        if path.is_file():
            rel = path.relative_to(root).as_posix()
            lines.append(f"{_sha256_file(path)}  {rel}")
    return "\n".join(sorted(lines, key=lambda l: l[66:])) + "\n"


def verify_tree(root, manifest_file) -> dict:
    root, manifest_file = pathlib.Path(root), pathlib.Path(manifest_file)
    reasons = []
    if root.is_symlink() or not root.is_dir():
        reasons.append("tree: missing or symlink")
    if not _regular_file(manifest_file, "manifest", reasons):
        return {"verdict": "FAIL", "reasons": sorted(reasons)}
    entries = {}
    raw_lines = manifest_file.read_text(encoding="utf-8").splitlines()
    relpaths = []
    for line in raw_lines:
        m = re.match(r"^([0-9a-f]{64})  (.+)$", line)
        if not m:
            reasons.append(f"manifest: malformed line {line[:80]!r}")
            continue
        digest, rel = m.groups()
        if rel in entries:
            reasons.append(f"manifest: duplicate {rel}")
        if rel.startswith("/") or ".." in pathlib.PurePosixPath(rel).parts:
            reasons.append(f"manifest: traversal {rel}")
        entries[rel] = digest
        relpaths.append(rel)
    if relpaths != sorted(relpaths):
        reasons.append("manifest: not sorted by relpath")
    on_disk = {}
    if root.is_dir() and not root.is_symlink():
        for path in sorted(root.rglob("*")):
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                reasons.append(f"tree: symlink {rel}")
            elif path.is_file():
                on_disk[rel] = _sha256_file(path)
    for rel in sorted(set(entries) - set(on_disk)):
        reasons.append(f"tree: missing {rel}")
    for rel in sorted(set(on_disk) - set(entries)):
        reasons.append(f"tree: extra {rel}")
    for rel in sorted(set(entries) & set(on_disk)):
        if entries[rel] != on_disk[rel]:
            reasons.append(f"tree: digest mismatch {rel}")
    return {
        "verdict": "PASS" if not reasons else "FAIL",
        "files": len(on_disk),
        "reasons": sorted(reasons),
    }


def main(argv) -> int:
    if len(argv) == 6 and argv[1] == "iso":
        result = verify_iso(argv[2], argv[3], argv[4], argv[5],
                            os.environ.get("ROUT_PINNED_FPR", ""))
        # argv form: iso <iso> <sha256> <sig> <key> + env fingerprint
    elif len(argv) == 7 and argv[1] == "iso":
        result = verify_iso(argv[2], argv[3], argv[4], argv[5], argv[6])
    elif len(argv) == 4 and argv[1] == "tree":
        result = verify_tree(argv[2], argv[3])
    elif len(argv) == 3 and argv[1] == "manifest":
        sys.stdout.write(make_manifest(argv[2]))
        return 0
    else:
        print(__doc__, file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
