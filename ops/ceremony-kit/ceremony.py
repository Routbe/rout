#!/usr/bin/env python3
"""ROUT air-gap PQ ceremony kit (Fase 0). Zero dependencies, stdlib only.

Offline, deterministic, fail-closed tooling for the cold-root ceremony:
preflight air-gap guard, deterministic ceremony steps, 2-of-3 split with
checksums and RAM roundtrip, pre-signed revocation template, hardware
checklist (Nitrokey 3 / TKey) and a public-only export scanner.

No real secrets belong in this repository or in tests. Every test vector
is fake and labelled FAKE-TEST-ONLY. Private-key patterns are assembled
at runtime (same precedent as .github/workflows/gitleaks.yml) so no
literal secret pattern lives in the repo.

Attribution: ROUT / Delplanche.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import sys

KIT_VERSION = "0.1.0-fase0"

# ---------------------------------------------------------------- preflight
# Simulated input schema (strict: unknown or missing keys fail closed).
SIM_KEYS = {"mounts", "swaps", "interfaces", "rfkill", "default_route"}
INTERNAL_DEV = re.compile(r"^/dev/(sd[a-z]|nvme\d|mmcblk\d|vd[a-z]|xvd[a-z])")
LIVE_FSTYPES = {"tmpfs", "overlay", "squashfs", "ramfs", "iso9660"}


def _fail(reason):
    return {"ok": False, "reason": reason}


def preflight_simulated(sim):
    """Pure guard over a simulated machine state. Fail-closed on any doubt."""
    if not isinstance(sim, dict) or set(sim) != SIM_KEYS:
        return _fail("simulated input keys must be exactly %s" % sorted(SIM_KEYS))
    for m in sim["mounts"]:
        if not isinstance(m, dict) or set(m) != {"source", "target", "fstype", "options"}:
            return _fail("malformed mount entry")
        opts = set(str(m["options"]).split(","))
        if INTERNAL_DEV.match(str(m["source"])) and "rw" in opts:
            return _fail("internal disk mounted rw: %s on %s" % (m["source"], m["target"]))
        if INTERNAL_DEV.match(str(m["source"])) and m["fstype"] not in LIVE_FSTYPES and "ro" not in opts:
            return _fail("internal disk mounted without ro: %s" % m["source"])
    if sim["swaps"]:
        return _fail("swap active: %s" % sim["swaps"])
    for iface in sim["interfaces"]:
        if not isinstance(iface, dict) or set(iface) != {"name", "state"}:
            return _fail("malformed interface entry")
        if iface["name"] != "lo" and str(iface["state"]).lower() == "up":
            return _fail("network interface up: %s" % iface["name"])
    for dev in sim["rfkill"]:
        if not isinstance(dev, dict) or set(dev) != {"type", "state"}:
            return _fail("malformed rfkill entry")
        # rfkill state: 0 = soft-blocked, 1 = unblocked, 2 = hard-blocked.
        if str(dev["type"]).lower() in ("wlan", "wifi", "bluetooth") and dev["state"] == 1:
            return _fail("%s radio unblocked" % dev["type"])
        if dev["state"] not in (0, 1, 2):
            return _fail("unknown rfkill state (fail-closed): %r" % (dev["state"],))
    if sim["default_route"]:
        return _fail("default route present")
    return {"ok": True, "reason": "air-gap preflight PASS"}


def probe_real():
    """Read the live machine into the simulated schema. Missing data raises."""
    mounts = []
    with open("/proc/mounts", encoding="utf-8") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) >= 4:
                mounts.append({"source": parts[0], "target": parts[1],
                               "fstype": parts[2], "options": parts[3]})
    swaps = []
    with open("/proc/swaps", encoding="utf-8") as fh:
        rows = fh.read().strip().splitlines()
    if len(rows) > 1:
        swaps = [r.split()[0] for r in rows[1:] if r.strip()]
    interfaces = []
    for name in sorted(os.listdir("/sys/class/net")):
        with open("/sys/class/net/%s/operstate" % name, encoding="utf-8") as fh:
            interfaces.append({"name": name, "state": fh.read().strip()})
    rfkill = []
    base = "/sys/class/rfkill"
    if os.path.isdir(base):
        for dev in sorted(os.listdir(base)):
            with open(os.path.join(base, dev, "type"), encoding="utf-8") as fh:
                dtype = fh.read().strip()
            with open(os.path.join(base, dev, "state"), encoding="utf-8") as fh:
                rfkill.append({"type": dtype, "state": int(fh.read().strip())})
    default_route = False
    with open("/proc/net/route", encoding="utf-8") as fh:
        for line in fh.read().splitlines()[1:]:
            cols = line.split()
            if len(cols) > 1 and cols[1] == "00000000":
                default_route = True
    return {"mounts": mounts, "swaps": swaps, "interfaces": interfaces,
            "rfkill": rfkill, "default_route": default_route}


# ------------------------------------------------------------------- steps
# Deterministic ceremony order. The hash pins the exact sequence: any edit
# to a step changes steps_sha256 and must be reviewed as a ceremony change.
STEPS = [
    ("01-preflight", "Boot live Linux from read-only media; run preflight guard; abort on any FAIL."),
    ("02-verify-kit", "Verify kit manifest sha256 against the printed fingerprint before generating anything."),
    ("03-hardware", "Insert Nitrokey 3 and TKey; verify attestation and firmware against the checklist."),
    ("04-pq-age-root", "Generate the hybrid PQ age cold root (ML-KEM-768 + X25519) in RAM only; never to disk."),
    ("05-offline-signing", "Generate the offline signing key on hardware; export public key and fingerprint only."),
    ("06-revocation", "Pre-sign revocation certificates for root and signing key BEFORE any export leaves."),
    ("07-split-2of3", "Split the cold root 2-of-3 with checksums; RAM roundtrip every pair; then wipe RAM copy."),
    ("08-export-public", "Assemble public-only export; run export scanner; abort on any finding."),
    ("09-seal-shares", "Seal each share separately (tamper-evident); record share checksums, never share contents."),
    ("10-shutdown", "Power off without mounting internal disk; verify export on a second machine."),
]


def steps_sha256():
    blob = "\n".join("%s %s" % s for s in STEPS).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


HARDWARE_CHECKLIST = [
    "Nitrokey 3: firmware version recorded and >= pinned minimum in README",
    "Nitrokey 3: attestation certificate verified against Nitrokey root",
    "Nitrokey 3: PIN and admin PIN set during ceremony, never written down with shares",
    "Nitrokey 3: touch confirmation required for signing operations",
    "TKey: device app measurement (UDI + app digest) recorded and matched",
    "TKey: signing app loaded from verified media, digest checked before use",
    "Both: serial numbers recorded in ceremony log (public export)",
    "Both: spare device present; loss of one device must not lose the root (2-of-3)",
]


def revocation_template(fingerprint):
    if not re.fullmatch(r"[0-9a-f]{64}", fingerprint or ""):
        raise ValueError("fingerprint must be 64 lowercase hex chars (sha256)")
    return (
        "ROUT REVOCATION CERTIFICATE (pre-signed, public)\n"
        "version: 1\n"
        "subject-fingerprint-sha256: %s\n"
        "reason: pre-signed at ceremony time; publish to revoke the subject key\n"
        "signature: <offline hardware signature over the lines above>\n"
        "attribution: ROUT / Delplanche\n" % fingerprint
    )


# ------------------------------------------------------------- 2-of-3 split
# Shamir over GF(256), polynomial x^8+x^4+x^3+x+1 (0x11b), threshold 2 of 3.
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x2 = _x << 1
    if _x2 & 0x100:
        _x2 ^= 0x11B
    _x = _x2 ^ _x  # generator 3 (2 is not primitive for 0x11b)
assert _x == 1 and len(set(_EXP[:255])) == 255
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _mul(a, b):
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def _div(a, b):
    if b == 0:
        raise ValueError("division by zero in GF(256)")
    return 0 if a == 0 else _EXP[(_LOG[a] - _LOG[b]) % 255]


SHARE_HEADER = "ROUT-SHARE v1 threshold=2-of-3"


def split_secret(secret, coeff=None):
    """Return 3 share texts. coeff injectable only for deterministic tests."""
    if not secret:
        raise ValueError("empty secret")
    if coeff is None:
        coeff = secrets.token_bytes(len(secret))
    if len(coeff) != len(secret):
        raise ValueError("coefficient length mismatch")
    commitment = hashlib.sha256(secret).hexdigest()
    shares = []
    for idx in (1, 2, 3):
        payload = bytes(s ^ _mul(c, idx) for s, c in zip(secret, coeff))
        body = "%s\nindex: %d\ncommitment-sha256: %s\npayload-b64: %s\n" % (
            SHARE_HEADER, idx, commitment, base64.b64encode(payload).decode())
        shares.append(body + "share-sha256: %s\n" % hashlib.sha256(body.encode()).hexdigest())
    return shares


def parse_share(text):
    lines = text.strip().splitlines()
    if len(lines) != 5 or lines[0] != SHARE_HEADER:
        raise ValueError("malformed share")
    body = "\n".join(lines[:4]) + "\n"
    if lines[4] != "share-sha256: " + hashlib.sha256(body.encode()).hexdigest():
        raise ValueError("share checksum mismatch (tampered or corrupt)")
    idx = int(lines[1].split(": ")[1])
    if idx not in (1, 2, 3):
        raise ValueError("share index out of range")
    commitment = lines[2].split(": ")[1]
    payload = base64.b64decode(lines[3].split(": ")[1], validate=True)
    return idx, commitment, payload


def combine_shares(texts):
    if len(texts) < 2:
        raise ValueError("threshold is 2: a single share reveals nothing and is refused")
    parsed = [parse_share(t) for t in texts]
    if len({p[0] for p in parsed}) != len(parsed):
        raise ValueError("duplicate share index")
    if len({p[1] for p in parsed}) != 1:
        raise ValueError("shares belong to different secrets (commitment mismatch)")
    (x1, _, y1), (x2, _, y2) = parsed[0], parsed[1]
    if len(y1) != len(y2):
        raise ValueError("share payload length mismatch")
    secret = bytes(_div(_mul(y1[i], x2) ^ _mul(y2[i], x1), x1 ^ x2)
                   for i in range(len(y1)))
    if hashlib.sha256(secret).hexdigest() != parsed[0][1]:
        raise ValueError("reconstructed secret fails commitment check")
    return secret


def ram_roundtrip(secret, coeff=None):
    """Split and recombine every pair in RAM; True only if all pairs match."""
    shares = split_secret(secret, coeff=coeff)
    return all(combine_shares([shares[a], shares[b]]) == secret
               for a, b in ((0, 1), (0, 2), (1, 2)))


# ------------------------------------------------------------ export scanner
ALLOWED_EXPORT = {
    "public-key.txt", "signing-public-key.txt", "fingerprints.txt",
    "revocation-cert.txt", "ceremony-log.txt", "manifest.sha256",
}
MAX_EXPORT_BYTES = 65536
# Assembled at runtime so no literal private pattern lives in the repo.
_PRIVATE_PATTERNS = [
    ("age-secret-key", re.compile("AGE-" + "SECRET-" + "KEY-1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{20,}")),
    ("pem-private-key", re.compile("-----BEGIN [A-Z ]*" + "PRIVATE" + " KEY-----")),
    ("openssh-private", re.compile("openssh-" + "key-v1")),
    ("xprv", re.compile(r"\bxprv[1-9A-HJ-NP-Za-km-z]{50,}")),
    ("share-payload", re.compile(r"payload-b64:")),
]
_SEED_LENGTHS = {12, 15, 18, 21, 24}
_WORD = re.compile(r"^[a-z]{3,8}$")


def scan_export_text(name, text):
    findings = []
    for label, pat in _PRIVATE_PATTERNS:
        if pat.search(text):
            findings.append("%s: private pattern %s" % (name, label))
    for line in text.splitlines():
        words = line.strip().split()
        if len(words) in _SEED_LENGTHS and all(_WORD.match(w) for w in words):
            findings.append("%s: possible %d-word seed phrase" % (name, len(words)))
        for token in words:
            if re.fullmatch(r"[0-9a-fA-F]{65,}", token):
                findings.append("%s: overlong hex blob (not a sha256 fingerprint)" % name)
            if len(token) >= 88 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", token) \
                    and not token.startswith(("age1", "ssh-", "SHA256:")):
                findings.append("%s: overlong base64-like blob" % name)
    return findings


def scan_export_dir(path):
    """Fail-closed: unexpected file, symlink, dir, binary or pattern = FAIL."""
    findings = []
    if not os.path.isdir(path) or os.path.islink(path):
        return ["export path is not a plain directory"]
    entries = sorted(os.listdir(path))
    if not entries:
        return ["export directory empty"]
    for name in entries:
        full = os.path.join(path, name)
        if name not in ALLOWED_EXPORT:
            findings.append("unexpected file in public export: %s" % name)
            continue
        if os.path.islink(full) or not os.path.isfile(full):
            findings.append("not a plain file: %s" % name)
            continue
        if os.path.getsize(full) > MAX_EXPORT_BYTES:
            findings.append("oversize export file: %s" % name)
            continue
        with open(full, "rb") as fh:
            raw = fh.read()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            findings.append("non-utf8/binary export file: %s" % name)
            continue
        if "\x00" in text:
            findings.append("NUL byte in export file: %s" % name)
            continue
        findings.extend(scan_export_text(name, text))
    return findings


def manifest_for(path):
    lines = []
    for name in sorted(os.listdir(path)):
        if name == "manifest.sha256":
            continue
        with open(os.path.join(path, name), "rb") as fh:
            lines.append("%s  %s" % (hashlib.sha256(fh.read()).hexdigest(), name))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------- CLI
def main(argv=None):
    ap = argparse.ArgumentParser(prog="ceremony", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("preflight"); p.add_argument("--simulate", metavar="JSON")
    sub.add_parser("steps")
    sub.add_parser("hardware-checklist")
    p = sub.add_parser("revocation-template"); p.add_argument("fingerprint")
    p = sub.add_parser("split-fake-test", help="deterministic FAKE vector only")
    p = sub.add_parser("scan-export"); p.add_argument("path")
    p = sub.add_parser("manifest"); p.add_argument("path")
    args = ap.parse_args(argv)

    if args.cmd == "preflight":
        if args.simulate:
            with open(args.simulate, encoding="utf-8") as fh:
                sim = json.load(fh)
        else:
            sim = probe_real()
        result = preflight_simulated(sim)
        print(json.dumps(result, sort_keys=True))
        return 0 if result["ok"] else 1
    if args.cmd == "steps":
        for sid, text in STEPS:
            print("%s %s" % (sid, text))
        print("steps-sha256: %s" % steps_sha256())
        return 0
    if args.cmd == "hardware-checklist":
        for item in HARDWARE_CHECKLIST:
            print("[ ] %s" % item)
        return 0
    if args.cmd == "revocation-template":
        sys.stdout.write(revocation_template(args.fingerprint))
        return 0
    if args.cmd == "split-fake-test":
        secret = b"FAKE-TEST-ONLY-not-a-real-secret-0123456789"
        coeff = bytes(range(len(secret)))
        shares = split_secret(secret, coeff=coeff)
        ok = ram_roundtrip(secret, coeff=coeff)
        print("fake shares: %d, ram-roundtrip all pairs: %s" % (len(shares), ok))
        return 0 if ok else 1
    if args.cmd == "scan-export":
        findings = scan_export_dir(args.path)
        for f in findings:
            print("FAIL %s" % f)
        print("export scan: %s" % ("PASS" if not findings else "FAIL"))
        return 0 if not findings else 1
    if args.cmd == "manifest":
        sys.stdout.write(manifest_for(args.path))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
