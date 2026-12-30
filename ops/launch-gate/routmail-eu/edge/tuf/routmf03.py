#!/usr/bin/env python3
"""ROUT / Delplanche — ROUTMF03 manifest verifier (TUF-style, anti-freeze).

Pure stdlib. Real Ed25519 verification (RFC 8032 math, no shortcuts).

Anti-freeze core: a manifest is rejected when `now - issued_at >
max_age_seconds`, even if `expires_at` is far in the future and every
signature is valid. A frozen/replayed mirror therefore cannot keep an
edge on an old bundle: freshness is bound to issuance, not only expiry.
`max_age_seconds` itself is capped by local policy so a signer cannot
mint a year-long "fresh" manifest.

The signer in this file is TEST-ONLY (deterministic seeds). Production
signing is the hardware-signed gate; private keys never live here.
"""
from __future__ import annotations

import hashlib
import json
import re

MAGIC = "ROUTMF03"
MAX_AGE_POLICY_CAP = 7 * 24 * 3600  # local policy ceiling: 7 days
CLOCK_SKEW = 300
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_TOP_KEYS = {"magic", "version", "issued_at", "max_age_seconds",
             "expires_at", "targets", "signatures"}


class Reject(Exception):
    pass


# --- Ed25519 (RFC 8032) ----------------------------------------------------
_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_By = (4 * pow(5, _Q - 2, _Q)) % _Q
_B = (_xrecover(_By), _By)


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    denom = pow(1 + _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    x3 = (x1 * y2 + x2 * y1) * denom % _Q
    denom2 = pow(1 - _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    y3 = (y1 * y2 + x1 * x2) * denom2 % _Q
    return x3, y3


def _scalarmult(P, e: int):
    if e == 0:
        return (0, 1)
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _decode_point(s: bytes):
    if len(s) != 32:
        raise Reject("public key must be 32 bytes")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    sign = (s[31] >> 7) & 1
    if y >= _Q:
        raise Reject("public key y out of range")
    x = _xrecover(y)
    if x & 1 != sign:
        x = _Q - x
    return (x, y)


def ed25519_verify(pubkey: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pubkey) != 32 or len(sig) != 64:
        return False
    try:
        A = _decode_point(pubkey)
        R = _decode_point(sig[:32])
    except Reject:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pubkey + msg).digest(), "little")
    # [S]B == R + [H]A
    return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))


def _encode_point(P) -> bytes:
    x, y = P
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def ed25519_sign_test_only(seed: bytes, msg: bytes) -> tuple[bytes, bytes]:
    """TEST-ONLY deterministic signer. Never use for production keys."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub = _encode_point(_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % _L
    R = _encode_point(_scalarmult(_B, r))
    k = int.from_bytes(hashlib.sha512(R + pub + msg).digest(), "little")
    S = (r + k * a) % _L
    return pub, R + S.to_bytes(32, "little")


# --- Manifest ---------------------------------------------------------------

def key_id(pubkey: bytes) -> str:
    return hashlib.sha256(pubkey).hexdigest()[:16]


def canonical_payload(manifest: dict) -> bytes:
    body = {k: v for k, v in manifest.items() if k != "signatures"}
    return b"ROUTMF03\n" + json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()


def verify(manifest: dict, trust_root: dict[str, bytes], threshold: int,
           now: int, last_seen_version: int = 0) -> dict:
    """Return manifest on success, raise Reject with reason otherwise."""
    if not isinstance(manifest, dict):
        raise Reject("manifest is not an object")
    unknown = set(manifest) - _TOP_KEYS
    if unknown:
        raise Reject(f"unknown top-level keys: {sorted(unknown)}")
    if manifest.get("magic") != MAGIC:
        raise Reject("magic != ROUTMF03")
    version = manifest.get("version")
    issued = manifest.get("issued_at")
    max_age = manifest.get("max_age_seconds")
    expires = manifest.get("expires_at")
    for name, val in [("version", version), ("issued_at", issued),
                      ("max_age_seconds", max_age), ("expires_at", expires)]:
        if not isinstance(val, int) or isinstance(val, bool):
            raise Reject(f"{name} must be an integer")
    if version < 1:
        raise Reject("version < 1")
    if version <= last_seen_version:
        raise Reject(f"rollback: version {version} <= last seen {last_seen_version}")
    if max_age <= 0:
        raise Reject("max_age_seconds <= 0")
    if max_age > MAX_AGE_POLICY_CAP:
        raise Reject(f"max_age_seconds {max_age} exceeds policy cap {MAX_AGE_POLICY_CAP}")
    if issued > now + CLOCK_SKEW:
        raise Reject("issued_at in the future beyond clock skew")
    # ANTI-FREEZE: freshness bound to issuance, independent of expires_at.
    if now - issued > max_age:
        raise Reject(
            f"anti-freeze: manifest age {now - issued}s exceeds max_age {max_age}s"
        )
    if now >= expires:
        raise Reject("manifest expired")
    if expires - issued > max_age:
        raise Reject("expires_at beyond issued_at + max_age (inconsistent)")
    targets = manifest.get("targets")
    if not isinstance(targets, dict) or not targets:
        raise Reject("targets must be a non-empty object")
    for path, meta in targets.items():
        if path.startswith("/") or ".." in path.split("/") or "\\" in path:
            raise Reject(f"unsafe target path: {path!r}")
        if not isinstance(meta, dict) or set(meta) != {"sha256", "size"}:
            raise Reject(f"target {path}: meta must be exactly sha256+size")
        if not _HEX64.match(str(meta["sha256"])):
            raise Reject(f"target {path}: sha256 not 64 lowercase hex")
        if not isinstance(meta["size"], int) or meta["size"] < 0:
            raise Reject(f"target {path}: size must be a non-negative integer")
    sigs = manifest.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        raise Reject("signatures must be a non-empty list")
    if threshold < 1:
        raise Reject("threshold < 1")
    payload = canonical_payload(manifest)
    valid: set[str] = set()
    for entry in sigs:
        if not isinstance(entry, dict) or set(entry) != {"key_id", "sig"}:
            raise Reject("signature entry must be exactly key_id+sig")
        kid = entry["key_id"]
        pub = trust_root.get(kid)
        if pub is None:
            continue  # untrusted key: ignored, never counts
        if key_id(pub) != kid:
            raise Reject(f"key_id {kid} does not match trust-root key")
        try:
            sig = bytes.fromhex(entry["sig"])
        except (ValueError, TypeError):
            raise Reject("signature not hex")
        if ed25519_verify(pub, payload, sig):
            valid.add(kid)
    if len(valid) < threshold:
        raise Reject(f"threshold not met: {len(valid)} valid < {threshold}")
    return manifest


def verify_target(manifest: dict, path: str, data: bytes) -> None:
    meta = manifest["targets"].get(path)
    if meta is None:
        raise Reject(f"target not in manifest: {path}")
    if len(data) != meta["size"]:
        raise Reject(f"target {path}: size mismatch")
    if hashlib.sha256(data).hexdigest() != meta["sha256"]:
        raise Reject(f"target {path}: sha256 mismatch")
