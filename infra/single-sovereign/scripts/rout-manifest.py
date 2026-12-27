#!/usr/bin/env python3
"""Foundation: hybrid-signed bundle manifest + epoch checkpoints +
single-use write-only upload grants. Schema/structure validation
only -- NOT wired into rout-pull, NOT an activation.

Why this exists: today the bundle is trusted because it comes from
the pinned git commit and bundle-manifest.json digests match
(verify-bundle.py). The foundation target (later, own GO per step):

1. Hybrid manifest signatures: every bundle manifest carries BOTH
   an Ed25519 signature (RFC 8032: 32-byte public key, 64-byte
   signature) AND an ML-DSA-65 signature (FIPS 204: 1952-byte
   public key, 3309-byte signature) over the same canonical digest.
   Both must verify; either alone is a downgrade and refuses.
   Post-quantum migration then never has a flag day: the classical
   leg covers today, the ML-DSA leg covers harvest-now-forge-later.
2. Forward-secure epoch checkpoints: signing keys live in epochs.
   Checkpoint N commits to the hash of checkpoint N-1 and to the
   public-key hash of epoch N+1 (pre-commitment), so a later epoch
   key cannot be swapped in retroactively, and a compromised epoch
   key cannot forge checkpoints for earlier epochs (their hashes
   are already chained) or later ones (next key pre-committed).
   Epochs advance by exactly 1; gaps, replays and rollbacks refuse.
3. Single-use write-only upload grants: secret-overlay uploads stop
   being reusable presigned URLs. A grant binds exactly one slot,
   one object sha256, one byte size, one expiry, PUT only. The
   stored record keeps only the SHA-256 of the grant token, never
   the token. Consuming is atomic-once: a second use, a GET/DELETE,
   a different object, or an expired grant all refuse.

Honest scope: Python stdlib has no Ed25519 or ML-DSA verifier, so
this module validates schema, exact lengths, canonical digest,
checkpoint chaining and grant rules, and refuses everything else.
Cryptographic verification needs a pinned, reviewed library (or the
Rust core) and is the activation gate; until then nothing here may
be treated as proof of signature validity, and rout-pull must not
consult this module. The negative tests pin the refusal behaviour
so the activation change only adds real verification.
"""
import base64
import hashlib
import json

SCHEMA = 2
ED25519_PUB_LEN = 32
ED25519_SIG_LEN = 64
MLDSA65_PUB_LEN = 1952
MLDSA65_SIG_LEN = 3309
UPLOAD_SLOTS = ("rout_overlay", "rout_overlay_patch",
                "rout_overlay_internal", "rout_overlay_audit")
MAX_UPLOAD_BYTES = 1 << 20
MAX_GRANT_TTL_SECONDS = 3600


class ManifestRefused(ValueError):
    pass


def _b64_len(value, field):
    if not isinstance(value, str):
        raise ManifestRefused(f"{field} must be base64 string")
    try:
        return len(base64.b64decode(value, validate=True))
    except Exception:
        raise ManifestRefused(f"{field} is not valid base64")


def _is_sha256(value):
    return (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


def canonical_digest(manifest):
    """SHA-256 of the canonical manifest body (signatures excluded)."""
    body = {k: v for k, v in manifest.items() if k != "signatures"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=True).encode()
    return hashlib.sha256(canonical).hexdigest()


def validate_manifest(manifest):
    """Validate a schema-2 hybrid-signed manifest structure.

    Returns the canonical digest the signatures must cover.
    Raises ManifestRefused on any deviation; never partial-accepts.
    """
    if not isinstance(manifest, dict):
        raise ManifestRefused("manifest must be an object")
    if set(manifest) != {"schema", "epoch", "generation", "files",
                         "checkpoint", "signatures"}:
        raise ManifestRefused("manifest keys must be exact")
    if manifest["schema"] != SCHEMA:
        raise ManifestRefused("schema must be 2")
    for field in ("epoch", "generation"):
        value = manifest[field]
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise ManifestRefused(f"{field} must be a positive integer")
    files = manifest["files"]
    if not isinstance(files, dict) or not files:
        raise ManifestRefused("files must be a non-empty object")
    for path, digest in files.items():
        if not path or path.startswith("/") or ".." in path.split("/"):
            raise ManifestRefused(f"unsafe file path {path!r}")
        if not (isinstance(digest, str) and digest.startswith("sha256:")
                and _is_sha256(digest[7:])):
            raise ManifestRefused(f"bad digest for {path!r}")
    checkpoint = manifest["checkpoint"]
    if not isinstance(checkpoint, dict) or set(checkpoint) != {
            "epoch", "prev_checkpoint_sha256", "next_epoch_key_sha256"}:
        raise ManifestRefused("checkpoint keys must be exact")
    if checkpoint["epoch"] != manifest["epoch"]:
        raise ManifestRefused("checkpoint epoch must equal manifest epoch")
    if not _is_sha256(checkpoint["prev_checkpoint_sha256"]):
        raise ManifestRefused("prev_checkpoint_sha256 must be sha256 hex")
    if not _is_sha256(checkpoint["next_epoch_key_sha256"]):
        raise ManifestRefused("next_epoch_key_sha256 must be sha256 hex")
    signatures = manifest["signatures"]
    if not isinstance(signatures, dict) or set(signatures) != {"ed25519", "ml_dsa_65"}:
        raise ManifestRefused("both ed25519 and ml_dsa_65 signatures are mandatory")
    ed = signatures["ed25519"]
    pq = signatures["ml_dsa_65"]
    for name, sig in (("ed25519", ed), ("ml_dsa_65", pq)):
        if not isinstance(sig, dict) or set(sig) != {"kid", "public_key", "signature"}:
            raise ManifestRefused(f"{name} signature keys must be exact")
        if not isinstance(sig["kid"], str) or not sig["kid"]:
            raise ManifestRefused(f"{name} kid must be non-empty")
    if _b64_len(ed["public_key"], "ed25519.public_key") != ED25519_PUB_LEN:
        raise ManifestRefused("ed25519 public key must be 32 bytes")
    if _b64_len(ed["signature"], "ed25519.signature") != ED25519_SIG_LEN:
        raise ManifestRefused("ed25519 signature must be 64 bytes")
    if _b64_len(pq["public_key"], "ml_dsa_65.public_key") != MLDSA65_PUB_LEN:
        raise ManifestRefused("ml_dsa_65 public key must be 1952 bytes")
    if _b64_len(pq["signature"], "ml_dsa_65.signature") != MLDSA65_SIG_LEN:
        raise ManifestRefused("ml_dsa_65 signature must be 3309 bytes")
    if ed["kid"] == pq["kid"]:
        raise ManifestRefused("hybrid legs must have distinct kids")
    return canonical_digest(manifest)


def epoch_key_hash(ed25519_pub_b64, ml_dsa_65_pub_b64):
    """Hash an epoch's hybrid public keys for checkpoint pre-commitment."""
    if _b64_len(ed25519_pub_b64, "ed25519.public_key") != ED25519_PUB_LEN:
        raise ManifestRefused("ed25519 public key must be 32 bytes")
    if _b64_len(ml_dsa_65_pub_b64, "ml_dsa_65.public_key") != MLDSA65_PUB_LEN:
        raise ManifestRefused("ml_dsa_65 public key must be 1952 bytes")
    material = (base64.b64decode(ed25519_pub_b64)
                + base64.b64decode(ml_dsa_65_pub_b64))
    return hashlib.sha256(material).hexdigest()


def validate_checkpoint_advance(prev_manifest, next_manifest):
    """Forward-secure epoch advance: exactly +1, hash-chained, and
    the next epoch's keys must match the previous checkpoint's
    pre-commitment. Returns the next canonical digest."""
    prev_digest = validate_manifest(prev_manifest)
    next_digest = validate_manifest(next_manifest)
    if next_manifest["epoch"] != prev_manifest["epoch"] + 1:
        raise ManifestRefused("epoch must advance by exactly 1")
    if next_manifest["generation"] <= prev_manifest["generation"]:
        raise ManifestRefused("generation must increase across epochs")
    if next_manifest["checkpoint"]["prev_checkpoint_sha256"] != prev_digest:
        raise ManifestRefused("checkpoint must chain to previous manifest digest")
    actual = epoch_key_hash(
        next_manifest["signatures"]["ed25519"]["public_key"],
        next_manifest["signatures"]["ml_dsa_65"]["public_key"])
    if actual != prev_manifest["checkpoint"]["next_epoch_key_sha256"]:
        raise ManifestRefused("next epoch keys do not match pre-commitment")
    return next_digest


def validate_upload_grant(record, *, presented, method, slot, sha256,
                          size, now):
    """Single-use write-only upload grant check.

    `record` is the stored grant: {token_sha256, slot, sha256, size,
    expires_at, used_at}. Returns True exactly once per grant; the
    caller must persist used_at atomically with the upload (CAS) --
    this pure check is the policy, the store provides atomicity.
    """
    if not isinstance(record, dict) or set(record) != {
            "token_sha256", "slot", "sha256", "size", "expires_at", "used_at"}:
        raise ManifestRefused("grant record keys must be exact")
    if method != "PUT":
        raise ManifestRefused("upload grants are write-only (PUT)")
    if slot not in UPLOAD_SLOTS or record["slot"] != slot:
        raise ManifestRefused("grant slot mismatch")
    if not _is_sha256(sha256) or record["sha256"] != sha256:
        raise ManifestRefused("grant object sha256 mismatch")
    if (not isinstance(size, int) or isinstance(size, bool)
            or size < 1 or size > MAX_UPLOAD_BYTES
            or record["size"] != size):
        raise ManifestRefused("grant size mismatch")
    if record["used_at"] is not None:
        raise ManifestRefused("grant already consumed")
    issued_window = record["expires_at"] - now
    if issued_window <= 0 or issued_window > MAX_GRANT_TTL_SECONDS:
        raise ManifestRefused("grant expired or ttl too long")
    token_hash = hashlib.sha256(presented.encode()).hexdigest()
    if not _is_sha256(record["token_sha256"]) or token_hash != record["token_sha256"]:
        raise ManifestRefused("grant token mismatch")
    return True
