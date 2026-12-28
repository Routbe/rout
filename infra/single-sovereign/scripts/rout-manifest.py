#!/usr/bin/env python3
"""Foundation: hybrid-signed bundle manifest + epoch checkpoints +
single-use write-only upload grants. Schema/structure validation
only -- NOT wired into rout-pull, NOT an activation.

Schema 3 (wave2 Task B) replaces the signed JSON manifest with one
canonical fixed-order binary frame, byte-identical to the Rust
parser in tools/rout-manifest-verify/src/frame.rs:

    0    magic              8   "ROUTMF03"
    8    schema             u16 BE = 3
    10   reserved           u16 BE = 0
    12   epoch              u64 BE >= 1
    20   generation         u64 BE >= 1
    28   checkpoint_epoch   u64 BE = epoch
    36   prev_checkpoint    32  raw SHA-256
    68   next_epoch_key     32  raw SHA-256
    100  file_count         u32 BE, 1..=4096
    104  files[]            path_len u16 BE, path, digest 32 raw;
                            paths strictly ascending
         ed_kid / pq_kid    len u8 + printable ASCII, distinct
         ed25519_pub 32, ml_dsa_65_pub 1952   <- signed body ends
         ed25519_sig 64, ml_dsa_65_sig 3309   <- exact EOF

Signed body = bytes before ed25519_sig; manifest digest =
SHA-256(body); Ed25519 message = b"rout-manifest-v3\\0" + body;
ML-DSA-65 message = body, context b"rout-manifest-v3". Both legs
mandatory; either alone is a downgrade and refuses.

Honest scope: Python stdlib has no Ed25519 or ML-DSA verifier, so
this module validates frame structure, exact lengths, digest,
checkpoint chaining and grant rules, and refuses everything else.
Cryptographic verification is the Rust verifier's job and the
activation gate; nothing here is proof of signature validity.
"""
import hashlib
import struct

SCHEMA = 3
MAGIC = b"ROUTMF03"
ED25519_PUB_LEN = 32
ED25519_SIG_LEN = 64
MLDSA65_PUB_LEN = 1952
MLDSA65_SIG_LEN = 3309
MAX_FILES = 4096
MAX_PATH_LEN = 512
MAX_KID_LEN = 128
UPLOAD_SLOTS = ("rout_overlay", "rout_overlay_patch",
                "rout_overlay_internal", "rout_overlay_audit")
MAX_UPLOAD_BYTES = 1 << 20
MAX_GRANT_TTL_SECONDS = 3600


class ManifestRefused(ValueError):
    pass


def _is_sha256(value):
    return (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


def _check_path(path):
    if not isinstance(path, bytes) or not path or len(path) > MAX_PATH_LEN:
        raise ManifestRefused("unsafe file path")
    if path.startswith(b"/") or b"\\" in path or any(
            b < 0x21 or b > 0x7e for b in path):
        raise ManifestRefused("unsafe file path")
    for component in path.split(b"/"):
        if component in (b"", b".", b".."):
            raise ManifestRefused("unsafe file path")


def _check_kid(kid):
    if (not isinstance(kid, bytes) or not kid or len(kid) > MAX_KID_LEN
            or any(b < 0x21 or b > 0x7e for b in kid)):
        raise ManifestRefused("kid must be bounded printable ascii")


def build_frame_body(epoch, generation, prev_checkpoint_sha256,
                     next_epoch_key_sha256, files, ed_kid, pq_kid,
                     ed_pub, pq_pub):
    """Canonical signed body. `files` maps path str -> sha256 hex.
    Refuses unsorted/unsafe input instead of silently fixing it."""
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 1:
        raise ManifestRefused("epoch must be a positive integer")
    if (not isinstance(generation, int) or isinstance(generation, bool)
            or generation < 1):
        raise ManifestRefused("generation must be a positive integer")
    if not _is_sha256(prev_checkpoint_sha256):
        raise ManifestRefused("prev_checkpoint_sha256 must be sha256 hex")
    if not _is_sha256(next_epoch_key_sha256):
        raise ManifestRefused("next_epoch_key_sha256 must be sha256 hex")
    if not files or len(files) > MAX_FILES:
        raise ManifestRefused("files must be non-empty and bounded")
    _check_kid(ed_kid)
    _check_kid(pq_kid)
    if ed_kid == pq_kid:
        raise ManifestRefused("hybrid legs must have distinct kids")
    if len(ed_pub) != ED25519_PUB_LEN:
        raise ManifestRefused("ed25519 public key must be 32 bytes")
    if len(pq_pub) != MLDSA65_PUB_LEN:
        raise ManifestRefused("ml_dsa_65 public key must be 1952 bytes")
    out = bytearray()
    out += MAGIC
    out += struct.pack(">HHQQQ", SCHEMA, 0, epoch, generation, epoch)
    out += bytes.fromhex(prev_checkpoint_sha256)
    out += bytes.fromhex(next_epoch_key_sha256)
    out += struct.pack(">I", len(files))
    prev_path = b""
    for path in files:
        path_bytes = path.encode() if isinstance(path, str) else path
        _check_path(path_bytes)
        if path_bytes <= prev_path:
            raise ManifestRefused("file paths must be strictly ascending")
        prev_path = path_bytes
        digest = files[path]
        if not _is_sha256(digest):
            raise ManifestRefused("bad file digest")
        out += struct.pack(">H", len(path_bytes))
        out += path_bytes
        out += bytes.fromhex(digest)
    out.append(len(ed_kid))
    out += ed_kid
    out.append(len(pq_kid))
    out += pq_kid
    out += ed_pub
    out += pq_pub
    return bytes(out)


def parse_frame(frame):
    """Validate one whole frame; return its fields + body digest.
    Raises ManifestRefused on any deviation; never partial-accepts."""
    if not isinstance(frame, (bytes, bytearray)):
        raise ManifestRefused("manifest must be a binary frame")
    frame = bytes(frame)
    header_len = 104
    sig_len = ED25519_SIG_LEN + MLDSA65_SIG_LEN
    if len(frame) < header_len + sig_len or len(frame) > (1 << 20):
        raise ManifestRefused("manifest size out of bounds")
    if frame[:8] != MAGIC:
        raise ManifestRefused("manifest is not a schema-3 binary frame")
    schema, reserved, epoch, generation, checkpoint_epoch = struct.unpack(
        ">HHQQQ", frame[8:36])
    if schema != SCHEMA or reserved != 0:
        raise ManifestRefused("schema must be 3, reserved must be 0")
    if epoch < 1 or generation < 1 or checkpoint_epoch != epoch:
        raise ManifestRefused("epoch/generation positive, checkpoint equal")
    prev_checkpoint = frame[36:68]
    next_epoch_key = frame[68:100]
    (file_count,) = struct.unpack(">I", frame[100:104])
    if file_count < 1 or file_count > MAX_FILES:
        raise ManifestRefused("files must be non-empty and bounded")
    pos = header_len
    files = {}
    prev_path = b""
    for _ in range(file_count):
        if pos + 2 > len(frame):
            raise ManifestRefused("truncated file table")
        (path_len,) = struct.unpack(">H", frame[pos:pos + 2])
        pos += 2
        path = frame[pos:pos + path_len]
        if len(path) != path_len:
            raise ManifestRefused("truncated file table")
        pos += path_len
        _check_path(path)
        if path <= prev_path:
            raise ManifestRefused("file paths must be strictly ascending")
        prev_path = path
        digest = frame[pos:pos + 32]
        if len(digest) != 32:
            raise ManifestRefused("truncated file table")
        pos += 32
        files[path.decode()] = digest.hex()
    kids = []
    for _ in range(2):
        if pos >= len(frame):
            raise ManifestRefused("truncated kids")
        kid_len = frame[pos]
        pos += 1
        kid = frame[pos:pos + kid_len]
        if len(kid) != kid_len:
            raise ManifestRefused("truncated kids")
        pos += kid_len
        _check_kid(kid)
        kids.append(kid)
    if kids[0] == kids[1]:
        raise ManifestRefused("hybrid legs must have distinct kids")
    ed_pub = frame[pos:pos + ED25519_PUB_LEN]
    pos += ED25519_PUB_LEN
    pq_pub = frame[pos:pos + MLDSA65_PUB_LEN]
    pos += MLDSA65_PUB_LEN
    if len(ed_pub) != ED25519_PUB_LEN or len(pq_pub) != MLDSA65_PUB_LEN:
        raise ManifestRefused("truncated public keys")
    body = frame[:pos]
    if len(frame) != pos + sig_len:
        raise ManifestRefused("frame must end exactly after both signatures")
    return {
        "schema": schema,
        "epoch": epoch,
        "generation": generation,
        "files": files,
        "prev_checkpoint_sha256": prev_checkpoint.hex(),
        "next_epoch_key_sha256": next_epoch_key.hex(),
        "ed_kid": kids[0],
        "pq_kid": kids[1],
        "ed_pub": ed_pub,
        "pq_pub": pq_pub,
        "digest": hashlib.sha256(body).hexdigest(),
    }


def validate_manifest(frame):
    """Returns the body digest the signatures must cover."""
    return parse_frame(frame)["digest"]


def epoch_key_hash(ed_pub, pq_pub):
    """Hash of an epoch's hybrid public keys (raw bytes)."""
    if len(ed_pub) != ED25519_PUB_LEN:
        raise ManifestRefused("ed25519 public key must be 32 bytes")
    if len(pq_pub) != MLDSA65_PUB_LEN:
        raise ManifestRefused("ml_dsa_65 public key must be 1952 bytes")
    return hashlib.sha256(ed_pub + pq_pub).hexdigest()


def validate_checkpoint_advance(prev_frame, next_frame):
    """Epoch advance: exactly +1, hash-chained, next keys
    pre-committed. Returns the next body digest."""
    prev = parse_frame(prev_frame)
    nxt = parse_frame(next_frame)
    if nxt["epoch"] != prev["epoch"] + 1:
        raise ManifestRefused("epoch must advance by exactly 1")
    if nxt["generation"] <= prev["generation"]:
        raise ManifestRefused("generation must increase across epochs")
    if nxt["prev_checkpoint_sha256"] != prev["digest"]:
        raise ManifestRefused("checkpoint must chain to previous digest")
    if epoch_key_hash(nxt["ed_pub"], nxt["pq_pub"]) != prev["next_epoch_key_sha256"]:
        raise ManifestRefused("next epoch keys do not match pre-commitment")
    return nxt["digest"]


def build_grant_record(token_sha256, slot, sha256, size, expires_at,
                       used_at=None):
    """Fixed binary grant record, byte-identical to the Rust
    `encode_grant_record`: magic ROUTGR01, token hash 32,
    slot_len u8 + slot, object hash 32, size u64 BE,
    expires_at i64 BE, used flag u8, used_at i64 BE."""
    if not _is_sha256(token_sha256) or not _is_sha256(sha256):
        raise ManifestRefused("grant hashes must be sha256 hex")
    slot_bytes = slot.encode()
    if not slot_bytes or len(slot_bytes) > 64:
        raise ManifestRefused("grant slot out of bounds")
    out = bytearray(b"ROUTGR01")
    out += bytes.fromhex(token_sha256)
    out.append(len(slot_bytes))
    out += slot_bytes
    out += bytes.fromhex(sha256)
    out += struct.pack(">Qq", size, expires_at)
    if used_at is None:
        out.append(0)
        out += struct.pack(">q", 0)
    else:
        out.append(1)
        out += struct.pack(">q", used_at)
    return bytes(out)


def _parse_grant_record(record):
    if not isinstance(record, (bytes, bytearray)) or len(record) > 256:
        raise ManifestRefused("grant record size out of bounds")
    record = bytes(record)
    if len(record) < 8 + 32 + 1 + 32 + 8 + 8 + 1 + 8 or record[:8] != b"ROUTGR01":
        raise ManifestRefused("grant record is not an exact binary record")
    pos = 8
    token_hash = record[pos:pos + 32]
    pos += 32
    slot_len = record[pos]
    pos += 1
    if slot_len < 1 or slot_len > 64:
        raise ManifestRefused("grant record is not an exact binary record")
    slot = record[pos:pos + slot_len]
    pos += slot_len
    object_hash = record[pos:pos + 32]
    pos += 32
    if len(slot) != slot_len or len(object_hash) != 32 or pos + 25 != len(record):
        raise ManifestRefused("grant record is not an exact binary record")
    size, expires_at = struct.unpack(">Qq", record[pos:pos + 16])
    used_flag = record[pos + 16]
    (used_at,) = struct.unpack(">q", record[pos + 17:pos + 25])
    if used_flag == 0 and used_at == 0:
        used_at = None
    elif used_flag != 1:
        raise ManifestRefused("grant record is not an exact binary record")
    return {
        "token_sha256": token_hash.hex(),
        "slot": slot.decode(),
        "sha256": object_hash.hex(),
        "size": size,
        "expires_at": expires_at,
        "used_at": used_at,
    }


def validate_upload_grant(record, *, presented, method, slot, sha256,
                          size, now):
    """Single-use write-only upload grant check over the binary
    record. Returns True exactly once per grant; the caller must
    persist consumption atomically (the Rust store does)."""
    parsed = _parse_grant_record(record)
    if method != "PUT":
        raise ManifestRefused("upload grants are write-only (PUT)")
    if slot not in UPLOAD_SLOTS or parsed["slot"] != slot:
        raise ManifestRefused("grant slot mismatch")
    if not _is_sha256(sha256) or parsed["sha256"] != sha256:
        raise ManifestRefused("grant object sha256 mismatch")
    if (not isinstance(size, int) or isinstance(size, bool)
            or size < 1 or size > MAX_UPLOAD_BYTES
            or parsed["size"] != size):
        raise ManifestRefused("grant size mismatch")
    if parsed["used_at"] is not None:
        raise ManifestRefused("grant already consumed")
    issued_window = parsed["expires_at"] - now
    if issued_window <= 0 or issued_window > MAX_GRANT_TTL_SECONDS:
        raise ManifestRefused("grant expired or ttl too long")
    token_hash = hashlib.sha256(presented.encode()).hexdigest()
    if token_hash != parsed["token_sha256"]:
        raise ManifestRefused("grant token mismatch")
    return True
