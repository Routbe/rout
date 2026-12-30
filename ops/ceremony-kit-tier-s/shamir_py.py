#!/usr/bin/env python3
"""Independent zero-dependency GF(256) Shamir + share commitments.

ROUT / Delplanche. Written from the field definition (AES polynomial
x^8+x^4+x^3+x+1, 0x11b) using log/exp tables with generator 0x03 —
a deliberately different code path from the Rust engine's branchless
Russian-peasant multiply, so bit-identical output is a real
cross-implementation check, not the same code twice.

Share layout matches rout-core-suite (#361): x = 1..=n, one
polynomial per secret byte, coefficient layout
randomness[(deg-1)*len + i] for degree `deg`.

Commitments: per-share salted SHA-256 commitments under a Merkle
root. A single share can be verified offline against the published
root WITHOUT reconstructing (and without holding any other share).
Honest limit: hash commitments bind each share to what the dealer
published; they do not prove all shares lie on one polynomial
(that needs k shares or a homomorphic VSS such as Feldman/Pedersen).
The salt (16 bytes, travels with the share) makes the commitment
hiding for low-entropy secrets.
"""
import hashlib
import hmac

# --- GF(256) via log/exp tables, generator 0x03, poly 0x11b ---
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11B
    # multiply by generator 0x03 = x*2 ^ x
    _x ^= _EXP[_i]
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("gf_div by zero")
    if a == 0:
        return 0
    return _EXP[(_LOG[a] - _LOG[b]) % 255]


def gf_inv(a: int) -> int:
    if a == 0:
        return 0  # same convention as the Rust engine
    return _EXP[255 - _LOG[a]]


MAX_SECRET_LEN = 1024


class ShamirError(ValueError):
    pass


def split(secret: bytes, k: int, n: int, randomness: bytes):
    """Return [(x, y_bytes), ...] for x in 1..=n."""
    if k == 0 or n == 0 or k > n or n > 255:
        raise ShamirError("bad threshold")
    if not secret or len(secret) > MAX_SECRET_LEN:
        raise ShamirError("bad secret length")
    if len(randomness) != (k - 1) * len(secret):
        raise ShamirError("bad randomness length")
    shares = []
    for x in range(1, n + 1):
        y = bytearray()
        for i, s in enumerate(secret):
            acc = 0
            for deg in range(k - 1, 0, -1):
                c = randomness[(deg - 1) * len(secret) + i]
                acc = gf_mul(acc, x) ^ c
            acc = gf_mul(acc, x) ^ s
            y.append(acc)
        shares.append((x, bytes(y)))
    return shares


def _lagrange_basis(xs, i, at):
    num = 1
    den = 1
    for j, xj in enumerate(xs):
        if j == i:
            continue
        num = gf_mul(num, at ^ xj)
        den = gf_mul(den, xs[i] ^ xj)
    return gf_div(num, den)


def _evaluate(shares, k, at):
    xs = [x for x, _ in shares[:k]]
    out = bytearray(len(shares[0][1]))
    for i in range(k):
        basis = _lagrange_basis(xs, i, at)
        for j, yb in enumerate(shares[i][1]):
            out[j] ^= gf_mul(basis, yb)
    return bytes(out)


def combine(shares, k: int) -> bytes:
    if k == 0:
        raise ShamirError("bad threshold")
    if len(shares) < k:
        raise ShamirError("insufficient shares")
    length = len(shares[0][1])
    if length == 0 or length > MAX_SECRET_LEN:
        raise ShamirError("malformed share")
    seen = set()
    for x, y in shares:
        if x == 0 or len(y) != length:
            raise ShamirError("malformed share")
        if x in seen:
            raise ShamirError("duplicate share")
        seen.add(x)
    secret = _evaluate(shares, k, 0)
    for x, y in shares[k:]:
        if not hmac.compare_digest(_evaluate(shares, k, x), y):
            raise ShamirError("inconsistent share")
    return secret


# --- RCS1 human encoding (mirror of rout-core-suite encoding.rs) ---
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_DOMAIN = b"ROUT-CORE-SUITE/share/v1"


def encode_share(x: int, y: bytes, k: int, n: int) -> str:
    if k == 0 or n == 0 or k > n or x == 0 or x > n:
        raise ShamirError("bad threshold")
    if not y or len(y) > MAX_SECRET_LEN:
        raise ShamirError("bad length")
    payload = bytes([1, k, n, x]) + len(y).to_bytes(2, "big") + y
    payload += hashlib.sha256(_DOMAIN + payload).digest()[:4]
    acc = 0
    bits = 0
    body = []
    for b in payload:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            body.append(_ALPHABET[(acc >> bits) & 31])
    if bits > 0:
        body.append(_ALPHABET[(acc << (5 - bits)) & 31])
    body = "".join(body)
    return "RCS1-" + "-".join(body[i:i + 4] for i in range(0, len(body), 4))


def decode_share(text: str):
    upper = text.upper()
    if not upper.startswith("RCS1-"):
        raise ShamirError("bad prefix")
    groups = upper[5:].split("-")
    chars = []
    for gi, group in enumerate(groups):
        if not group or len(group) > 4:
            raise ShamirError("bad grouping")
        if len(group) < 4 and gi != len(groups) - 1:
            raise ShamirError("bad grouping")
        chars.extend(group)
    acc = 0
    bits = 0
    out = bytearray()
    for c in chars:
        v = _ALPHABET.find(c)
        if v < 0:
            raise ShamirError("bad character")
        acc = (acc << 5) | v
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if bits >= 5 or (acc & ((1 << bits) - 1)) != 0:
        raise ShamirError("bad length")
    if len(out) < 11:
        raise ShamirError("bad length")
    data, given = bytes(out[:-4]), bytes(out[-4:])
    if data[0] != 1:
        raise ShamirError("bad version")
    k, n, x = data[1], data[2], data[3]
    y_len = int.from_bytes(data[4:6], "big")
    if k == 0 or n == 0 or k > n or x == 0 or x > n:
        raise ShamirError("bad threshold")
    if y_len == 0 or y_len > MAX_SECRET_LEN or len(data) != 6 + y_len:
        raise ShamirError("bad length")
    expect = hashlib.sha256(_DOMAIN + data).digest()[:4]
    if not hmac.compare_digest(expect, given):
        raise ShamirError("checksum mismatch")
    return x, data[6:], k, n


# --- Per-share commitments + Merkle root (verify without reconstruct) ---
_COMMIT_DOMAIN = b"ROUT-CEREMONY/share-commit/v1"
_LEAF_DOMAIN = b"ROUT-CEREMONY/merkle-leaf/v1"
_NODE_DOMAIN = b"ROUT-CEREMONY/merkle-node/v1"


def share_commitment(x: int, y: bytes, k: int, n: int, salt: bytes) -> bytes:
    if len(salt) != 16:
        raise ShamirError("salt must be 16 bytes")
    h = hashlib.sha256()
    h.update(_COMMIT_DOMAIN)
    h.update(bytes([k, n, x]))
    h.update(len(y).to_bytes(2, "big"))
    h.update(y)
    h.update(salt)
    return h.digest()


def _leaf(commitment: bytes) -> bytes:
    return hashlib.sha256(_LEAF_DOMAIN + commitment).digest()


def merkle_root(commitments) -> bytes:
    """commitments: list of 32-byte commitments ordered by x."""
    if not commitments:
        raise ShamirError("no commitments")
    level = [_leaf(c) for c in commitments]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(hashlib.sha256(_NODE_DOMAIN + left + right).digest())
        level = nxt
    return level[0]


def merkle_proof(commitments, index: int):
    """Return [(sibling_hash, sibling_is_left), ...] for commitments[index]."""
    if not 0 <= index < len(commitments):
        raise ShamirError("index out of range")
    level = [_leaf(c) for c in commitments]
    proof = []
    idx = index
    while len(level) > 1:
        if idx % 2 == 0:
            sibling = level[idx + 1] if idx + 1 < len(level) else level[idx]
            proof.append((sibling, False))
        else:
            proof.append((level[idx - 1], True))
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(hashlib.sha256(_NODE_DOMAIN + left + right).digest())
        level = nxt
        idx //= 2
    return proof


def verify_share_offline(x: int, y: bytes, k: int, n: int, salt: bytes,
                         proof, root: bytes) -> bool:
    """Verify ONE share against the published root. No other share,
    no reconstruction, no secret material beyond this share."""
    node = _leaf(share_commitment(x, y, k, n, salt))
    for sibling, sibling_is_left in proof:
        if sibling_is_left:
            node = hashlib.sha256(_NODE_DOMAIN + sibling + node).digest()
        else:
            node = hashlib.sha256(_NODE_DOMAIN + node + sibling).digest()
    return hmac.compare_digest(node, root)
