"""Shamir secret sharing over GF(256), for OpenBao unseal-key custody rehearsal.
Real threshold cryptography (not a mock): any `threshold` shares reconstruct,
fewer reveal nothing usable. Used only with synthetic secrets in rehearsal;
production unseal keys are generated inside OpenBao, never by this script.
"""
import os

# GF(256) with AES polynomial x^8+x^4+x^3+x+1 (0x11b), generator 3.
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for i in range(255):
    _EXP[i] = _x
    _LOG[_x] = i
    _x ^= ((_x << 1) ^ (0x1B if _x & 0x80 else 0)) & 0xFF
    # multiply by generator 3 = x*2 ^ x
    _x = _EXP[i] ^ (((_EXP[i] << 1) ^ (0x1B if _EXP[i] & 0x80 else 0)) & 0xFF)
for i in range(255, 512):
    _EXP[i] = _EXP[i - 255]


def _mul(a, b):
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def _div(a, b):
    if b == 0:
        raise ZeroDivisionError("gf div by zero")
    return 0 if a == 0 else _EXP[(_LOG[a] - _LOG[b]) % 255]


def split(secret: bytes, shares: int = 5, threshold: int = 3) -> list[bytes]:
    if not (1 < threshold <= shares <= 255):
        raise ValueError("need 1 < threshold <= shares <= 255")
    if not secret:
        raise ValueError("empty secret")
    coeffs = [os.urandom(threshold - 1) for _ in secret]
    out = []
    for x in range(1, shares + 1):
        ys = bytes(
            _eval(secret[i], coeffs[i], x) for i in range(len(secret))
        )
        out.append(bytes([x]) + ys)
    return out


def _eval(const, coeffs, x):
    y, xp = const, 1
    for c in coeffs:
        xp = _mul(xp, x)
        y ^= _mul(c, xp)
    return y


def combine(shares: list[bytes]) -> bytes:
    if len(shares) < 2:
        raise ValueError("need at least 2 shares")
    xs = [s[0] for s in shares]
    if len(set(xs)) != len(xs) or 0 in xs:
        raise ValueError("duplicate/zero share index")
    n = len(shares[0]) - 1
    if any(len(s) != n + 1 for s in shares):
        raise ValueError("share length mismatch")
    secret = bytearray(n)
    for i in range(n):
        acc = 0
        for j, s in enumerate(shares):
            num, den = 1, 1
            for k, other in enumerate(shares):
                if k == j:
                    continue
                num = _mul(num, other[0])
                den = _mul(den, s[0] ^ other[0])
            acc ^= _mul(s[1 + i], _div(num, den))
        secret[i] = acc
    return bytes(secret)
