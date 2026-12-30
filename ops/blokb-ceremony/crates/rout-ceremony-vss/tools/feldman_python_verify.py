#!/usr/bin/env python3
"""Independent Feldman VSS cross-check (ROUT / Delplanche).

Recomputes every Rust-emitted vector from (seed, randomness) with a
SECOND implementation: polynomial/Lagrange arithmetic in pure Python
integers mod l, Ristretto255 point arithmetic via libsodium
(crypto_scalarmult_ristretto255*), which shares no code with
curve25519-dalek. For each case it checks, byte-for-byte:
  commitments C_j = a_j*G, every share y, the Feldman equation
  y*G == sum_j x^j*C_j per share/limb, one forged share (bit flip)
  failing the equation, and Lagrange reconstruction of the seed
  from the first k and last k shares.
Usage: feldman_vectors 10000 | python3 feldman_python_verify.py
Exit 0 iff all cases pass. Fake test vectors only.
"""
import ctypes, json, sys

L = 2**252 + 27742317777372353535851937790883648493
sodium = ctypes.CDLL("libsodium.so.23")
assert sodium.sodium_init() >= 0

def _buf(n): return ctypes.create_string_buffer(n)
def scalarmult_base(scalar32: bytes) -> bytes:
    out = _buf(32)
    assert sodium.crypto_scalarmult_ristretto255_base(out, scalar32) == 0
    return out.raw
def scalarmult(scalar32: bytes, point32: bytes) -> bytes:
    out = _buf(32)
    assert sodium.crypto_scalarmult_ristretto255(out, scalar32, point32) == 0
    return out.raw
def point_add(p: bytes, q: bytes) -> bytes:
    out = _buf(32)
    assert sodium.crypto_core_ristretto255_add(out, p, q) == 0
    return out.raw
def scalar_reduce_wide(wide64: bytes) -> int:
    out = _buf(32)
    sodium.crypto_core_ristretto255_scalar_reduce(out, wide64)
    return int.from_bytes(out.raw, "little")
IDENTITY = bytes(32)
def mul_small(point: bytes, m: int) -> bytes:
    # Double-and-add with point additions only (m is a share x <= 32);
    # far cheaper than a full scalarmult and still libsodium point math.
    result, addend = IDENTITY, point
    while m:
        if m & 1: result = point_add(result, addend)
        addend = point_add(addend, addend); m >>= 1
    return result
def feldman_rhs(commitments_row, x: int) -> bytes:
    # Horner: ((C_{k-1})*x + C_{k-2})*x + ... + C_0
    rhs = IDENTITY
    for c in reversed(commitments_row):
        rhs = point_add(mul_small(rhs, x), c)
    return rhs

def check_case(v) -> None:
    k, n = v["k"], v["n"]
    seed = bytes.fromhex(v["seed"]); rand = bytes.fromhex(v["randomness"])
    limbs = len(seed) // 16
    assert len(rand) == (k - 1) * limbs * 64
    coeffs = []
    for limb in range(limbs):
        row = [int.from_bytes(seed[limb*16:(limb+1)*16], "little")]
        for j in range(1, k):
            off = ((limb * (k - 1)) + (j - 1)) * 64
            row.append(scalar_reduce_wide(rand[off:off+64]))
        assert all(a != 0 for a in row), "degenerate coeff emitted"
        coeffs.append(row)
    # Commitments byte-for-byte.
    comm = [[bytes.fromhex(c) for c in row] for row in v["commitments"]]
    for limb in range(limbs):
        for j in range(k):
            expect = scalarmult_base(coeffs[limb][j].to_bytes(32, "little"))
            assert expect == comm[limb][j], f"commitment {limb}/{j}"
    # Shares byte-for-byte + Feldman equation + forgery rejection.
    assert len(v["shares"]) == n
    for share in v["shares"]:
        x = share["x"]
        for limb in range(limbs):
            y = sum(coeffs[limb][j] * pow(x, j, L) for j in range(k)) % L
            assert y.to_bytes(32, "little").hex() == share["y"][limb], "share y"
            lhs = scalarmult_base(bytes.fromhex(share["y"][limb]))
            assert lhs == feldman_rhs(comm[limb], x), "Feldman equation"
    forged = bytearray(bytes.fromhex(v["shares"][0]["y"][0])); forged[0] ^= 1
    if int.from_bytes(forged, "little") < L:
        lhs = scalarmult_base(bytes(forged))
        assert lhs != feldman_rhs(comm[0], v["shares"][0]["x"]), "forgery accepted"
    # Lagrange reconstruction, first-k and last-k.
    for subset in (v["shares"][:k], v["shares"][n-k:]):
        out = b""
        for limb in range(limbs):
            acc = 0
            for i, s in enumerate(subset):
                num = den = 1
                for j, t in enumerate(subset):
                    if i == j: continue
                    num = num * (-t["x"]) % L
                    den = den * (s["x"] - t["x"]) % L
                acc = (acc + int.from_bytes(bytes.fromhex(s["y"][limb]), "little")
                       * num * pow(den, -1, L)) % L
            assert acc < 2**128
            out += acc.to_bytes(16, "little")
        assert out == seed, "reconstruction"

def main() -> int:
    cases = shares = 0
    for line in sys.stdin:
        if not line.strip(): continue
        v = json.loads(line); check_case(v)
        cases += 1; shares += len(v["shares"])
    print(f"python-libsodium feldman: cases={cases} shares={shares} "
          f"forgeries_rejected={cases} reconstructions={2*cases} PASS")
    return 0 if cases else 1

if __name__ == "__main__":
    sys.exit(main())
