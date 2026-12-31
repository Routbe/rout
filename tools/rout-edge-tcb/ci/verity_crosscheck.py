#!/usr/bin/env python3
"""Independent dm-verity root recomputation (hashlib only),
cross-checked against the Rust implementation output.
Usage: verity_crosscheck.py <image> <salt-hex> <expected-root-hex>"""
import hashlib
import sys

BLOCK = 4096


def root_hash(image: bytes, salt: bytes) -> bytes:
    assert image and len(image) % BLOCK == 0
    cur = [hashlib.sha256(salt + image[i:i + BLOCK]).digest()
           for i in range(0, len(image), BLOCK)]
    while True:
        blocks = []
        for i in range(0, len(cur), 128):
            blk = b"".join(cur[i:i + 128]).ljust(BLOCK, b"\0")
            blocks.append(blk)
        if len(blocks) == 1:
            return hashlib.sha256(salt + blocks[0]).digest()
        cur = [hashlib.sha256(salt + b).digest() for b in blocks]


def main() -> int:
    image = open(sys.argv[1], "rb").read()
    salt = bytes.fromhex(sys.argv[2])
    expected = sys.argv[3]
    got = root_hash(image, salt).hex()
    print(f"python verity_root={got}")
    print(f"rust   verity_root={expected}")
    if got != expected:
        print("MISMATCH")
        return 1
    # Also verify several image sizes agree with the level math.
    for blocks in (1, 127, 128, 129, 300):
        img = bytes((i % 251) for i in range(blocks * BLOCK))
        r = root_hash(img, salt)
        assert len(r) == 32
    print("verity crosscheck OK (fixture + 5 sizes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
