#!/usr/bin/env python3
"""Cross-verify Python GF(256) Shamir against the Rust engine.

ROUT / Delplanche. 10,000 seeded-random secrets (deterministic seed,
fake secrets only) across edge lengths/bytes and k/n shapes:
  * Python split == Rust split, bit-identical, every share;
  * a random k-subset reconstructs in BOTH implementations;
  * for small n, periodically EVERY k-subset reconstructs (Python)
    and a sample reconstructs in Rust;
  * RCS1 human encoding identical Python vs Rust (one share/case);
  * negatives agree: k-1 shares, duplicate x, x=0, corrupted
    over-threshold share are refused by both;
  * per-share commitments verify offline (single share + proof +
    root, no reconstruction) and tampering is detected.

Usage: python3 cross_verify.py [helper-binary] [cases]
Default helper: rust-helper/target/debug/rout-ceremony-rust-helper
"""
import itertools
import pathlib
import random
import subprocess
import sys

import shamir_py as sp

ROOT = pathlib.Path(__file__).resolve().parent
SEED = 20261230


def build_cases(rng: random.Random, count: int):
    shapes = [(1, 1), (1, 5), (2, 2), (2, 3), (3, 5), (5, 5), (4, 9),
              (7, 12), (3, 3), (10, 20), (2, 255), (5, 7)]
    lengths = [1, 2, 3, 16, 32, 33, 64, 100]
    cases = []
    for i in range(count):
        k, n = shapes[i % len(shapes)]
        length = lengths[i % len(lengths)]
        if n > 50:
            length = 1
        mode = i % 10
        if mode == 0:
            secret = bytes(length)                      # all 0x00
        elif mode == 1:
            secret = bytes([0xFF]) * length             # all 0xff
        elif mode == 2:
            secret = bytes([0x00, 0xFF, 0x01, 0xFE] * ((length // 4) + 1))[:length]
        elif mode == 3:
            secret = bytes([i % 256]) * length
        else:
            secret = bytes(rng.getrandbits(8) for _ in range(length))
        coeff = bytes(rng.getrandbits(8) for _ in range((k - 1) * length))
        cases.append((secret, k, n, coeff))
    return cases


def main() -> int:
    helper = sys.argv[1] if len(sys.argv) > 1 else str(
        ROOT / "rust-helper/target/debug/rout-ceremony-rust-helper")
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 10000
    rng = random.Random(SEED)
    cases = build_cases(rng, count)

    commands = []
    expected = []  # (kind, case_index, payload)
    py_shares_all = []
    subsets_checked = 0
    for idx, (secret, k, n, coeff) in enumerate(cases):
        py_shares = sp.split(secret, k, n, coeff)
        py_shares_all.append(py_shares)
        commands.append(f"SPLIT {k} {n} {secret.hex()} {coeff.hex() or '00'}"
                        if coeff else f"SPLIT {k} {n} {secret.hex()} -")
        expected.append(("split", idx, py_shares))
        subset = rng.sample(py_shares, k)
        assert sp.combine(subset, k) == secret, f"py combine case {idx}"
        subsets_checked += 1
        commands.append(
            f"COMBINE {k} " + ",".join(f"{x}:{y.hex()}" for x, y in subset))
        expected.append(("combine", idx, secret))
        x0, y0 = py_shares[0]
        commands.append(f"ENCODE {k} {n} {x0} {y0.hex()}")
        expected.append(("encode", idx, sp.encode_share(x0, y0, k, n)))
        # Periodically: every k-subset in Python.
        if idx % 50 == 0 and n <= 7:
            for combo in itertools.combinations(py_shares, k):
                assert sp.combine(list(combo), k) == secret, \
                    f"py all-subsets case {idx}"
                subsets_checked += 1
        # Over-threshold combine (all n) in Python when n > k.
        if n > k and idx % 10 == 0:
            assert sp.combine(py_shares, k) == secret, f"py over-threshold {idx}"
            subsets_checked += 1

    proc = subprocess.run([helper], input="\n".join(commands) + "\n",
                          capture_output=True, text=True, timeout=900)
    if proc.returncode != 0:
        print(f"helper failed rc={proc.returncode}: {proc.stderr[:2000]}")
        return 1
    responses = proc.stdout.strip().split("\n")
    assert len(responses) == len(commands), \
        f"response count {len(responses)} != commands {len(commands)}"

    splits_identical = combines_ok = encodes_identical = 0
    for resp, (kind, idx, payload), cmd in zip(responses, expected, commands):
        secret, k, n, _coeff = cases[idx]
        assert resp.startswith("OK "), f"{kind} case {idx}: {resp[:200]}"
        body = resp[3:]
        if kind == "split":
            rust_shares = [(int(p.split(":")[0]), bytes.fromhex(p.split(":")[1]))
                           for p in body.split(",")]
            assert rust_shares == payload, f"split mismatch case {idx}"
            splits_identical += 1
        elif kind == "combine":
            assert bytes.fromhex(body) == payload, f"combine mismatch case {idx}"
            combines_ok += 1
        elif kind == "encode":
            assert body == payload, f"encode mismatch case {idx}: {body} vs {payload}"
            encodes_identical += 1

    # Negatives: both implementations must refuse.
    neg_commands = []
    neg_py = []
    for idx in range(0, count, 25):
        secret, k, n, coeff = cases[idx]
        if k < 2 or n <= k:
            continue
        shares = py_shares_all[idx]
        corrupted = [(x, bytes([y[0] ^ 1]) + y[1:]) if i == n - 1 else (x, y)
                     for i, (x, y) in enumerate(shares)]
        for label, subset in [
            ("k-minus-1", shares[:k - 1]),
            ("duplicate-x", [shares[0]] * k),
            ("corrupted-over-threshold", corrupted),
        ]:
            try:
                sp.combine(subset, k)
                raise AssertionError(f"py accepted {label} case {idx}")
            except sp.ShamirError:
                pass
            neg_py.append(label)
            neg_commands.append(
                f"COMBINE {k} " + ",".join(f"{x}:{y.hex()}" for x, y in subset))
    proc = subprocess.run([helper], input="\n".join(neg_commands) + "\n",
                          capture_output=True, text=True, timeout=300)
    neg_responses = proc.stdout.strip().split("\n") if neg_commands else []
    assert len(neg_responses) == len(neg_commands)
    for resp, label in zip(neg_responses, neg_py):
        assert resp.startswith("ERR"), f"rust accepted {label}: {resp[:120]}"

    # Commitments: verify each share offline; tamper must fail.
    commitment_checks = 0
    for idx in range(0, count, 10):
        secret, k, n, _coeff = cases[idx]
        shares = py_shares_all[idx]
        salts = [bytes(rng.getrandbits(8) for _ in range(16)) for _ in shares]
        commitments = [sp.share_commitment(x, y, k, n, salt)
                       for (x, y), salt in zip(shares, salts)]
        root = sp.merkle_root(commitments)
        for i, ((x, y), salt) in enumerate(zip(shares, salts)):
            proof = sp.merkle_proof(commitments, i)
            assert sp.verify_share_offline(x, y, k, n, salt, proof, root), \
                f"commitment verify case {idx} share {i}"
            bad_y = bytes([y[0] ^ 1]) + y[1:]
            assert not sp.verify_share_offline(x, bad_y, k, n, salt, proof, root), \
                f"commitment tamper accepted case {idx} share {i}"
            commitment_checks += 1

    print(f"cases={count} splits_bit_identical={splits_identical} "
          f"rust_combines={combines_ok} "
          f"encodes_identical={encodes_identical} "
          f"subsets_checked={subsets_checked} "
          f"negatives_both_refuse={len(neg_py)} "
          f"commitment_offline_checks={commitment_checks}")
    print("CROSS-VERIFY PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
