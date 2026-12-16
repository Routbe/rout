#!/usr/bin/env python3
"""Longer deterministic differential fuzz: CBOR / DER / PDF.

Two independent strict-profile parsers per format must agree on
accept/reject and on the canonical value for every mutated input.
A deliberately broken canary parser must be caught, proving the
harness can actually fail (anti-theatre).  Metrics are printed as
JSON; any mismatch exits non-zero with the offending input in hex.
"""
import argparse
import hashlib
import json
import random
import sys
import time

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from parsers import (Reject, build_pdf, cbor_parse_a, cbor_parse_b,
                     der_parse_a, der_parse_b, pdf_parse_a, pdf_parse_b)


def cbor_seeds():
    return [
        bytes.fromhex(h) for h in (
            "00", "17", "1818", "190100", "1a00010000", "20", "3863",
            "40", "4401020304", "60", "6449455446", "83010203",
            "a201020304", "a26161016162820203", "f4", "f5", "f6",
            "8201820203", "a3010203040506", "5f42010243030405ff",
            "9fff", "bf616101ff", "1800", "1900ff", "c074323031332d30332d32315432303a30343a30305a",
            "a20102030405", "83018202039f0405ff", "f97e00", "fa47c35000",
            "fb7ff0000000000000", "a200010001", "a1616100a1616100",
        )
    ]


def der_seeds():
    return [
        bytes.fromhex(h) for h in (
            "020100", "02017f", "02020080", "0202ff7f", "0101ff", "010100",
            "0500", "06032a0304", "06092a864886f70d010101", "0c03616263",
            "1303616263", "1603616263", "170c3236313231363032303030305a",
            "180e32303236313231363032303030305a",
            "3006020101020102", "3106020101020102", "3106020102020101",
            "300a06032a0304020105", "a003020105", "83010203",
            "03020780", "0303078000", "0403616263", "0200", "010102",
            "02020100", "3003020101", "30800201010000", "1f1f00",
            "9f1f00", "06022a80", "0c02c3a9", "0c02c328",
        )
    ]


def pdf_seeds():
    stream = b"BT /F1 12 Tf (ROUT) Tj ET"
    return [
        build_pdf({1: b"<< /Type /Catalog /Pages 2 0 R >>",
                   2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                   3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                      b"/Contents 4 0 R >>",
                   4: b"<< /Length %d >>\nstream\n%s\nendstream" % (len(stream), stream)}),
        build_pdf({1: b"<< /Type /Catalog >>"}),
        build_pdf({1: b"<< /Type /Catalog /OpenAction 2 0 R >>",
                   2: b"<< /S /JavaScript /JS (app.alert(1)) >>"}),
        b"%PDF-1.7\nnot a pdf at all\n%%EOF\n",
        build_pdf({1: b"<< /Type /Catalog /AcroForm 2 0 R >>",
                   2: b"<< /Fields [] /SigFlags 3 >>"}),
    ]


FORMATS = {
    "cbor": (cbor_parse_a, cbor_parse_b, cbor_seeds),
    "der": (der_parse_a, der_parse_b, der_seeds),
    "pdf": (pdf_parse_a, pdf_parse_b, pdf_seeds),
}


def verdict(parse, data):
    try:
        value = parse(data)
    except Reject:
        return (False, None)
    except Exception as exc:  # parser bug: crash is a finding, not a reject
        return ("crash", "%s: %s" % (type(exc).__name__, exc))
    canon = repr(value).encode()
    return (True, hashlib.sha256(canon).hexdigest()[:16])


def mutate(rng, seeds):
    data = bytearray(rng.choice(seeds))
    for _ in range(rng.randint(1, 4)):
        op = rng.randrange(7)
        if not data:
            data = bytearray(rng.choice(seeds))
        if op == 0:  # byte flip
            i = rng.randrange(len(data))
            data[i] ^= 1 << rng.randrange(8)
        elif op == 1:  # truncate
            data = data[:rng.randrange(len(data) + 1)]
        elif op == 2:  # insert
            i = rng.randrange(len(data) + 1)
            data[i:i] = bytes([rng.randrange(256)])
        elif op == 3:  # delete
            i = rng.randrange(len(data))
            del data[i]
        elif op == 4:  # splice with another seed
            other = rng.choice(seeds)
            i = rng.randrange(len(data) + 1)
            j = rng.randrange(len(other) + 1)
            data = data[:i] + bytearray(other[j:])
        elif op == 5:  # length-field style corruption
            i = rng.randrange(len(data))
            data[i] = rng.choice((0x00, 0x7F, 0x80, 0xFF, 0x1F, 0x5F, 0x9F, 0xBF))
        else:  # duplicate a slice (nesting / repetition pressure)
            i = rng.randrange(len(data))
            j = min(len(data), i + rng.randint(1, 16))
            data[i:i] = data[i:j]
    return bytes(data[:70000])


def run_format(name, iterations, seed):
    parse_a, parse_b, seed_fn = FORMATS[name]
    seeds = seed_fn()
    rng = random.Random(seed)
    stats = {"format": name, "iterations": iterations, "accept": 0,
             "reject": 0, "mismatch": 0, "crash": 0}
    start = time.monotonic()
    # seeds themselves first
    inputs = list(seeds) + [mutate(rng, seeds) for _ in range(iterations)]
    for data in inputs:
        va, vb = verdict(parse_a, data), verdict(parse_b, data)
        if va[0] == "crash" or vb[0] == "crash":
            stats["crash"] += 1
            print("CRASH %s %s a=%r b=%r" % (name, data.hex()[:200], va, vb))
            return stats, False
        if va != vb:
            stats["mismatch"] += 1
            print("MISMATCH %s %s a=%r b=%r" % (name, data.hex(), va, vb))
            return stats, False
        stats["accept" if va[0] else "reject"] += 1
    stats["seconds"] = round(time.monotonic() - start, 3)
    stats["per_second"] = int(len(inputs) / max(stats["seconds"], 0.001))
    return stats, True


def canary():
    """A broken parser (accepts indefinite CBOR / non-minimal DER /
    wrong xref) MUST be detected as a mismatch."""
    def broken_cbor(data):
        if data[:1] in (b"\x5f", b"\x9f", b"\xbf"):
            return "indefinite-accepted"
        return cbor_parse_a(data)

    def broken_der(data):
        if data[:2] == b"\x30\x80":
            return "indefinite-accepted"
        return der_parse_a(data)

    def broken_pdf(data):
        return pdf_parse_a(data.replace(b"startxref", b"startxref", 1)) \
            if b"999999" not in data else ("x", (), 1)

    checks = [
        ("cbor", broken_cbor, cbor_parse_b, bytes.fromhex("9fff")),
        ("der", broken_der, der_parse_b, bytes.fromhex("30800201010000")),
        ("pdf", broken_pdf, pdf_parse_b,
         build_pdf({1: b"<< /Type /Catalog >>"}).replace(b"startxref\n", b"startxref\n999999\n#")),
    ]
    caught = 0
    for name, broken, ref, data in checks:
        if verdict(broken, data) != verdict(ref, data):
            caught += 1
        else:
            print("CANARY NOT CAUGHT: %s" % name)
    return caught, len(checks)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iterations", type=int, default=150000,
                    help="mutations per format")
    ap.add_argument("--seed", type=int, default=20261216)
    args = ap.parse_args()
    caught, total = canary()
    print(json.dumps({"canary_caught": caught, "canary_total": total}))
    if caught != total:
        return 1
    ok = True
    for i, name in enumerate(sorted(FORMATS)):
        stats, passed = run_format(name, args.iterations, args.seed + i)
        print(json.dumps(stats, sort_keys=True))
        ok = ok and passed
        if stats["accept"] == 0:
            print("NO ACCEPTS for %s: harness is not exercising accept path" % name)
            ok = False
    print("DIFFERENTIAL_FUZZ_PASS" if ok else "DIFFERENTIAL_FUZZ_FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
