#!/usr/bin/env python3
"""ROUT / Delplanche Track 4 redteam corpus runner (stdlib only).

Prints per-suite PASS/FAIL counts; exit 1 on any failure. No network.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_redteam import SUITES  # noqa: E402


def main() -> int:
    total = passed = 0
    failures = []
    for name, cases, fn, minimum in SUITES:
        rejects = sum(1 for c in cases if not c[2])
        suite_pass = 0
        for cid, payload, expect_ok, reason in cases:
            ok, reasons = fn(payload)
            good = ok == expect_ok and (
                expect_ok or (reasons and (not reason or
                             any(reason in r for r in reasons))))
            total += 1
            if good:
                passed += 1
                suite_pass += 1
            else:
                failures.append(f"{cid}: ok={ok} expected={expect_ok} reasons={reasons}")
        status = "PASS" if suite_pass == len(cases) and rejects >= minimum else "FAIL"
        print(f"{name}: {status} {suite_pass}/{len(cases)} cases "
              f"({rejects} reject, {len(cases) - rejects} allow, minimum {minimum} reject)")
    for f in failures:
        print(f"FAIL {f}", file=sys.stderr)
    print(f"TOTAL: {'PASS' if passed == total else 'FAIL'} {passed}/{total}")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
