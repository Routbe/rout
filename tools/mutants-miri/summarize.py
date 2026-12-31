#!/usr/bin/env python3
"""Summarize a cargo-mutants run and fail closed.

Reads mutants.out/{caught,missed,timeout,unviable}.txt in the given
directory, prints exact counts and the kill rate
(caught / (caught + missed)), and exits non-zero when any mutant was
missed, any mutant timed out, or the scope produced zero viable
mutants (an empty scope must never read as a pass).

Timeout mutants are NOT counted as killed: a hang is inconclusive
evidence about the test suite, so it fails the gate explicitly.
Unviable mutants (did not compile) are reported but excluded from
the kill-rate denominator, matching cargo-mutants semantics.
Equivalent mutants, if any survive review, belong in the scope doc
(docs/security/MUTANTS-MIRI.md) with a per-mutant justification;
this script never silently reclassifies a missed mutant.
"""

import pathlib
import sys


def count_lines(path: pathlib.Path) -> list[str]:
    if not path.is_file():
        return []
    return [line for line in path.read_text().splitlines() if line.strip()]


def main() -> int:
    out_dir = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "mutants.out")
    label = sys.argv[2] if len(sys.argv) > 2 else str(out_dir)
    buckets = {
        name: count_lines(out_dir / f"{name}.txt")
        for name in ("caught", "missed", "timeout", "unviable")
    }
    caught = len(buckets["caught"])
    missed = len(buckets["missed"])
    timeout = len(buckets["timeout"])
    unviable = len(buckets["unviable"])
    viable = caught + missed
    kill_rate = (100.0 * caught / viable) if viable else 0.0
    line = (
        f"MUTANTS {label}: caught={caught} missed={missed} "
        f"timeout={timeout} unviable={unviable} viable={viable} "
        f"kill_rate={kill_rate:.2f}%"
    )
    print(line)
    # Machine-readable via the check-runs annotations API as well.
    print(f"::notice title=mutants-{label}::{line}")
    for name in ("missed", "timeout"):
        for line in buckets[name]:
            print(f"  {name.upper()}: {line}")
    if viable == 0:
        print(f"MUTANTS {label}: FAIL empty scope (0 viable mutants)")
        return 1
    if missed or timeout:
        print(f"MUTANTS {label}: FAIL missed={missed} timeout={timeout}")
        return 1
    print(f"MUTANTS {label}: PASS kill_rate={kill_rate:.2f}% ({caught}/{viable})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
