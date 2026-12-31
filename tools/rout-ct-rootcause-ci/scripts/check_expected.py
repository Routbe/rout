#!/usr/bin/env python3
"""Gate: observed ctgrind stacks must match ct/expected.tsv exactly.

This replaces Draft #391's count-only ratchet (flagged_lines <= N,
stacks suppressed) with a stack allowlist: any new flagged
instruction/function, or an error count above the observed
deterministic maximum for the fixed TEST seed/message, fails.

expected.tsv columns: label <TAB> max_errors <TAB> allowed
where allowed is a ';'-separated list of substrings that must
match the top frame of every CTSTACK for that label ('-' = clean,
no stack allowed).
"""
import re
import sys

expected_path, results_path = sys.argv[1], sys.argv[2]
expected = {}
for ln in open(expected_path):
    ln = ln.rstrip("\n")
    if not ln or ln.startswith("#"):
        continue
    label, max_errors, allowed = ln.split("\t")
    expected[label] = (int(max_errors), [] if allowed == "-" else allowed.split(";"))

results = open(results_path).read()
observed = {}
for m in re.finditer(r"CTRESULT label=(\S+) error_summary=(\d+)", results):
    observed[m.group(1)] = int(m.group(2))
stacks = {}
for m in re.finditer(r"CTSTACK label=(\S+) count=\d+ kind='[^']*' at='([^']*)'", results):
    stacks.setdefault(m.group(1), []).append(m.group(2))

fail = 0
for label, (max_errors, allowed) in expected.items():
    if label not in observed:
        print(f"FAIL {label}: missing from results")
        fail = 1
        continue
    if observed[label] > max_errors:
        print(f"FAIL {label}: error_summary {observed[label]} > ratchet {max_errors}")
        fail = 1
    for top in stacks.get(label, []):
        if not any(a in top for a in allowed):
            print(f"FAIL {label}: unallowlisted stack at={top!r}")
            fail = 1
    print(f"OK {label} error_summary={observed[label]}/{max_errors} stacks={len(stacks.get(label, []))}")
for label in observed:
    if label not in expected:
        print(f"FAIL {label}: observed but not in expected.tsv")
        fail = 1
print("ct-rootcause gate", "FAIL" if fail else "PASS (stack allowlist; flagged != clean, see README)")
sys.exit(fail)
