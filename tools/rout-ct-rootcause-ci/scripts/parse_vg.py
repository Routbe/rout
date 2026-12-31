#!/usr/bin/env python3
"""Summarise a Valgrind memcheck log as unique flagged stacks.

Draft #391's gate counted flagged lines but suppressed the
stacks, so its XChaCha / ML-DSA flags were never isolated to an
instruction or function. This parser prints, per unique
(error-kind, top-frame, caller-frame), how many memcheck errors
hit it -- that table is the root-cause evidence.

Usage: parse_vg.py <log> <label>
Exit 0 always; the caller gates on the printed CTRESULT line.
"""
import collections
import re
import sys

path, label = sys.argv[1], sys.argv[2]
text = open(path, errors="replace").read()

# Strip the ==pid== prefix.
lines = [re.sub(r"^==\d+== ?", "", ln) for ln in text.splitlines()]

summary = re.search(r"ERROR SUMMARY: (\d+) errors", text)
errors = int(summary.group(1)) if summary else -1

kinds = (
    "Conditional jump or move depends on uninitialised",
    "Use of uninitialised value",
    "Uninitialised value was created",
    "Invalid read",
    "Invalid write",
)
stacks = collections.Counter()
current_kind = None
frames = []
for ln in lines:
    hit = next((k for k in kinds if ln.startswith(k)), None)
    if hit and not ln.startswith("Uninitialised value was created"):
        if current_kind is not None:
            stacks[(current_kind, tuple(frames[:3]))] += 1
        current_kind, frames = hit, []
        continue
    if ln.startswith("Uninitialised value was created"):
        continue
    m = re.match(r"\s+(?:at|by) 0x[0-9A-Fa-f]+: (.+)", ln)
    if m and current_kind is not None:
        frames.append(m.group(1).strip())
    elif ln.strip() == "" and current_kind is not None:
        stacks[(current_kind, tuple(frames[:3]))] += 1
        current_kind, frames = None, []
if current_kind is not None:
    stacks[(current_kind, tuple(frames[:3]))] += 1

flagged = sum(stacks.values())
print(f"CTRESULT label={label} error_summary={errors} unique_stacks={len(stacks)} parsed_errors={flagged}")
for (kind, fr), count in stacks.most_common():
    top = fr[0] if fr else "?"
    caller = fr[1] if len(fr) > 1 else "?"
    caller2 = fr[2] if len(fr) > 2 else "?"
    print(f"CTSTACK label={label} count={count} kind={kind!r} at={top!r} by={caller!r} by2={caller2!r}")
