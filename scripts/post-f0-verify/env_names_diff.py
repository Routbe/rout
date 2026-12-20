#!/usr/bin/env python3
"""Post-F0 env-names diff: Vercel names-only export vs env-inventory.

Read-only. Names only: any input line that looks like NAME=value is a
hard failure (a value must never enter this check, a log, or CI).

Exit 0 = every exported name is classified with a rotation class that
is legal for its inventory class. Exit 1 = findings. Exit 2 = usage/IO.
"""
import argparse
import json
import re
import sys
from collections import Counter, defaultdict

NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")

SECRET_CLASSES = {
    "required-secret", "optional-secret", "worker-secret",
    "migration-only-secret", "secret",
}
SECRET_ROTATIONS = {
    "generate-new-at-cutover", "provider-rotate",
    "split-custody-transfer-never-blind-rotate",
    "rotate-at-cutover-forces-relogin-decide",
}
REMOVE_CLASSES = {"dead-remove", "alias-deprecated", "platform-never-carry"}
CONFIG_ROTATIONS = {"recreate-config", "remove-at-cutover",
                    "split-custody-transfer-never-blind-rotate"}
ALL_ROTATIONS = SECRET_ROTATIONS | CONFIG_ROTATIONS


def load_names(path):
    """Accept one-name-per-line text or a JSON list / {names:[...]}."""
    raw = open(path, encoding="utf-8").read()
    names = []
    if raw.lstrip().startswith(("[", "{")):
        data = json.loads(raw)
        items = data["names"] if isinstance(data, dict) else data
        for item in items:
            # Vercel API env entries are objects; only the key is read.
            names.append(item["key"] if isinstance(item, dict) else item)
    else:
        for line in raw.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                names.append(line)
    return names


def evaluate(names, inventory, expected_count):
    failures, warnings = [], []
    for name in names:
        if not isinstance(name, str) or "=" in name or not NAME_RE.match(name):
            failures.append(
                f"invalid or value-bearing entry rejected (names only): {name!r:.40}")
    names = [n for n in names if isinstance(n, str) and NAME_RE.match(n)]
    dupes = [n for n, c in Counter(names).items() if c > 1]
    if dupes:
        failures.append(f"duplicate names in export: {sorted(dupes)}")
    unique = sorted(set(names))
    if expected_count is not None and len(unique) != expected_count:
        failures.append(
            f"export has {len(unique)} unique names, expected {expected_count} "
            "(re-export names-only; do not adjust the expectation silently)")

    by_name = {v["name"]: v for v in inventory.get("variables", [])}
    by_rotation = defaultdict(list)
    for name in unique:
        entry = by_name.get(name)
        if entry is None:
            failures.append(f"unclassified Vercel name (classify before rotation): {name}")
            continue
        cls, rotation = entry.get("class"), entry.get("rotation")
        by_rotation[rotation].append(name)
        if rotation not in ALL_ROTATIONS:
            failures.append(f"{name}: unknown rotation class {rotation!r}")
        elif cls in SECRET_CLASSES and rotation not in SECRET_ROTATIONS:
            failures.append(
                f"{name}: secret class {cls} with rotation {rotation} "
                "(a secret that lived in Vercel must rotate, never recreate/copy)")
        elif cls in REMOVE_CLASSES and rotation != "remove-at-cutover":
            failures.append(f"{name}: class {cls} must be remove-at-cutover, got {rotation}")
        elif cls not in SECRET_CLASSES and cls not in REMOVE_CLASSES \
                and rotation not in CONFIG_ROTATIONS:
            failures.append(f"{name}: config class {cls} with rotation {rotation}")

    exported = set(unique)
    stale = sorted(
        v["name"] for v in inventory.get("variables", [])
        if (v.get("vercelRoutTargets") or v.get("vercelAdmin"))
        and v["name"] not in exported)
    if stale:
        warnings.append(
            f"{len(stale)} inventory names marked as in-Vercel are absent from "
            f"the export (stale inventory or incomplete export): {stale}")
    return failures, warnings, by_rotation, unique


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--vercel-names", required=True,
                    help="names-only export (text lines or JSON), never values")
    ap.add_argument("--inventory", default="docs/env-inventory.json")
    ap.add_argument("--expected-count", type=int, default=165,
                    help="unique names in the Vercel export (default 165)")
    ap.add_argument("--strict-stale", action="store_true",
                    help="treat stale inventory marks as failures")
    args = ap.parse_args(argv)
    try:
        names = load_names(args.vercel_names)
        inventory = json.load(open(args.inventory, encoding="utf-8"))
    except (OSError, ValueError, KeyError) as exc:
        print(f"INCOMPLETE: cannot read inputs: {exc}")
        return 2
    failures, warnings, by_rotation, unique = evaluate(
        names, inventory, args.expected_count)
    print(f"vercel names: {len(unique)} unique; inventory: "
          f"{len(inventory.get('variables', []))} classified")
    for rotation in sorted(by_rotation, key=lambda r: str(r)):
        print(f"  rotation {rotation}: {len(by_rotation[rotation])}")
    for warning in warnings:
        print(f"WARN: {warning}")
    if args.strict_stale and warnings:
        failures.extend(warnings)
    for failure in failures:
        print(f"FAIL: {failure}")
    print("RESULT:", "FAIL" if failures else "PASS")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
