#!/usr/bin/env python3
"""Transitive npm jurisdiction classification ratchet (Apex wave4).

Every distinct package name in bun.lock + worker/bun.lock that is
not a direct dependency (wave3 register) is classified by an
exact rule, else a scope rule, else explicitly `unknown` in
rules.json. Unknown is debt, not approval. Fails on: stale rule
(matches no transitive package), rule without basis/source,
transitive count drift vs the exact baseline (any lockfile change
needs a reviewed baseline update), or unknown count above the
baseline (unknown may only shrink). --self-test proves canaries.
"""
import copy
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LOCKS = ["bun.lock", "worker/bun.lock"]
CLASSES = {"US", "EU-EEA", "UK", "CH", "other", "unknown"}


def parse_bunlock(text):
    """bun.lock is JSONC with trailing commas; strip them outside
    string literals, then parse as JSON."""
    out = []
    in_str = False
    escape = False
    i = 0
    while i < len(text):
        c = text[i]
        if in_str:
            out.append(c)
            if escape:
                escape = False
            elif c == "\\":
                escape = True
            elif c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
            continue
        if c == ",":
            j = i + 1
            while j < len(text) and text[j] in " \t\r\n":
                j += 1
            if j < len(text) and text[j] in "}]":
                i += 1
                continue
        out.append(c)
        i += 1
    return json.loads("".join(out))


def lock_packages(lock_texts):
    """Distinct name -> set of resolved versions across lockfiles."""
    packages = {}
    for text in lock_texts:
        data = parse_bunlock(text)
        for entry in data.get("packages", {}).values():
            spec = entry[0]
            m = re.match(r"(.+)@([^@]+)$", spec)
            if m:
                packages.setdefault(m.group(1), set()).add(m.group(2))
    return packages


def classify(name, rules):
    for rule in rules:
        if rule["kind"] == "exact" and rule["match"] == name:
            return rule
    for rule in rules:
        if rule["kind"] == "scope" and name.startswith(rule["match"]):
            return rule
    return None


def check(rules_doc, direct_names, packages):
    fail = []
    rules = rules_doc.get("rules", [])
    for rule in rules:
        if rule.get("jurisdiction") not in CLASSES:
            fail.append(f"rule {rule.get('match')}: bad jurisdiction")
        if not rule.get("basis") or not rule.get("source"):
            fail.append(f"rule {rule.get('match')}: missing basis/source")
        if rule["kind"] == "exact" and rule["match"] in direct_names:
            fail.append(f"rule {rule['match']}: exact rule for direct dep")
    transitive = sorted(set(packages) - set(direct_names))
    counts = Counter()
    matched = set()
    multi_version = 0
    for name in transitive:
        if len(packages[name]) > 1:
            multi_version += 1
        rule = classify(name, rules)
        if rule is None:
            counts["unknown"] += 1
        else:
            matched.add(id(rule))
            counts[rule["jurisdiction"]] += 1
    for rule in rules:
        if id(rule) not in matched:
            fail.append(f"stale rule matches nothing: {rule['match']}")
    baseline = rules_doc.get("baseline", {})
    metrics = {
        "lock_distinct_names": len(packages),
        "direct": len(direct_names),
        "transitive": len(transitive),
        "transitive_multi_version": multi_version,
        "by_jurisdiction": dict(sorted(counts.items())),
        "unknown": counts.get("unknown", 0),
        "baseline_unknown": baseline.get("unknown"),
        "baseline_transitive": baseline.get("transitive"),
    }
    if baseline:
        if len(transitive) != baseline.get("transitive"):
            fail.append(
                f"transitive count drift: {len(transitive)} != "
                f"baseline {baseline.get('transitive')} "
                "(reviewed baseline update required)"
            )
        if counts.get("unknown", 0) > baseline.get("unknown", 0):
            fail.append(
                f"transitive unknown grew: {counts.get('unknown', 0)} > "
                f"baseline {baseline.get('unknown')}"
            )
    return fail, metrics


def main():
    rules_doc = json.loads(
        (ROOT / "infra/apex-wave4/npm/rules.json").read_text()
    )
    register = json.loads(
        (ROOT / "infra/apex-wave3/npm/register.json").read_text()
    )
    direct = set(register["packages"])
    packages = lock_packages([(ROOT / lock).read_text() for lock in LOCKS])
    if "--self-test" in sys.argv:
        cases = []
        pkgs = copy.deepcopy(packages)
        pkgs["canary-new-transitive"] = {"1.0.0"}
        cases.append(("new-transitive", rules_doc, pkgs))
        doc = copy.deepcopy(rules_doc)
        doc["rules"].append({
            "match": "canary-stale-rule", "kind": "exact",
            "jurisdiction": "EU-EEA", "basis": "x", "source": "y",
        })
        cases.append(("stale-rule", doc, packages))
        doc = copy.deepcopy(rules_doc)
        doc["rules"][0]["source"] = ""
        cases.append(("missing-source", doc, packages))
        doc = copy.deepcopy(rules_doc)
        doc["baseline"]["unknown"] = 0
        cases.append(("unknown-grew", doc, packages))
        for name, doc, pkgs in cases:
            fail, _ = check(doc, direct, pkgs)
            print(f"canary {name}: {'CAUGHT' if fail else 'MISSED'} {fail[:1]}")
            if not fail:
                print("NPM_TRANSITIVE_SELFTEST_FAIL")
                return 1
        print("NPM_TRANSITIVE_SELFTEST_PASS")
        return 0
    fail, metrics = check(rules_doc, direct, packages)
    print(json.dumps(metrics, sort_keys=True))
    for f in fail:
        print("FAIL", f)
    print("NPM_TRANSITIVE_FAIL" if fail else "NPM_TRANSITIVE_PASS")
    return 1 if fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
