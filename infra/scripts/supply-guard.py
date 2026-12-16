#!/usr/bin/env python3
"""Supply-chain guard: no US CDN/telemetry/IP-lookup/resolver in src/.

Exit 1 with file:line hits. Tests are excluded (they name the banned
hosts in assertions); locale JSON is included (user-visible strings
must not resurrect a removed service). A new external host belongs on
an explicit allowlist with a reason in the PR body, never silently
back in code.

Usage: supply-guard.py [repo-root]
"""
import re
import sys
from pathlib import Path

FORBIDDEN = [
    r"dns\.google",
    r"gravatar\.com",
    r"fonts\.(googleapis|gstatic)\.com",
    r"unpkg\.com",
    r"cdn\.jsdelivr\.net",
    r"cdnjs\.cloudflare\.com",
    r"cloudflare-dns\.com",
    r"google-analytics|googletagmanager|sentry\.io|posthog|mixpanel",
    r"ipify|ipinfo\.io|ip-api\.com",
]


def scan(root):
    hits = []
    for p in sorted((root / "src").rglob("*")):
        if p.suffix not in (".ts", ".tsx", ".json") or ".test." in p.name:
            continue
        text = p.read_text(errors="ignore")
        for pat in FORBIDDEN:
            for m in re.finditer(pat, text):
                line = text[:m.start()].count("\n") + 1
                hits.append(f"{p.relative_to(root)}:{line}: {m.group(0)}")
    return hits


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    root = Path(argv[0]) if argv else Path(__file__).resolve().parents[2]
    hits = scan(root)
    print("\n".join(hits) if hits else "supply-guard OK: 0 hits")
    return 1 if hits else 0


if __name__ == "__main__":
    raise SystemExit(main())
