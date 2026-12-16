#!/usr/bin/env python3
"""Render Knot-configs/zones uit templates. Fail-closed.

--mode ci:         tokens uit --set K=V; documentatie-IP's toegestaan.
--mode production: weigert documentatie-IP's, nul-TLSA-hashes, ontbrekende
                   tokens en zwakke TSIG-secrets. Er wordt dan niets
                   geschreven (geen halve render).
"""
import argparse
import ipaddress
import re
import sys
from pathlib import Path

TOKEN = re.compile(r"__([A-Z0-9_]+)__")
DOC_NETS = [ipaddress.ip_network(n) for n in
            ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
ZERO_TLSA = re.compile(r"\bTLSA\s+3\s+1\s+1\s+0{64}\b")


def render(text: str, values: dict, mode: str, name: str) -> str:
    missing = sorted({t for t in TOKEN.findall(text) if t not in values})
    if missing:
        raise SystemExit(f"render: {name}: ontbrekende tokens {missing}")
    out = TOKEN.sub(lambda m: values[m.group(1)], text)
    if TOKEN.search(out):
        raise SystemExit(f"render: {name}: token blijft staan na render")
    if mode == "production":
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|[0-9a-fA-F]*::[0-9a-fA-F:]*", out):
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if any(addr in net for net in DOC_NETS):
                raise SystemExit(f"render: {name}: documentatie-IP {ip} in productie")
        if ZERO_TLSA.search(out):
            raise SystemExit(f"render: {name}: nul-TLSA-placeholder in productie")
        for k, v in values.items():
            if "TSIG_SECRET" in k and len(v) < 32:
                raise SystemExit(f"render: {name}: TSIG-secret te kort (<32 tekens b64)")
            if "PIN" in k and len(v) < 40:
                raise SystemExit(f"render: {name}: cert-pin verdacht kort")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=("ci", "production"), required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--set", action="append", default=[], dest="sets")
    ap.add_argument("files", nargs="+")
    args = ap.parse_args()
    values = {}
    for item in args.sets:
        k, _, v = item.partition("=")
        if not v:
            raise SystemExit(f"render: --set {item!r} zonder waarde")
        values[k] = v
    outdir = Path(args.out)
    # Eerst alles renderen/valideren, dan pas schrijven.
    rendered = []
    for f in args.files:
        p = Path(f)
        rendered.append((p.name, render(p.read_text(), values, args.mode, p.name)))
    outdir.mkdir(parents=True, exist_ok=True)
    for name, text in rendered:
        (outdir / name).write_text(text)
        print(f"render: {name} ok ({args.mode})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
