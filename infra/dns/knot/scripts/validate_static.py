#!/usr/bin/env python3
"""Statische invarianten voor infra/dns/knot — fail-closed, stdlib only.

Bewaakt dat de templates nooit stilletjes verzwakken: offline-KSK aan,
alg 15 (Ed25519), NSEC3 RFC 9276 (0 iteraties, leeg zout), geen private
keys/secrets in git, hidden primary niet in de NS-set, CAA/TLSA/DMARC
aanwezig, en geen '|| true'-achtige CI-verzwakking in de workflow.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parents[2]
FAIL = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        FAIL.append(msg)


def read(p):
    return Path(p).read_text()


primary = read(ROOT / "config/knot-hidden-primary.conf")
secondary = read(ROOT / "config/knot-secondary.conf")
ksk = read(ROOT / "config/knot-ksk-offline.conf")
for name, cfg in (("primary", primary), ("ksk", ksk)):
    for needle in ("manual: on", "offline-ksk: on", "single-type-signing: off",
                   "algorithm: ed25519", "dnskey-ttl:", "zone-max-ttl:"):
        check(needle in cfg, f"{name}: {needle}")
check("keytag-modulo: 0/2" in primary, "primary: keytag-modulo 0/2 (ZSK-side)")
check("keytag-modulo: 1/2" in ksk, "ksk: keytag-modulo 1/2 (KSK-side)")
check("rrsig-refresh:" in ksk, "ksk: expliciete rrsig-refresh")
for needle in ("nsec3: on", "nsec3-iterations: 0", "nsec3-salt-length: 0",
               "nsec3-opt-out: off"):
    check(needle in primary, f"primary: {needle} (RFC 9276)")
check("action: transfer" in primary and "protocol: tls" in primary,
      "primary: AXFR/IXFR alleen over TLS (XoT)")
check("cert-key:" in primary and "cert-key:" in secondary,
      "beide kanten: XoT cert-pin")
check("hmac-sha256" in primary and "hmac-sha256" in secondary,
      "beide kanten: TSIG hmac-sha256")
check("master: [hidden-primary]" in secondary, "secondary: master = hidden primary")
check("listen" not in ksk, "ksk-side: luistert nergens (geen knotd)")

for zone, extra in (("rout.be", ("_dmarc", "CAA", "TLSA", "MX")),
                    ("rout.dlp.li", ("_dmarc", "CAA", "TLSA", "MX   0 ."))):
    text = read(ROOT / f"zones/{zone}.zone")
    check("IN NS   ns1.rout.be." in text and "IN NS   ns2.rout.be." in text,
          f"{zone}: NS-set = publieke secondaries")
    check(not re.search(r"IN NS\s+\S*(hidden|primary|signer)", text),
          f"{zone}: hidden primary niet in NS-set")
    for needle in extra:
        check(needle in text, f"{zone}: {needle} aanwezig")
    check("192.0.2." in text, f"{zone}: template-IP's zijn documentatie-IP's")

# Geen sleutelmateriaal in git, ooit.
PRIV = "PRIVATE" + " KEY"
for p in ROOT.rglob("*"):
    if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc":
        t = p.read_text(errors="ignore")
        check(PRIV not in t, f"{p.relative_to(ROOT)}: geen private key")
        for m in re.finditer(r"secret" + r":\s*(\S+)", t):
            check(m.group(1).startswith("__"), f"{p.relative_to(ROOT)}: secret is token")

wf = REPO / ".github/workflows/dns-knot.yml"
if wf.exists():
    t = wf.read_text()
    check("|| true" not in t and "continue-on-error" not in t,
          "workflow: geen failure-swallowing")
    check(re.search(r"cznic/knot:v[\d.]+@sha256:[0-9a-f]{64}", t) is not None,
          "workflow: Knot-image digest-gepind")
    check("contents: read" in t, "workflow: permissions contents:read")

if FAIL:
    print(f"\n{len(FAIL)} invariant(en) geschonden")
    sys.exit(1)
print("\nalle statische invarianten ok")
