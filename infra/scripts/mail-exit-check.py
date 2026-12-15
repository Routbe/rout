#!/usr/bin/env python3
"""Exit E (ImprovMX/Brevo -> Stalwart) desired-state validator.

Fail-closed consistency check over infra/mail/: domain register, desired
DNS, MTA-STS policies and the generated Stalwart plan must agree, and the
binding mail-auth policy (DMARC reject, SPF -all, dual Ed25519+RSA2048
DKIM, MTA-STS enforce, DANE TLSA 3 1 1 in+out, no catch-all, encrypted
queue/storage, no provider fallback) cannot silently weaken.

Modes:
  --check        CI: structure/policy must hold; REPLACE_* placeholders
                 are enumerated, not fatal (nothing is live yet).
  --apply-ready  Cutover gate: any placeholder, unproven port-25/PTR
                 state, or non-default feature flag refuses. This is
                 the gate an operator runs before asking akkoord for a
                 DNS/MX change; it never changes anything itself.
"""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAIL = ROOT / "infra" / "mail"

EXPECTED_DOMAINS = {
    "rout.be", "send.rout.be", "dlp.li", "maximilien.brussels",
    "maximilien.site", "delplanche.com", "delplanche.cloud",
}
FORBIDDEN = ("improvmx.com", "brevo.com", "sendinblue.com",
             "postmarkapp.com", "amazonses.com", "infomaniak.ch",
             "infomaniak.com")


class Refused(Exception):
    pass


def load(name):
    return json.loads((MAIL / name).read_text())


def check(reg, dns, policies, toml):
    errors = []

    def need(cond, msg):
        if not cond:
            errors.append(msg)

    domains = {d["domain"]: d for d in reg.get("domains", [])}
    need(set(domains) == EXPECTED_DOMAINS,
         f"domain register drift: {sorted(set(domains) ^ EXPECTED_DOMAINS)}")
    need("ik.me" not in domains, "ik.me is not owned and must stay out")

    flags = reg.get("feature_flags", {})
    need(flags.get("MAIL_TRANSPORT") == "infomaniak-smtp",
         "default MAIL_TRANSPORT must preserve today (infomaniak-smtp)")
    need(flags.get("MAIL_ALIAS_PROVIDER") == "improvmx",
         "default MAIL_ALIAS_PROVIDER must stay improvmx until cutover")
    need(flags.get("MAIL_EGRESS_MODE") in ("direct", "wireguard-relay"),
         "MAIL_EGRESS_MODE must be direct or wireguard-relay, never a provider")

    pol = reg.get("policy", {})
    need(pol.get("dmarc", {}).get("p") == "reject", "DMARC p must be reject")
    need(pol.get("dmarc", {}).get("sp") == "reject", "DMARC sp must be reject")
    need(pol.get("dmarc", {}).get("pct") == 100, "DMARC pct must be 100")
    need(pol.get("dmarc", {}).get("adkim") == "s", "DMARC adkim must be strict")
    need(pol.get("dmarc", {}).get("aspf") == "s", "DMARC aspf must be strict")
    need(pol.get("spf_qualifier") == "-all", "SPF must end -all, never ~all/?all")
    need(set(pol.get("dkim_algorithms", [])) == {"ed25519", "rsa2048"},
         "DKIM must be dual Ed25519 + RSA-2048")
    need(pol.get("dkim_rotation") == "openbao-dual-selector",
         "DKIM rotation must be OpenBao dual-selector")
    need(pol.get("mta_sts_mode") == "enforce", "MTA-STS final mode must be enforce")
    tlsa = pol.get("dane_tlsa", {})
    need((tlsa.get("usage"), tlsa.get("selector"), tlsa.get("matching")) == (3, 1, 1),
         "DANE TLSA must be 3 1 1")
    need(tlsa.get("inbound") is True and tlsa.get("outbound") is True,
         "DANE must be inbound (TLSA published) and outbound (validated)")
    need(pol.get("catch_all") is False, "catch-all is forbidden on every domain")
    need(pol.get("srs_forwarding") is True, "alias forwarding must SRS-rewrite")
    need(pol.get("queue_encryption_at_rest") is True,
         "mail queue must be encrypted at rest")
    need(pol.get("storage_encryption_at_rest") is True,
         "mailbox storage must be encrypted at rest")

    mx_names = [h["name"] for h in reg.get("mx_hosts", [])]
    need(mx_names == ["mx1.rout.be", "mx2.rout.be"], "MX hosts must be mx1/mx2.rout.be")
    need(all(h.get("ptr_required") for h in reg.get("mx_hosts", [])),
         "every MX host requires forward-confirmed PTR")

    for dom, d in domains.items():
        need("catch-all" not in str(d.get("member_aliases", "")).lower()
             or "never catch-all" in str(d.get("member_aliases", "")).lower()
             or d.get("member_aliases") == "none",
             f"{dom}: alias policy must forbid catch-all")
        recs = dns.get("zones", {}).get(dom)
        need(recs is not None, f"{dom}: missing desired-DNS zone")
        if recs is None:
            continue
        by = {}
        for r in recs:
            by.setdefault((r["name"], r["type"]), []).append(r["value"])
            for bad in FORBIDDEN:
                need(bad not in r["value"],
                     f"{dom}: desired DNS still points at {bad}: {r['name']}")
        mx = sorted(by.get((dom, "MX"), []))
        need(mx == ["10 mx1.rout.be.", "20 mx2.rout.be."],
             f"{dom}: MX must be exactly mx1/mx2, got {mx}")
        spf = by.get((dom, "TXT"), [])
        need(any(v == "v=spf1 mx -all" for v in spf),
             f"{dom}: SPF must be exactly 'v=spf1 mx -all'")
        dmarc = by.get((f"_dmarc.{dom}", "TXT"), [])
        need(len(dmarc) == 1 and "p=reject" in dmarc[0]
             and "sp=reject" in dmarc[0] and "pct=100" in dmarc[0]
             and "adkim=s" in dmarc[0] and "aspf=s" in dmarc[0],
             f"{dom}: DMARC desired record must be reject/strict/100")
        need(bool(by.get((f"_mta-sts.{dom}", "TXT"))), f"{dom}: _mta-sts TXT missing")
        need(bool(by.get((f"_smtp._tls.{dom}", "TXT"))), f"{dom}: TLS-RPT missing")
        # Exactly one active dual pair per domain: Stalwart keeps at
        # most one active key per algorithm, so per-stream selector
        # pairs (auth-*/system-*) cannot all sign at once.
        dkim_names = sorted(n for (n, t) in by
                            if t == "TXT" and "._domainkey." in n)
        need(dkim_names == [f"default-ed25519._domainkey.{dom}",
                            f"default-rsa._domainkey.{dom}"],
             f"{dom}: DKIM selectors must be exactly the default dual "
             f"(Ed25519+RSA-2048) "
             f"pair, got {dkim_names}")
        rsa = by.get((f"default-rsa._domainkey.{dom}", "TXT"), [])
        need(bool(rsa) and "k=rsa" in rsa[0],
             f"{dom}: RSA-2048 DKIM selector missing")
        policy = policies.get(dom, "")
        need("mode: enforce" in policy, f"{dom}: MTA-STS policy must enforce")
        need("mx: mx1.rout.be" in policy and "mx: mx2.rout.be" in policy,
             f"{dom}: MTA-STS policy MX set drift")
        need("max_age: 86400" in policy, f"{dom}: MTA-STS max_age must be 86400")

    host_recs = dns.get("mx_host_records", [])
    for name in mx_names:
        tlsa_recs = [r for r in host_recs
                     if r["name"] == f"_25._tcp.{name}" and r["type"] == "TLSA"]
        need(len(tlsa_recs) == 1 and tlsa_recs[0]["value"].startswith("3 1 1 "),
             f"{name}: inbound DANE TLSA 3 1 1 missing")
        need(any(r["type"] == "PTR" and r["value"] == name + "."
                 for r in host_recs),
             f"{name}: PTR desired record missing")
    need(any(r["name"] == "rout.dlp.li" and r["value"] == "0 ."
             for r in dns.get("non_mail_hosts", [])),
         "rout.dlp.li must carry null MX")

    # The generated-plan harness is the reviewed Stalwart intent now
    # (Stalwart >= 0.16 has no TOML config); it must keep carrying the
    # dual-DKIM, DANE/MTA-STS, DMARC-strict and exact-alias settings
    # that the container CI proves against the pinned image.
    for token in ("dkim1ed25519sha256", "dkim1rsasha256", "mtasts",
                  '"dane": "optional"', '"mtasts": "optional"',
                  "dmarcverify", '"then": "strict"',
                  '"subaddressing": {"@type": "disabled"}',
                  "allowinvalidcerts", "stalwartlabs/stalwart:v1.3.0@sha256:"):
        need(token in toml.lower(), f"generated Stalwart plan missing: {token}")
    for bad in ("mx1.improvmx", "mx2.improvmx", "smtp-relay.brevo",
                "smtp.brevo"):
        need(bad not in toml.lower(),
             f"generated Stalwart plan must not route via {bad}")
    return errors


def placeholders(reg, dns):
    found = []
    blob = json.dumps({"reg": reg, "dns": dns})
    for m in sorted(set(re.findall(r"REPLACE_[A-Z0-9_]+", blob))):
        found.append(m)
    return found


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--apply-ready", action="store_true")
    args = ap.parse_args(argv)
    reg, dns = load("domains.json"), load("dns-desired.json")
    policies = {d["domain"]: (MAIL / "mta-sts" / f"{d['domain']}.txt").read_text()
                for d in reg["domains"]}
    toml = ((ROOT / "infra" / "scripts" / "stalwart-ci.py").read_text()
            + (ROOT / ".github" / "workflows"
               / "mail-stalwart.yml").read_text())
    errors = check(reg, dns, policies, toml)
    ph = placeholders(reg, dns)
    if errors:
        for e in errors:
            print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    if args.apply_ready:
        if ph:
            print(f"REFUSED apply-ready: placeholders remain {ph}; "
                  "fill from staging proof, port-25/PTR proof required",
                  file=sys.stderr)
            return 1
        print("apply-ready: desired state complete (still needs akkoord)")
        return 0
    print(f"mail-exit check OK: {len(reg['domains'])} domains, "
          f"placeholders pending staging: {len(ph)} {ph}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
