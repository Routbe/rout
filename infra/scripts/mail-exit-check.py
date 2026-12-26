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

Type robustness: check() never raises on malformed input. A value of the
wrong type (null/number/string/list where an object belongs, and vice
versa) is a REFUSED error naming the broken invariant, never a crash:
a traceback is fail-closed but not an auditable verdict, and it masks
which invariant broke. Proven by infra/tests/test_mail_validator_fuzz.py
(seed 20261215, 2000 type mutations, 0 crashes; before this guard the
same fuzz crashed 347/2000 on the pre-rework validator).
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


def _dict(value):
    """value if it is a dict, else {} (every .get on it then refuses)."""
    return value if isinstance(value, dict) else {}


def _list(value):
    """value if it is a list, else [] (iteration then refuses by absence)."""
    return value if isinstance(value, list) else []


def _str(value):
    return value if isinstance(value, str) else ""


def _records(value):
    """DNS record list reduced to well-typed {name,type,value} dicts.

    Malformed entries are dropped, which makes the exact-set checks
    below refuse (missing MX/SPF/DMARC/...) instead of crashing on
    r["name"] of a string/number/null entry.
    """
    out = []
    for r in _list(value):
        if isinstance(r, dict) and isinstance(r.get("name"), str) \
                and isinstance(r.get("type"), str) \
                and isinstance(r.get("value"), str):
            out.append(r)
    return out


def check(reg, dns, policies, toml):
    errors = []

    def need(cond, msg):
        if not cond:
            errors.append(msg)

    reg = _dict(reg)
    dns = _dict(dns)
    policies = _dict(policies)
    toml = _str(toml)

    domains = {}
    for d in _list(reg.get("domains")):
        if isinstance(d, dict) and isinstance(d.get("domain"), str):
            domains[d["domain"]] = d
    need(set(domains) == EXPECTED_DOMAINS,
         f"domain register drift: {sorted(set(domains) ^ EXPECTED_DOMAINS)}")
    need("ik.me" not in domains, "ik.me is not owned and must stay out")

    flags = _dict(reg.get("feature_flags"))
    need(flags.get("MAIL_TRANSPORT") == "infomaniak-smtp",
         "default MAIL_TRANSPORT must preserve today (infomaniak-smtp)")
    need(flags.get("MAIL_ALIAS_PROVIDER") == "disabled",
         "default MAIL_ALIAS_PROVIDER must stay disabled (fail-closed, "
         "aliases pending) until the 6A sidecar cutover")
    need(flags.get("MAIL_EGRESS_MODE") in ("direct", "wireguard-relay"),
         "MAIL_EGRESS_MODE must be direct or wireguard-relay, never a provider")

    pol = _dict(reg.get("policy"))
    dmarc = _dict(pol.get("dmarc"))
    need(dmarc.get("p") == "reject", "DMARC p must be reject")
    need(dmarc.get("sp") == "reject", "DMARC sp must be reject")
    need(dmarc.get("pct") == 100, "DMARC pct must be 100")
    need(dmarc.get("adkim") == "s", "DMARC adkim must be strict")
    need(dmarc.get("aspf") == "s", "DMARC aspf must be strict")
    need(pol.get("spf_qualifier") == "-all", "SPF must end -all, never ~all/?all")
    dkim_algorithms = pol.get("dkim_algorithms")
    need(isinstance(dkim_algorithms, list)
         and set(a for a in dkim_algorithms if isinstance(a, str))
         == {"ed25519", "rsa2048"}
         and len(dkim_algorithms) == 2,
         "DKIM must be dual Ed25519 + RSA-2048")
    need(pol.get("dkim_rotation") == "openbao-dual-selector",
         "DKIM rotation must be OpenBao dual-selector")
    need(pol.get("mta_sts_mode") == "enforce", "MTA-STS final mode must be enforce")
    tlsa = _dict(pol.get("dane_tlsa"))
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
    # MTA-STS max_age: 86400 during enforce soak, >=604800 after it.
    # Both values are pinned so neither stage can silently shorten.
    need(pol.get("mta_sts_max_age") == 86400,
         "MTA-STS max_age during soak must be 86400")
    after_soak = pol.get("mta_sts_max_age_after_soak")
    need(isinstance(after_soak, int) and not isinstance(after_soak, bool)
         and after_soak >= 604800,
         "MTA-STS max_age after soak must be >=604800")

    # BIMI: desired state only, activated after the DMARC-reject soak.
    # The certificate token is deliberately not REPLACE_*: BIMI must
    # never block the mail cutover gate, but an empty/foreign a= or a
    # third-party logo host is refused here.
    bimi = _dict(pol.get("bimi"))
    need(bimi.get("selector") == "default", "BIMI selector must be default")
    need(bimi.get("logo_url") == "https://rout.be/brand/bimi.svg",
         "BIMI logo must be the self-hosted SVG Tiny-PS")
    cert = bimi.get("certificate")
    need(cert == "PENDING_BIMI_CERT_DECISION"
         or (isinstance(cert, str) and cert.startswith("https://")),
         "BIMI certificate must be the pending-decision token or https URL")
    need(bimi.get("required_before_cutover") is False,
         "BIMI must not gate the mail cutover")
    bimi_domains = bimi.get("domains")
    need(isinstance(bimi_domains, list)
         and set(d for d in bimi_domains if isinstance(d, str))
         == {"rout.be", "send.rout.be", "maximilien.brussels",
             "delplanche.com"},
         "BIMI domains must be exactly the sending domains")

    # CAA: intent pinned, publication gated on a CA inventory (an
    # LE-only CAA published while another CA renews a host in the zone
    # would break that renewal).
    caa = _dict(pol.get("caa"))
    need(caa.get("issue") == ["letsencrypt.org"]
         and caa.get("issuewild") == ["letsencrypt.org"],
         "CAA issue/issuewild must allow only the own ACME CA")
    need(caa.get("iodef") == "mailto:postmaster@rout.be",
         "CAA iodef must report to postmaster@rout.be")
    need(caa.get("publish_gate") == "ca-inventory-verified",
         "CAA publication must stay gated on the CA inventory")

    # DNSSEC: DANE TLSA in an unsigned zone is decoration. Every zone
    # must be signed with DS at the registrar; the DS placeholders in
    # dns-desired.json keep --apply-ready refused until proven.
    dnssec = _dict(pol.get("dnssec"))
    need(dnssec.get("required") is True and dnssec.get("ds_at_registrar") is True
         and dnssec.get("ad_bit_required_for_verification") is True,
         "DNSSEC signed zones + DS + AD-bit verification are required")
    need(dnssec.get("algorithm") == "ecdsa-p256-sha256-or-ed25519",
         "DNSSEC algorithm must be ECDSA P-256 or Ed25519")
    dnssec_zones = dnssec.get("zones")
    need(isinstance(dnssec_zones, list)
         and set(z for z in dnssec_zones if isinstance(z, str))
         == EXPECTED_DOMAINS - {"send.rout.be"},
         "DNSSEC zones must be every zone (send.rout.be is in rout.be)")
    dnssec_desired = _dict(dns.get("dnssec"))
    for zone in sorted(EXPECTED_DOMAINS - {"send.rout.be"}):
        entry = _dict(dnssec_desired.get(zone))
        digest = entry.get("ds_digest")
        need(digest == "REPLACE_DNSSEC_DS_DIGEST"
             or (isinstance(digest, str)
                 and re.fullmatch(r"[0-9a-fA-F]{64}", digest) is not None),
             f"{zone}: DNSSEC DS digest placeholder or SHA-256 hex required")

    # Warmup: volume caps per domain/day, automatic pause thresholds,
    # auth stream is never warmup traffic.
    warmup = _dict(pol.get("warmup"))
    need(warmup.get("auth_stream_is_never_warmup_traffic") is True,
         "auth stream must never be warmup traffic")
    need(warmup.get("automatic_pause") is True
         and warmup.get("seed_list_per_major_receiver_required") is True,
         "warmup needs automatic pause and seed lists")
    bounce = warmup.get("bounce_rate_pause_pct")
    complaint = warmup.get("complaint_rate_pause_pct")
    need(isinstance(bounce, (int, float)) and not isinstance(bounce, bool)
         and 0 < bounce <= 2,
         "warmup bounce pause threshold must be <=2%")
    need(isinstance(complaint, (int, float))
         and not isinstance(complaint, bool) and 0 < complaint <= 0.1,
         "warmup complaint pause threshold must be <=0.1%")
    stages = [s for s in _list(warmup.get("stages")) if isinstance(s, dict)]
    caps = [s.get("max_per_domain_per_day") for s in stages]
    need(len(stages) >= 7
         and all(isinstance(c, int) and not isinstance(c, bool) and c > 0
                 for c in caps)
         and caps == sorted(caps) and caps[0] <= 50,
         "warmup stages: >=7 days, monotonic caps, day-1 cap <=50")

    mx_hosts = [h for h in _list(reg.get("mx_hosts")) if isinstance(h, dict)]
    mx_names = [h.get("name") for h in mx_hosts]
    need(mx_names == ["mx1.rout.be", "mx2.rout.be"], "MX hosts must be mx1/mx2.rout.be")
    need(all(h.get("ptr_required") for h in mx_hosts) and len(mx_hosts) == 2,
         "every MX host requires forward-confirmed PTR")

    zones = _dict(dns.get("zones"))
    for dom, d in domains.items():
        aliases = d.get("member_aliases")
        need(isinstance(aliases, str)
             and ("catch-all" not in aliases.lower()
                  or "never catch-all" in aliases.lower()
                  or aliases == "none"),
             f"{dom}: alias policy must forbid catch-all")
        recs = zones.get(dom)
        need(isinstance(recs, list), f"{dom}: missing desired-DNS zone")
        if not isinstance(recs, list):
            continue
        by = {}
        for r in _records(recs):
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
        dmarc_recs = by.get((f"_dmarc.{dom}", "TXT"), [])
        need(len(dmarc_recs) == 1 and "p=reject" in dmarc_recs[0]
             and "sp=reject" in dmarc_recs[0] and "pct=100" in dmarc_recs[0]
             and "adkim=s" in dmarc_recs[0] and "aspf=s" in dmarc_recs[0],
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
        caa_recs = sorted(by.get((dom, "CAA"), []))
        need(caa_recs == ['0 iodef "mailto:postmaster@rout.be"',
                          '0 issue "letsencrypt.org"',
                          '0 issuewild "letsencrypt.org"'],
             f"{dom}: CAA desired records drift: {caa_recs}")
        bimi_recs = by.get((f"default._bimi.{dom}", "TXT"), [])
        if dom in {"rout.be", "send.rout.be", "maximilien.brussels",
                   "delplanche.com"}:
            need(len(bimi_recs) == 1
                 and bimi_recs[0].startswith(
                     "v=BIMI1; l=https://rout.be/brand/bimi.svg; a=")
                 and (bimi_recs[0].endswith("PENDING_BIMI_CERT_DECISION")
                      or "; a=https://" in bimi_recs[0]),
                 f"{dom}: BIMI desired record drift: {bimi_recs}")
        else:
            need(not bimi_recs,
                 f"{dom}: BIMI on a non-sending domain is refused")
        policy = _str(policies.get(dom))
        need("mode: enforce" in policy, f"{dom}: MTA-STS policy must enforce")
        need("mx: mx1.rout.be" in policy and "mx: mx2.rout.be" in policy,
             f"{dom}: MTA-STS policy MX set drift")
        need("max_age: 86400" in policy or "max_age: 604800" in policy,
             f"{dom}: MTA-STS max_age must be 86400 (soak) or 604800 (after)")

    host_recs = _records(dns.get("mx_host_records"))
    for name in mx_names:
        if not isinstance(name, str):
            continue
        tlsa_recs = [r for r in host_recs
                     if r["name"] == f"_25._tcp.{name}" and r["type"] == "TLSA"]
        need(len(tlsa_recs) == 1 and tlsa_recs[0]["value"].startswith("3 1 1 "),
             f"{name}: inbound DANE TLSA 3 1 1 missing")
        need(any(r["type"] == "PTR" and r["value"] == name + "."
                 for r in host_recs),
             f"{name}: PTR desired record missing")
    need(any(r["name"] == "rout.dlp.li" and r["value"] == "0 ."
             for r in _records(dns.get("non_mail_hosts"))),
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
    try:
        blob = json.dumps({"reg": reg, "dns": dns})
    except (TypeError, ValueError):
        return ["REPLACE_UNREADABLE_DESIRED_STATE"]
    return sorted(set(re.findall(r"REPLACE_[A-Z0-9_]+", blob)))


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
