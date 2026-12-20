#!/usr/bin/env python3
"""Post-F0 DNS/WebPKI checker. Read-only (DNS + HTTPS GET + TLS handshake).

Verifies, fail-closed:
  * wildcard gone: a random probe label under the zone is NXDOMAIN/NODATA
  * CAA: issue/issuewild restricted, accounturi pinned, dns-01 only
  * u.<zone> and r.<zone>: 301 to the own edge (never a vendor host)
  * atproto: _atproto TXT did=... and /.well-known/atproto-did 200, equal
  * DNSSEC: DS + DNSKEY present and AD=1 from every configured resolver
  * WebPKI: TLS >= 1.2, chain validates, SAN covers host, >14d validity

Live mode uses DNS-over-HTTPS JSON endpoints (--doh-url, repeatable;
prefer an own validating resolver). --fixture evaluates canned answers
offline, which is what CI runs. Exit 0 pass / 1 fail / 2 incomplete.
"""
import argparse
import json
import secrets
import socket
import ssl
import sys
import urllib.request
from datetime import datetime, timezone

TYPE_IDS = {"A": 1, "AAAA": 28, "TXT": 16, "CAA": 257, "DS": 43, "DNSKEY": 48}
VENDOR_MARKERS = ("vercel", "netlify", "heroku", "github.io")


class Live:
    def __init__(self, doh_urls):
        self.doh_urls = doh_urls

    def dns(self, name, rtype):
        """Return list of DoH JSON answers, one per resolver."""
        out = []
        for base in self.doh_urls:
            url = f"{base}?name={name}&type={rtype}&cd=0"
            req = urllib.request.Request(
                url, headers={"Accept": "application/dns-json"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                out.append(json.load(resp))
        return out

    def http(self, url):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        opener = urllib.request.build_opener(NoRedirect())
        req = urllib.request.Request(url, headers={"User-Agent": "rout-post-f0-verify"})
        try:
            with opener.open(req, timeout=15) as resp:
                return {"status": resp.status,
                        "headers": {k.lower(): v for k, v in resp.headers.items()},
                        "body": resp.read(4096).decode(errors="replace")}
        except urllib.error.HTTPError as exc:
            return {"status": exc.code,
                    "headers": {k.lower(): v for k, v in exc.headers.items()},
                    "body": exc.read(4096).decode(errors="replace")}

    def tls(self, host):
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=15) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                return {"valid": True, "protocol": tls.version(),
                        "not_after": cert.get("notAfter"),
                        "sans": [v for k, v in cert.get("subjectAltName", ())
                                 if k == "DNS"]}


class Fixture:
    def __init__(self, data):
        self.data = data

    def dns(self, name, rtype):
        return [self.data["dns"][f"{name}|{rtype}"]]

    def http(self, url):
        return self.data["http"][url]

    def tls(self, host):
        return self.data["tls"][host]


def answers(resp, rtype):
    return [a["data"] for a in resp.get("Answer", [])
            if a.get("type") == TYPE_IDS[rtype]]


def parse_caa(data):
    """Parse presentation format or RFC 3597 generic \\# hex format."""
    if data.startswith("\\#"):
        raw = bytes.fromhex(data.split(None, 2)[2].replace(" ", ""))
        tag_len = raw[1]
        tag = raw[2:2 + tag_len].decode()
        return tag, raw[2 + tag_len:].decode()
    parts = data.split(None, 2)
    return parts[1], parts[2].strip('"')


def san_covers(sans, host):
    for san in sans:
        if san == host:
            return True
        if san.startswith("*.") and host.endswith(san[1:]) \
                and host.count(".") == san.count("."):
            return True
    return False


def evaluate(src, zone, probe_label, now):
    failures = []

    def check(cond, msg):
        if not cond:
            failures.append(msg)

    # Wildcard gone.
    probe = f"{probe_label}.{zone}"
    for rtype in ("A", "AAAA"):
        for resp in src.dns(probe, rtype):
            check(resp.get("Status") in (0, 3) and not answers(resp, rtype)
                  and not [a for a in resp.get("Answer", [])
                           if a.get("type") == 5],
                  f"wildcard still answers for {probe} {rtype}: {resp.get('Answer')}")

    # Apex resolves + DNSSEC AD on every resolver.
    for resp in src.dns(zone, "A"):
        check(bool(answers(resp, "A")), f"{zone} A missing")
        check(resp.get("AD") is True, f"DNSSEC AD flag not set for {zone} A")
    for rtype in ("DS", "DNSKEY"):
        for resp in src.dns(zone, rtype):
            check(bool(answers(resp, rtype)), f"DNSSEC {rtype} missing for {zone}")

    # CAA: restricted issuer, accounturi pinned, dns-01 only.
    caa = []
    for resp in src.dns(zone, "CAA"):
        caa += [parse_caa(d) for d in answers(resp, "CAA")]
    check(bool(caa), f"CAA records missing for {zone}")
    for tag in ("issue", "issuewild"):
        values = [v for t, v in caa if t == tag]
        check(bool(values), f"CAA {tag} missing for {zone}")
        for value in values:
            check("accounturi=" in value,
                  f"CAA {tag} without accounturi pin: {value}")
            check("validationmethods=dns-01" in value.replace(" ", ""),
                  f"CAA {tag} not pinned to dns-01: {value}")
            check(not value.startswith(";"),
                  f"CAA {tag} forbids issuance but a cert is expected: {value}")

    # u/r: 301 to own edge.
    for sub in ("u", "r"):
        resp = src.http(f"https://{sub}.{zone}/")
        loc = resp.get("headers", {}).get("location", "")
        check(resp.get("status") == 301,
              f"{sub}.{zone} expected 301, got {resp.get('status')}")
        check(loc.startswith(f"https://{zone}/") or loc == f"https://{zone}",
              f"{sub}.{zone} 301 Location is not the own edge: {loc!r}")
        check(not any(m in loc for m in VENDOR_MARKERS),
              f"{sub}.{zone} still points at a vendor host: {loc!r}")

    # atproto identity, DNS and HTTPS must agree.
    txt = []
    for resp in src.dns(f"_atproto.{zone}", "TXT"):
        txt += [d.strip('"') for d in answers(resp, "TXT")]
    dids = [t[4:] for t in txt if t.startswith("did=")]
    check(len(dids) == 1, f"_atproto.{zone} TXT must hold exactly one did=, got {txt}")
    well_known = src.http(f"https://{zone}/.well-known/atproto-did")
    check(well_known.get("status") == 200,
          f"atproto-did well-known expected 200, got {well_known.get('status')}")
    body_did = well_known.get("body", "").strip()
    check(body_did.startswith(("did:plc:", "did:web:")),
          f"atproto-did body is not a DID: {body_did!r:.60}")
    if dids and body_did:
        check(dids[0] == body_did,
              f"atproto DID mismatch DNS {dids[0]} vs HTTPS {body_did}")

    # WebPKI per host.
    for host in (zone, f"www.{zone}", f"u.{zone}", f"r.{zone}"):
        info = src.tls(host)
        check(info.get("valid") is True, f"TLS chain invalid for {host}")
        check(info.get("protocol") in ("TLSv1.2", "TLSv1.3"),
              f"TLS protocol for {host}: {info.get('protocol')}")
        check(san_covers(info.get("sans", []), host),
              f"cert SAN {info.get('sans')} does not cover {host}")
        not_after = info.get("not_after")
        try:
            expiry = datetime.strptime(
                not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            expiry = None
        check(expiry is not None and (expiry - now).days > 14,
              f"cert for {host} expires within 14 days or unparseable: {not_after}")
    return failures


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--zone", default="rout.be")
    ap.add_argument("--fixture", help="offline canned answers (CI mode)")
    ap.add_argument("--doh-url", action="append",
                    default=["https://cloudflare-dns.com/dns-query",
                             "https://dns.google/resolve"],
                    help="validating DoH JSON endpoint, repeatable")
    ap.add_argument("--probe-label",
                    help="wildcard probe label (default: random in live mode)")
    ap.add_argument("--now", help="ISO timestamp override (fixtures)")
    args = ap.parse_args(argv)
    now = (datetime.fromisoformat(args.now) if args.now
           else datetime.now(timezone.utc))
    if args.fixture:
        try:
            src = Fixture(json.load(open(args.fixture, encoding="utf-8")))
        except (OSError, ValueError) as exc:
            print(f"INCOMPLETE: {exc}")
            return 2
        probe = args.probe_label or "post-f0-wildcard-probe"
    else:
        src = Live(args.doh_url)
        probe = args.probe_label or f"post-f0-probe-{secrets.token_hex(6)}"
    try:
        failures = evaluate(src, args.zone, probe, now)
    except (OSError, ValueError, KeyError) as exc:
        print(f"INCOMPLETE: probe failed: {exc}")
        return 2
    for failure in failures:
        print(f"FAIL: {failure}")
    print("RESULT:", "FAIL" if failures else "PASS")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
