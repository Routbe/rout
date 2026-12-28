#!/usr/bin/env python3
"""Deterministic, fail-closed validator for the routmail.eu / routpost.eu
blueprint. Stdlib only, no network, no DNS, no clock dependence except the
security.txt Expires sanity window (fixed bounds, not 'now').

Exit codes: 0 = blueprint internally valid (still NOT live),
1 = validation failure, 3 = --apply-ready BLOCKED (placeholders/gates).
Unknown keys, duplicate JSON keys, extra files' drift, weakened policy
values and any record outside the allowlists all fail closed.
"""
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DOMAINS = ("routmail.eu", "routpost.eu")
ERRORS = []


def err(msg):
    ERRORS.append(msg)


def load_json(path):
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf") or b"\r" in raw or not raw.endswith(b"\n"):
        err(f"{path.name}: must be LF-only, no BOM, trailing newline")
    def no_dupes(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate key {k!r}")
            obj[k] = v
        return obj
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=no_dupes)
    except Exception as e:  # fail closed on any parse problem
        err(f"{path.name}: invalid JSON: {e}")
        return None


def expect(cond, msg):
    if not cond:
        err(msg)


def record_set(records):
    return {(r["name"], r["type"], r["value"], r["ttl"]) for r in records}


def expected_phase1(d):
    dmarc = ("v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; fo=1; "
             "rua=mailto:dmarc@rout.be; ruf=mailto:dmarc@rout.be")
    return {
        (d, "MX", "0 .", 3600),
        (d, "TXT", "v=spf1 -all", 3600),
        (f"_dmarc.{d}", "TXT", dmarc, 3600),
        (f"*._domainkey.{d}", "TXT", "v=DKIM1; p=", 3600),
        (f"*.{d}", "MX", "0 .", 3600),
        (f"*.{d}", "TXT", "v=spf1 -all", 3600),
        (f"www.{d}", "MX", "0 .", 3600),
        (f"www.{d}", "TXT", "v=spf1 -all", 3600),
        (d, "CAA", '0 iodef "https://rout.be/.well-known/security.txt"', 3600),
        (d, "CAA", '0 issue "letsencrypt.org; validationmethods=dns-01; '
                   'accounturi=REPLACE_LE_ACCOUNT_URI"', 3600),
        (d, "CAA", '0 issuemail ";"', 3600),   # RFC 9495: no e-mail certs
        (d, "CAA", '0 issuewild ";"', 3600),
    }


def zone_text(domain, phase, records):
    lines = [f"; {domain} {phase} desired state - DRAFT, NOT LIVE, do not "
             "apply without separate akkoord", f"$ORIGIN {domain}.", "$TTL 3600"]
    for r in sorted(records, key=lambda r: (r["name"], r["type"], r["value"])):
        rel = "@" if r["name"] == domain else r["name"][:-(len(domain) + 1)]
        val = f'"{r["value"]}"' if r["type"] == "TXT" else r["value"]
        lines.append(f"{rel} {r['ttl']} IN {r['type']} {val}")
    return "\n".join(lines) + "\n"


def check_zone_file(domain, phase, records):
    p = ROOT / "zones" / f"{domain}.{phase}.zone"
    if not p.exists():
        err(f"missing zone file {p.name}")
        return
    if p.read_text(encoding="utf-8") != zone_text(domain, phase, records):
        err(f"{p.name}: drift from desired-state records (byte-exact render)")


def check_common_phase2(domain, records, mx_hosts):
    rs = record_set(records)
    vals = {(n, t): v for n, t, v, _ in rs}
    expect(vals.get((domain, "TXT")) == "v=spf1 mx -all",
           f"{domain} phase2 SPF must be exactly 'v=spf1 mx -all'")
    dmarc = vals.get((f"_dmarc.{domain}", "TXT"), "")
    for token in ("p=reject", "sp=reject", "adkim=s", "aspf=s", "fo=1"):
        expect(token in dmarc, f"{domain} DMARC missing {token}")
    expect("p=none" not in dmarc and "pct=" not in dmarc,
           f"{domain} DMARC must not weaken (p=none/pct)")
    expect(vals.get((f"*._domainkey.{domain}", "TXT")) == "v=DKIM1; p=",
           f"{domain} wildcard DKIM must stay empty/revoked")
    expect(vals.get((domain, "CAA")) is not None, f"{domain} CAA missing")
    caa = {v for n, t, v, _ in rs if t == "CAA"}
    expect('0 issuemail ";"' in caa, f"{domain} RFC9495 issuemail deny missing")
    expect('0 issuewild ";"' in caa, f"{domain} issuewild deny missing")
    expect(any(v.startswith('0 issue "letsencrypt.org; validationmethods=dns-01;')
               for v in caa), f"{domain} CAA issue must pin LE + dns-01")
    expect(not any("issue \"" in v and "letsencrypt.org" not in v for v in caa),
           f"{domain} CAA allows a non-LE issuer")
    # dual DKIM, exact selectors/algorithms, placeholder keys only
    for sel, alg in (("ed25519-2027", "ed25519"), ("rsa2048-2027", "rsa")):
        v = vals.get((f"{sel}._domainkey.{domain}", "TXT"), "")
        expect(v.startswith(f"v=DKIM1; k={alg}; p=REPLACE_"),
               f"{domain} DKIM {sel} must be {alg} with placeholder key")
    for host in mx_hosts:
        expect((domain, "MX", f"10 {host}.", 3600) in rs or
               (domain, "MX", f"20 {host}.", 3600) in rs,
               f"{domain} MX {host} missing")
        tlsa = vals.get((f"_25._tcp.{host}", "TLSA"), "")
        expect(tlsa.startswith("3 1 1 REPLACE_"),
               f"{host} DANE TLSA must be 3 1 1 placeholder")
        for typ in ("A", "AAAA"):
            expect(vals.get((host, typ), "").startswith("REPLACE_"),
                   f"{host} {typ} must be a placeholder, never a guessed IP")
    expect(vals.get((f"_smtp._tls.{domain}", "TXT"), "").startswith("v=TLSRPTv1; rua=mailto:"),
           f"{domain} TLSRPT missing")
    expect(vals.get((f"_mta-sts.{domain}", "TXT"), "").startswith("v=STSv1; id=REPLACE_"),
           f"{domain} MTA-STS TXT missing/placeholder")
    bimi = vals.get((f"default._bimi.{domain}", "TXT"), "")
    expect(bimi == f"v=BIMI1; l=https://{domain}/brand/bimi.svg; a=",
           f"{domain} BIMI record drift (a= stays empty until VMC/CMC gate)")
    expect((f"*.{domain}", "MX", "0 .", 3600) in rs,
           f"{domain} wildcard NullMX missing")
    # no record may point at a real IP or carry a real-looking key
    for n, t, v, _ in rs:
        expect(not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", v),
               f"{n} {t} contains a literal IPv4 address")
        expect("BEGIN" not in v and "PRIVATE" not in v,
               f"{n} {t} looks like key material")


def check_bimi_svg():
    p = ROOT / "well-known" / "bimi.svg"
    raw = p.read_bytes()
    expect(len(raw) <= 32 * 1024, "BIMI SVG exceeds 32 KiB")
    text = raw.decode("utf-8")
    for banned in ("<script", "<image", "<a ", "href", "url(", "onclick",
                   "onload", "<animate", "<set", "<foreignObject", "<text",
                   "xlink", "data:", "@import"):
        expect(banned not in text, f"BIMI SVG contains banned {banned!r}")
    try:
        root = ET.fromstring(text)
    except Exception as e:
        err(f"BIMI SVG not well-formed XML: {e}")
        return
    ns = "{http://www.w3.org/2000/svg}"
    expect(root.tag == ns + "svg", "BIMI root must be svg in SVG namespace")
    expect(root.get("version") == "1.2", "BIMI version must be 1.2")
    expect(root.get("baseProfile") == "tiny-ps", "BIMI baseProfile must be tiny-ps")
    expect(root.get("x") is None and root.get("y") is None,
           "BIMI root must not carry x/y")
    expect(root.get("width") == root.get("height") and root.get("width"),
           "BIMI must be square with absolute size")
    titles = root.findall(ns + "title")
    expect(len(titles) == 1 and (titles[0].text or "").strip() == "ROUT",
           "BIMI needs exactly one <title>ROUT</title>")
    expect(len(root) > 0 and root[0].tag == ns + "title",
           "BIMI <title> must be the first child")
    colours = set(re.findall(r'fill="(#[0-9a-fA-F]{6})"', text))
    expect(len(colours) >= 2, "BIMI must render at least two colours")
    allowed = {"svg", "title", "desc", "rect", "circle", "ellipse", "path",
               "polygon", "polyline", "line", "g"}
    for el in root.iter():
        expect(el.tag.replace(ns, "") in allowed,
               f"BIMI element {el.tag} outside Tiny-PS allowlist")
        for attr in el.attrib:
            expect(not attr.startswith("on") and attr != "style",
                   f"BIMI attribute {attr} banned")


def check_jsonld():
    g = load_json(ROOT / "well-known" / "graph.jsonld")
    if g is None:
        return
    expect(g.get("@context") == "https://schema.org", "JSON-LD context drift")
    nodes = g.get("@graph", [])
    names = {n.get("name") for n in nodes}
    expect(names == {"ROUT", "Delplanche", "routmail.eu", "routpost.eu"},
           f"JSON-LD names must be exactly ROUT/Delplanche/domains, got {names}")
    blob = json.dumps(g)
    for banned in ('"Person"', "givenName", "familyName", "birthDate",
                   "email", "telephone", "address"):
        expect(banned not in blob, f"JSON-LD contains private field {banned}")
    types = {n.get("@type") for n in nodes}
    expect(types <= {"Organization", "WebSite"}, f"JSON-LD types {types}")


def check_edge():
    p1 = (ROOT / "edge" / "Caddyfile.phase1").read_text(encoding="utf-8")
    p2 = (ROOT / "edge" / "Caddyfile.phase2").read_text(encoding="utf-8")
    for name, text, vhosts in (("phase1", p1, 2), ("phase2", p2, 3)):
        expect(text.count("output discard") == vhosts,
               f"edge {name}: every vhost access log must be discarded")
        expect(text.count('Referrer-Policy "no-referrer"') == vhosts,
               f"edge {name}: every vhost needs no-referrer")
        expect(text.count('X-Robots-Tag "noindex, nofollow, noarchive"') == vhosts,
               f"edge {name}: every vhost needs X-Robots noindex")
        expect(text.count('Strict-Transport-Security "max-age=63072000; '
                          'includeSubDomains; preload"') == vhosts,
               f"edge {name}: every vhost needs HSTS preload")
        for banned in ("remote_host", "remote_ip", "{client_ip}", "log {\n\t\toutput file"):
            expect(banned not in text, f"edge {name}: IP logging token {banned!r}")
    expect(p1.count("redir https://rout.be/ 308") == 2,
           "phase1: both domains must 308-strip to https://rout.be/")
    expect("{uri}" not in p1 and "{path}" not in p1 and "{query}" not in p1,
           "phase1 redirect must not reflect path/query")
    for host in ("mta-sts.routmail.eu", "mta-sts.routpost.eu", "openpgpkey.routmail.eu"):
        expect(host in p2, f"phase2 protocol host {host} missing from edge")


def check_well_known():
    sec = (ROOT / "well-known" / "security.txt").read_text(encoding="utf-8")
    expect("Contact: https://rout.be/.well-known/security.txt" in sec,
           "security.txt contact drift")
    m = re.search(r"Expires: (\d{4})-(\d{2})-(\d{2})T", sec)
    expect(bool(m) and 2027 <= int(m.group(1)) <= 2028,
           "security.txt Expires must be a fixed 2027/2028 date")
    llms = (ROOT / "well-known" / "llms.txt").read_text(encoding="utf-8")
    expect("https://rout.be/" in llms and "no public content" in llms,
           "llms.txt must point at rout.be and state no public content")
    expect((ROOT / "well-known" / "robots.txt").read_text(encoding="utf-8")
           == "User-agent: *\nDisallow: /\n", "robots.txt must disallow all")
    st = load_json(ROOT / "well-known" / "security-status.json")
    if st is not None:
        expect(st.get("status") == "draft-not-live", "security-status must say draft-not-live")
        expect(set(st.get("domains", {})) == set(DOMAINS), "security-status domains drift")
    for d, mxs in (("routmail.eu", ["mx1", "mx2"]), ("routpost.eu", ["mx1"])):
        pol = (ROOT / "mta-sts" / f"{d}.txt").read_text(encoding="utf-8")
        expect("mode: enforce" in pol and "max_age: 31536000" in pol,
               f"{d} MTA-STS policy must be enforce/31536000")
        for mx in mxs:
            expect(f"mx: {mx}.{d}" in pol, f"{d} MTA-STS missing mx {mx}")


def check_desired(d):
    expect(d.get("schema") == "rout.routmail-routpost/v1", "schema drift")
    expect(d.get("status") == "draft-not-live", "status must stay draft-not-live")
    expect(d.get("domains") == list(DOMAINS), "domains drift")
    expect(set(d) == {"apply_requires", "domains", "edge", "phase1", "phase2",
                      "schema", "status", "validators"},
           f"unknown/missing top-level keys: {sorted(d)}")
    edge = d["edge"]
    expect(edge["ip_logging"] is False and edge["log"] == "discard", "0-IP-log invariant")
    expect(edge["phase1_redirect"] == {"status": 308, "strip": ["path", "query"],
                                       "target": "https://rout.be/"},
           "phase1 308-strip invariant")
    expect(edge["hsts"].endswith("preload"), "HSTS preload invariant")
    expect(edge["referrer_policy"] == "no-referrer", "no-referrer invariant")
    expect("noindex" in edge["x_robots_tag"], "X-Robots noindex invariant")
    dnssec = d["phase1"]["dnssec"]
    expect(dnssec["algorithm"] == 13, "DNSSEC algorithm must be 13 (ECDSAP256SHA256)")
    expect(dnssec["nsec3"] == {"iterations": 0, "opt_out": False, "salt": "-"},
           "NSEC3 must be RFC9276 (0 iterations, empty salt, no opt-out)")
    expect(dnssec["ds_at_registrar"].startswith("BLOCKED"),
           "DS publication stays BLOCKED until registrar proof")
    for dom in DOMAINS:
        recs = d["phase1"]["zones"][dom]
        expect(record_set(recs) == expected_phase1(dom),
               f"{dom} phase1 record set != exact defensive allowlist")
        check_zone_file(dom, "phase1", recs)

    rm = d["phase2"]["routmail"]
    check_common_phase2("routmail.eu", rm["zone"],
                        ["mx1.routmail.eu", "mx2.routmail.eu"])
    check_zone_file("routmail.eu", "phase2", rm["zone"])
    fwd = rm["forwarding"]
    expect(fwd["zero_disk"] is True and fwd["disk_queue"] is False
           and fwd["mode"] == "synchronous-smtp-relay",
           "routmail must be zero-disk synchronous forwarding, no spool queue")
    expect(rm["alias"]["catch_all"] is False and rm["alias"]["exact_only"] is True,
           "aliases exact-only, never catch-all")
    expect(rm["alias"]["reverse_aliases"] is True, "reverse aliases required")
    expect(rm["alias"]["tombstone"]["reuse_ever"] is False,
           "tombstoned alias must never be reused")
    expect(rm["srs"]["domain"] == "srs.routmail.eu", "SRS domain drift")
    expect(rm["arc"]["seal_on_forward"] is True and rm["arc"]["cv_validation"] == "strict",
           "ARC seal + strict cv validation required")
    crlf = rm["crlf_anti_smuggling"]
    expect(crlf["bare_lf"] == "reject" and crlf["bare_cr"] == "reject"
           and crlf["chunking_bdat"] is False,
           "CRLF anti-smuggling: reject bare CR/LF, BDAT off")
    pgp = rm["openpgp"]
    expect("RAM" in pgp["key_material"] and "never disk" in pgp["key_material"],
           "OpenPGP key material RAM-only")
    expect("preserve protected headers" in pgp["header_protection_rfc9788"],
           "RFC9788 header protection must be preserved")
    expect(pgp["wkd_advanced"] is True and pgp["openpgpkey_dns"] is True,
           "WKD advanced + OPENPGPKEY required")
    expect("kr2" in rm["kr2_routing"]["alias_table"]
           and rm["kr2_routing"]["destination_in_logs"] is False
           and rm["kr2_routing"]["destination_in_dns"] is False,
           "KR2-sealed routing, destination never in logs/DNS")
    tls = rm["tls"]
    expect(tls["plaintext_fallback_for_dane_or_mta_sts_destinations"] is False,
           "no plaintext fallback past DANE/MTA-STS")
    expect("TLS1.3" in tls["submission_and_egress"], "submission/egress TLS1.3 only")
    wkd = [r for r in rm["zone"] if r["type"] == "OPENPGPKEY"]
    expect(len(wkd) == 1 and wkd[0]["name"].endswith("._openpgpkey.routmail.eu"),
           "exactly one OPENPGPKEY placeholder record")

    rp = d["phase2"]["routpost"]
    check_common_phase2("routpost.eu", rp["zone"], ["mx1.routpost.eu"])
    check_zone_file("routpost.eu", "phase2", rp["zone"])
    at = rp["anti_tracking"]
    expect(at["cid_inline_images_only"] is True and at["open_pixel"] is False
           and at["click_rewrite"] is False and at["external_images"] is False,
           "routpost: CID-only images, zero tracking")
    expect(rp["breaker"]["complaint_rate_percent_max_exclusive"] == 0.08,
           "complaint breaker must trip at >= 0.08%")
    expect(rp["rfc8058"]["list_unsubscribe_post"] == "List-Unsubscribe=One-Click",
           "RFC8058 one-click header drift")
    expect(rp["gdpr_proof"]["consent"] == "double opt-in"
           and "never raw IP" in rp["gdpr_proof"]["proof_record"],
           "GDPR double-opt-in proof without raw IP")
    expect(rp["tlog"]["append_only"] is True
           and "no recipient addresses" in rp["tlog"]["entries"],
           "tlog append-only, no recipient addresses")
    expect(rp["sandbox"]["send_from_preview"] is False
           and "no network" in rp["sandbox"]["preview_render"],
           "sandbox preview: no network, cannot send")
    al = rp["alignment"]
    expect(al["from_domain"] == al["dkim_d"] == al["return_path_domain"] == "routpost.eu",
           "eTLD+1 strict alignment (From = DKIM d= = Return-Path)")
    expect("issuemail" in d["validators"]["caa_issuemail_rfc9495"],
           "RFC9495 validator note missing")


def placeholders(d):
    found = []
    def walk(x, path):
        if isinstance(x, str) and ("REPLACE_" in x or x.startswith("BLOCKED")):
            found.append(f"{path}: {x[:80]}")
        elif isinstance(x, dict):
            for k, v in x.items():
                walk(v, f"{path}.{k}")
        elif isinstance(x, list):
            for i, v in enumerate(x):
                walk(v, f"{path}[{i}]")
    walk(d, "$")
    return found


def main(argv):
    d = load_json(ROOT / "desired-state.json")
    if d is not None:
        check_desired(d)
    check_bimi_svg()
    check_jsonld()
    check_edge()
    check_well_known()
    if ERRORS:
        for e in ERRORS:
            print(f"FAIL {e}")
        print(f"RESULT FAIL ({len(ERRORS)} errors)")
        return 1
    print("PASS blueprint invariants (phase1 exact allowlist, phase2 routmail/"
          "routpost policy, BIMI Tiny-PS, JSON-LD, edge, well-known)")
    if "--apply-ready" in argv:
        blocked = placeholders(d) if d else ["desired-state unreadable"]
        blocked.append("separate akkoord per phase/domain not recorded in this blueprint")
        blocked.append("HSTS preload submission + BIMI VMC/CMC are external gates")
        for b in blocked:
            print(f"BLOCKED {b}")
        print(f"RESULT BLOCKED ({len(blocked)} apply gates open) - not live, do not apply")
        return 3
    print("RESULT PASS (draft-not-live; use --apply-ready to list apply gates)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
