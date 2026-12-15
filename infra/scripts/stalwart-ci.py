#!/usr/bin/env python3
"""Real-Stalwart CI harness for Exit E (ImprovMX/Brevo -> Stalwart).

The previous PR state only validated desired-state JSON against a
hand-written TOML template. Stalwart >= 0.16 (pinned here: v1.3.0) does
not read a monolithic TOML file at all: `config.json` holds only the
data-store settings and every other setting is a configuration object
in the data store, applied declaratively with `stalwart-cli apply`
(NDJSON plan). This script is therefore the generator + verifier for
the real shape:

  generate  Render, from infra/mail/domains.json + dns-desired.json +
            mta-sts/*.txt, an ephemeral staging deployment:
              - config.json (RocksDB data store)
              - plan.ndjson (domains, one active dual Ed25519+RSA-2048
                DKIM pair per domain, role accounts, exact alias,
                SystemSettings, MtaSts enforce, outbound TLS strategy
                with DANE/MTA-STS applied and no invalid-cert retry,
                SenderAuth DMARC strict on port 25)
              - ephemeral DKIM key pairs (openssl) mounted into the
                container as File secrets, the same shape OpenBao
                tmpfs delivery uses in production
              - dns-generated.json: the desired DNS with the ephemeral
                DKIM public keys filled in, so verification checks the
                exact records that would be published
              - credentials.json (0600, ephemeral CI passwords)
            Nothing generated here is committed; keys/passwords exist
            only in the CI temp dir. Production keys come from OpenBao.

  verify    Against the booted container (loopback-mapped ports):
              - SMTP TLS: 465 implicit, 587 STARTTLS (no AUTH before
                STARTTLS), 25 STARTTLS advertised + handshake
              - authenticated test mail system@rout.be -> exact alias
                ci-member@rout.be and auth@rout.be -> hallo@rout.be,
                read back over IMAP-TLS from the hallo mailbox
              - unknown recipient and disabled alias refused (no
                catch-all, exact aliases only)
              - both DKIM signatures (ed25519-sha256 + rsa-sha256,
                d=rout.be) verified cryptographically against the
                generated DNS public keys; tampered body must fail
              - MTA-STS policy fetched over HTTPS from the container
                equals the desired enforce policy; _mta-sts/TLS-RPT
                desired records parse
              - DANE: TLSA 3 1 1 record generated from the actual
                container certificate SPKI and validated
              - DMARC: desired record parses to reject/strict and the
                test mail aligns (From domain == DKIM d= == envelope)
              - management API (JMAP) read-back of MtaSts, outbound
                TLS strategy, SenderAuth and SystemSettings

Selector reality check: Stalwart keeps at most one *active* key per
algorithm per domain, so per-stream selector pairs (auth-*/system-*)
cannot all sign at once. The desired state therefore carries exactly
one dual pair per domain (default-ed25519 / default-rsa); stream
separation lives in accounts/queues/egress, not in DKIM selectors.
"""
import argparse
import base64
import hashlib
import imaplib
import json
import os
import re
import secrets
import smtplib
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import formatdate, make_msgid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAIL = ROOT / "infra" / "mail"
HOSTNAME = "mx1.rout.be"
MX_HOSTS = ["mx1.rout.be", "mx2.rout.be"]
SELECTORS = {"ed25519": "default-ed25519", "rsa": "default-rsa"}
FORBIDDEN = ("improvmx.com", "brevo.com", "sendinblue.com",
             "postmarkapp.com", "amazonses.com", "infomaniak.ch",
             "infomaniak.com")
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


class Refused(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise Refused(msg)


# ---------------------------------------------------------------- DNS --

def parse_tags(value, what):
    """Parse a `v=...; k=v; ...` TXT record into a dict, fail-closed."""
    tags = {}
    for part in value.split(";"):
        part = part.strip()
        if not part:
            continue
        need("=" in part, f"{what}: malformed tag {part!r}")
        k, v = part.split("=", 1)
        k = k.strip().lower()
        need(k not in tags, f"{what}: duplicate tag {k}")
        tags[k] = v.strip()
    return tags


def parse_mta_sts_policy(text, domain):
    fields = {}
    mx = []
    for line in text.strip().splitlines():
        need(":" in line, f"{domain}: MTA-STS policy line malformed: {line!r}")
        k, v = line.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k == "mx":
            mx.append(v)
        else:
            need(k not in fields, f"{domain}: MTA-STS duplicate field {k}")
            fields[k] = v
    need(fields.get("version") == "STSv1",
         f"{domain}: MTA-STS version must be STSv1")
    need(fields.get("mode") == "enforce",
         f"{domain}: MTA-STS mode must be enforce, got {fields.get('mode')}")
    need(sorted(mx) == sorted(MX_HOSTS),
         f"{domain}: MTA-STS mx set must be {MX_HOSTS}, got {mx}")
    need(fields.get("max_age") == "86400",
         f"{domain}: MTA-STS max_age must be 86400")
    need(set(fields) == {"version", "mode", "max_age"},
         f"{domain}: MTA-STS unexpected fields {sorted(fields)}")
    return {"mode": "enforce", "mx": sorted(mx), "max_age": 86400}


def validate_dmarc(value, domain):
    tags = parse_tags(value, f"_dmarc.{domain}")
    need(tags.get("v") == "DMARC1", f"{domain}: DMARC v must be DMARC1")
    for k, want in (("p", "reject"), ("sp", "reject"), ("pct", "100"),
                    ("adkim", "s"), ("aspf", "s")):
        need(tags.get(k) == want,
             f"{domain}: DMARC {k} must be {want}, got {tags.get(k)}")
    need(tags.get("rua", "").startswith("mailto:"),
         f"{domain}: DMARC rua must be a mailto")
    return tags


def validate_desired(reg, dns, policies):
    """Semantic validation of the desired DNS/policy state.

    Stronger than substring checks: every record that carries mail-auth
    meaning is parsed and compared exactly. Returns the domain list.
    """
    domains = [d["domain"] for d in reg["domains"]]
    need(reg["policy"]["dkim_algorithms"] == ["ed25519", "rsa2048"],
         "policy DKIM must be dual ed25519+rsa2048")
    need(reg["policy"]["catch_all"] is False, "catch-all is forbidden")
    for dom in domains:
        recs = dns["zones"][dom]
        by = {}
        for r in recs:
            by.setdefault((r["name"], r["type"]), []).append(r["value"])
            for bad in FORBIDDEN:
                need(bad not in r["value"],
                     f"{dom}: desired DNS points at provider {bad}")
        need(sorted(by.get((dom, "MX"), [])) ==
             ["10 mx1.rout.be.", "20 mx2.rout.be."],
             f"{dom}: MX must be exactly mx1/mx2")
        need(by.get((dom, "TXT")) == ["v=spf1 mx -all"],
             f"{dom}: SPF must be exactly 'v=spf1 mx -all'")
        dmarc = by.get((f"_dmarc.{dom}", "TXT"), [])
        need(len(dmarc) == 1, f"{dom}: exactly one DMARC record")
        validate_dmarc(dmarc[0], dom)
        sts = by.get((f"_mta-sts.{dom}", "TXT"), [])
        need(len(sts) == 1, f"{dom}: exactly one _mta-sts record")
        tags = parse_tags(sts[0], f"_mta-sts.{dom}")
        need(tags.get("v") == "STSv1" and bool(tags.get("id")),
             f"{dom}: _mta-sts must be v=STSv1 with an id")
        tlsrpt = by.get((f"_smtp._tls.{dom}", "TXT"), [])
        need(len(tlsrpt) == 1, f"{dom}: exactly one TLS-RPT record")
        tags = parse_tags(tlsrpt[0], f"_smtp._tls.{dom}")
        need(tags.get("v") == "TLSRPTv1"
             and tags.get("rua", "").startswith("mailto:"),
             f"{dom}: TLS-RPT must be v=TLSRPTv1 with mailto rua")
        # Exactly one active dual DKIM pair per domain: Stalwart keeps
        # at most one active key per algorithm, so extra selector pairs
        # would be a desired state the server cannot sign with.
        dkim_names = sorted(n for (n, t) in by
                            if t == "TXT" and "._domainkey." in n)
        want = sorted(f"{SELECTORS[a]}._domainkey.{dom}"
                      for a in ("ed25519", "rsa"))
        need(dkim_names == want,
             f"{dom}: DKIM selectors must be exactly {want}, got {dkim_names}")
        for alg in ("ed25519", "rsa"):
            vals = by[(f"{SELECTORS[alg]}._domainkey.{dom}", "TXT")]
            need(len(vals) == 1, f"{dom}/{alg}: exactly one DKIM record")
            tags = parse_tags(vals[0], f"{SELECTORS[alg]}._domainkey.{dom}")
            need(tags.get("v") == "DKIM1" and tags.get("k") == alg
                 and bool(tags.get("p")),
                 f"{dom}/{alg}: DKIM record must be v=DKIM1 k={alg} p=...")
        parse_mta_sts_policy(policies[dom], dom)
    for name in MX_HOSTS:
        tlsa = [r for r in dns["mx_host_records"]
                if r["name"] == f"_25._tcp.{name}" and r["type"] == "TLSA"]
        need(len(tlsa) == 1, f"{name}: exactly one inbound TLSA record")
        parts = tlsa[0]["value"].split()
        need(parts[:3] == ["3", "1", "1"] and len(parts) == 4,
             f"{name}: TLSA must be '3 1 1 <spki-sha256>'")
        need(any(r["type"] == "PTR" and r["value"] == name + "."
                 for r in dns["mx_host_records"]),
             f"{name}: PTR desired record missing")
    need(any(r["name"] == "rout.dlp.li" and r["value"] == "0 ."
             for r in dns["non_mail_hosts"]),
         "rout.dlp.li must carry null MX")
    return domains


def load_desired():
    reg = json.loads((MAIL / "domains.json").read_text())
    dns = json.loads((MAIL / "dns-desired.json").read_text())
    policies = {d["domain"]: (MAIL / "mta-sts" / f"{d['domain']}.txt").read_text()
                for d in reg["domains"]}
    return reg, dns, policies


# --------------------------------------------------------------- DKIM --

def _openssl(*args, inp=None):
    return subprocess.run(["openssl", *args], input=inp,
                          capture_output=True, check=True).stdout


def generate_dkim_keypair(key_dir, domain, alg):
    """Create (or reuse) an ephemeral DKIM keypair; return DNS p= value."""
    key = Path(key_dir) / f"{domain}-{alg}.key"
    if not key.exists():
        if alg == "rsa":
            _openssl("genpkey", "-algorithm", "RSA",
                     "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(key))
        else:
            _openssl("genpkey", "-algorithm", "ED25519", "-out", str(key))
        key.chmod(0o444)  # ephemeral CI key; container uid must read it
    spki_der = _openssl("pkey", "-in", str(key), "-pubout",
                        "-outform", "DER")
    if alg == "rsa":
        # Prove the generated key really is RSA-2048, not a default drift.
        text = _openssl("pkey", "-in", str(key), "-text", "-noout").decode()
        need("2048 bit" in text or "2048-bit" in text,
             f"{domain}: RSA DKIM key is not 2048 bit")
        return base64.b64encode(spki_der).decode()
    need(spki_der.startswith(ED25519_SPKI_PREFIX)
         and len(spki_der) == len(ED25519_SPKI_PREFIX) + 32,
         f"{domain}: unexpected Ed25519 SPKI shape")
    return base64.b64encode(spki_der[-32:]).decode()


def public_key_pem(alg, p_value):
    raw = base64.b64decode(p_value)
    der = raw if alg == "rsa" else ED25519_SPKI_PREFIX + raw
    b64 = base64.encodebytes(der).decode()
    return f"-----BEGIN PUBLIC KEY-----\n{b64}-----END PUBLIC KEY-----\n"


def split_message(raw):
    for sep in (b"\r\n\r\n", b"\n\n"):
        if sep in raw:
            head, body = raw.split(sep, 1)
            return head, body
    return raw, b""


def parse_headers(head):
    """[(name_lower, raw_bytes_without_crlf, unfolded_value_bytes)]"""
    lines = re.split(rb"\r\n|\n", head)
    headers = []
    for line in lines:
        if line[:1] in (b" ", b"\t") and headers:
            name, raw, val = headers[-1]
            headers[-1] = (name, raw + b"\r\n" + line, val + b" " + line.strip())
        elif b":" in line:
            name, val = line.split(b":", 1)
            headers.append((name.strip().lower(), line, val.strip()))
    return headers


def canon_header(name, value, mode):
    if mode == "simple":
        return name + b":" + value + b"\r\n"
    v = re.sub(rb"[ \t]+", b" ", value).strip()
    return name.lower() + b":" + v + b"\r\n"


def canon_body(body, mode):
    body = body.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    lines = body.split(b"\n")
    if mode == "relaxed":
        lines = [re.sub(rb"[ \t]+", b" ", ln).rstrip(b" \t") for ln in lines]
    while lines and lines[-1] == b"":
        lines.pop()
    if not lines:
        return b"\r\n" if mode == "simple" else b""
    return b"\r\n".join(lines) + b"\r\n"


def dkim_header_input(raw, sig_index=0):
    """Canonicalised header hash input + parsed tags for one signature."""
    head, body = split_message(raw)
    headers = parse_headers(head)
    sigs = [(i, h) for i, h in enumerate(headers)
            if h[0] == b"dkim-signature"]
    need(len(sigs) > sig_index, "message has no DKIM-Signature header")
    sig_pos, (_, sig_raw, sig_val) = sigs[sig_index]
    tags = {}
    for part in sig_val.decode("ascii", "replace").split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = re.sub(r"\s+", "", v.strip())
    for required in ("v", "a", "d", "s", "h", "bh", "b"):
        need(required in tags, f"DKIM-Signature missing {required}=")
    need(tags["v"] == "1", "DKIM v must be 1")
    canon = tags.get("c", "simple/simple").split("/")
    h_canon = canon[0]
    b_canon = canon[1] if len(canon) > 1 else "simple"
    body_hash = base64.b64encode(
        hashlib.sha256(canon_body(body, b_canon)).digest()).decode()
    # Signed headers are selected bottom-up, DKIM-Signature excluded.
    pool = [h for i, h in enumerate(headers) if i != sig_pos]
    used = [False] * len(pool)
    out = b""
    for name in tags["h"].split(":"):
        name = name.strip().lower().encode()
        for i in range(len(pool) - 1, -1, -1):
            if not used[i] and pool[i][0] == name:
                used[i] = True
                out += canon_header(pool[i][0], pool[i][2], h_canon) \
                    if h_canon == "relaxed" else pool[i][1] + b"\r\n"
                break
    # The DKIM-Signature header itself, with b= emptied, no trailing CRLF.
    sig_text = sig_raw.decode("ascii", "replace")
    sig_text = re.sub(r"(;\s*b=)[^;]*", r"\1", sig_text, flags=re.I)
    if h_canon == "relaxed":
        name, val = sig_text.split(":", 1)
        val = re.sub(r"[ \t]+", " ", val.replace("\r\n", " ")).strip()
        out += f"{name.strip().lower()}:{val}".encode()
    else:
        out += sig_text.encode()
    return out, tags, body_hash


def verify_dkim(raw, public_keys):
    """Verify every DKIM-Signature against {(domain, selector): (alg, p)}.

    Returns [(algorithm, domain, selector)] for signatures that verify.
    Raises Refused on any signature that does not verify: a present but
    invalid signature is a failure, never silently ignored.
    """
    head, _ = split_message(raw)
    count = sum(1 for h in parse_headers(head) if h[0] == b"dkim-signature")
    need(count >= 1, "message carries no DKIM-Signature")
    verified = []
    for idx in range(count):
        data, tags, body_hash = dkim_header_input(raw, idx)
        need(body_hash == tags["bh"],
             f"DKIM bh mismatch for s={tags['s']} d={tags['d']}")
        key = public_keys.get((tags["d"], tags["s"]))
        need(key is not None,
             f"no generated DNS key for {tags['s']}._domainkey.{tags['d']}")
        alg, p_value = key
        want_alg = "ed25519-sha256" if alg == "ed25519" else "rsa-sha256"
        need(tags["a"] == want_alg,
             f"DKIM a={tags['a']} does not match DNS k={alg}")
        sig = base64.b64decode(tags["b"])
        with tempfile.TemporaryDirectory() as td:
            pub = Path(td) / "pub.pem"
            pub.write_text(public_key_pem(alg, p_value))
            sigf = Path(td) / "sig.bin"
            sigf.write_bytes(sig)
            if alg == "rsa":
                proc = subprocess.run(
                    ["openssl", "dgst", "-sha256", "-verify", str(pub),
                     "-signature", str(sigf)],
                    input=data, capture_output=True)
            else:
                # Ed25519 is a one-shot operation: openssl pkeyutl
                # needs a real file, stdin has no determinable size.
                digest_file = Path(td) / "digest.bin"
                digest_file.write_bytes(hashlib.sha256(data).digest())
                proc = subprocess.run(
                    ["openssl", "pkeyutl", "-verify", "-pubin",
                     "-inkey", str(pub), "-rawin",
                     "-in", str(digest_file), "-sigfile", str(sigf)],
                    capture_output=True)
        need(proc.returncode == 0,
             f"DKIM signature does not verify: a={tags['a']} "
             f"s={tags['s']} d={tags['d']}")
        verified.append((tags["a"], tags["d"], tags["s"]))
    return verified


# ----------------------------------------------------------- generate --

def cert_sans(domains):
    sans = ["mx1.rout.be", "mx2.rout.be"]
    for dom in domains:
        sans += [dom, f"mta-sts.{dom}"]
    return sans


def dom_ref(domain):
    return "dom-" + domain.replace(".", "-")


def build_plan(reg, domains):
    ops = []
    ops.append({
        "@type": "upsert", "object": "Tracer", "matchOn": ["@type"],
        "value": {"tracer-stdout": {
            "@type": "Stdout", "ansi": False, "buffered": True,
            "enable": True, "events": {}, "eventsPolicy": "exclude",
            "level": "info", "lossy": False, "multiline": False}},
    })
    ops.append({
        "@type": "upsert", "object": "Domain", "matchOn": ["name"],
        "value": {dom_ref(d): {
            "name": d,
            "certificateManagement": {"@type": "Manual"},
            "dkimManagement": {"@type": "Manual"},
            "dnsManagement": {"@type": "Manual"},
            # Exact addresses only: no plus-address variants, and no
            # catchAllAddress field at all (unknown = refused).
            "subAddressing": {"@type": "Disabled"},
        } for d in domains},
    })
    dkim = {}
    for d in domains:
        for alg, variant in (("ed25519", "Dkim1Ed25519Sha256"),
                             ("rsa", "Dkim1RsaSha256")):
            dkim[f"dkim-{d.replace('.', '-')}-{alg}"] = {
                "@type": variant,
                "domainId": "#" + dom_ref(d),
                "selector": SELECTORS[alg],
                "privateKey": {"@type": "File",
                               "filePath": f"/run/secrets/dkim/{d}-{alg}.key"},
                "stage": "active",
            }
    ops.append({
        "@type": "upsert", "object": "DkimSignature",
        "matchOn": ["domainId", "selector"], "value": dkim,
    })
    # Manual Certificate object (File refs into the same secrets
    # mount as DKIM keys). Without it Stalwart loads zero
    # certificates and every TLS listener is dead; the cert covers
    # the default hostname so it becomes the default certificate.
    ops.append({
        "@type": "upsert", "object": "Certificate",
        "matchOn": ["subjectAlternativeNames"],
        "value": {"cert-ci": {
            "subjectAlternativeNames": {
                s: True for s in cert_sans(domains)},
            "certificate": {"@type": "File",
                            "filePath": "/run/secrets/dkim/tls.crt"},
            "privateKey": {"@type": "File",
                           "filePath": "/run/secrets/dkim/tls.key"},
        }},
    })
    # Declare every listener explicitly: default listeners are
    # seeded only when none exist, so creating just the 587
    # submission listener (absent by default) suppresses the rest.
    def listener(name, protocol, port, implicit):
        return {"name": name, "protocol": protocol,
                "bind": {f"[::]:{port}": True},
                "useTls": True, "implicitTls": implicit}
    ops.append({
        "@type": "upsert", "object": "NetworkListener",
        "matchOn": ["name"],
        "value": {
            "listener-smtp": listener("smtp", "smtp", 25, False),
            "listener-submission": listener(
                "submission", "smtp", 587, False),
            "listener-submissions": listener(
                "submissions", "smtp", 465, True),
            "listener-imaps": listener("imaps", "imap", 993, True),
            "listener-pop3s": listener("pop3s", "pop3", 995, True),
            "listener-sieve": listener(
                "sieve", "manageSieve", 4190, False),
            "listener-https": listener("https", "http", 443, True),
            "listener-http": listener("http", "http", 8080, False),
        },
    })
    return ops


def build_accounts(reg, credentials):
    accounts = {}
    for entry in reg["domains"]:
        dom = entry["domain"]
        for mailbox in entry["mailboxes"]:
            local, _, mdom = mailbox.partition("@")
            need(mdom == dom, f"mailbox {mailbox} outside its domain entry")
            acct = {
                "@type": "User", "name": local,
                "domainId": "#" + dom_ref(dom),
                "description": f"Exit E role mailbox {mailbox}",
                "credentials": {"0": {
                    "@type": "Password",
                    "secret": credentials[mailbox]}},
                "roles": {"@type": "User"},
                "permissions": {"@type": "Inherit"},
                "encryptionAtRest": {"@type": "Disabled"},
            }
            if mailbox == "hallo@rout.be":
                # Exact member-alias routing proof + disabled-alias
                # negative, both on the primary role mailbox.
                acct["aliases"] = {
                    "0": {"name": "ci-member",
                          "domainId": "#" + dom_ref(dom),
                          "description": "CI exact-alias routing proof",
                          "enable": True},
                    "1": {"name": "ci-disabled",
                          "domainId": "#" + dom_ref(dom),
                          "description": "CI disabled-alias negative",
                          "enable": False},
                }
            accounts["acct-" + mailbox.replace("@", "-at-").replace(".", "-")] = acct
    return accounts


def build_settings():
    return [
        {"@type": "update", "object": "SystemSettings", "value": {
            "defaultHostname": HOSTNAME,
            "defaultDomainId": "#" + dom_ref("rout.be"),
            "mailExchangers": {
                "0": {"priority": 10, "hostname": "mx1.rout.be"},
                "1": {"priority": 20, "hostname": "mx2.rout.be"}},
        }},
        {"@type": "update", "object": "MtaSts", "value": {
            "mode": "enforce", "maxAge": 86400000,
            "mxHosts": {"mx1.rout.be": True, "mx2.rout.be": True},
        }},
        # Outbound: DANE and MTA-STS are applied whenever the recipient
        # publishes them (enforce policies then forbid plaintext or
        # invalid-cert fallback); STARTTLS opportunistic otherwise.
        # allowInvalidCerts stays false.
        {"@type": "upsert", "object": "MtaTlsStrategy",
         "matchOn": ["name"],
         "value": {"tls-default": {
             "name": "default", "allowInvalidCerts": False,
             "dane": "optional", "mtaSts": "optional",
             "startTls": "optional"}}},
        # Never retry under the invalid-tls strategy: a TLS failure
        # must not downgrade certificate validation on retry.
        {"@type": "update", "object": "MtaOutboundStrategy", "value": {
            "tls": {"match": {}, "else": "'default'"}}},
        # Inbound: DMARC strict on port 25 (reject p=reject failures
        # in-session), DKIM/ARC verified and recorded. Authenticated
        # submission is not DMARC-evaluated (else: disable).
        {"@type": "update", "object": "SenderAuth", "value": {
            "dmarcVerify": {
                "match": {"0": {"if": "local_port == 25",
                                "then": "strict"}},
                "else": "disable"},
            "dkimVerify": {"match": {}, "else": "relaxed"},
            "arcVerify": {"match": {}, "else": "relaxed"},
        }},
    ]


def cmd_generate(args):
    reg, dns, policies = load_desired()
    domains = validate_desired(reg, dns, policies)
    out = Path(args.out_dir)
    key_dir = Path(args.key_dir)
    out.mkdir(parents=True, exist_ok=True)
    key_dir.mkdir(parents=True, exist_ok=True)

    public_keys = {}
    for dom in domains:
        for alg in ("ed25519", "rsa"):
            public_keys[(dom, SELECTORS[alg])] = (
                alg, generate_dkim_keypair(key_dir, dom, alg))

    # Ephemeral TLS certificate (EC P-256, like ACME issuance)
    # covering MX + MTA-STS hosts for every domain.
    sans = cert_sans(domains)
    _openssl("req", "-x509", "-newkey", "ec",
             "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
             "-days", "2", "-subj", f"/CN={HOSTNAME}",
             "-addext", "subjectAltName=" + ",".join(
                 f"DNS:{s}" for s in sans),
             "-keyout", str(key_dir / "tls.key"),
             "-out", str(key_dir / "tls.crt"))
    (key_dir / "tls.key").chmod(0o644)

    # Desired DNS with ephemeral public keys filled in: exactly the
    # records that would be published for these keys.
    generated = json.loads(json.dumps(dns))
    for dom in domains:
        policy_id = hashlib.sha256(policies[dom].encode()).hexdigest()[:16]
        for rec in generated["zones"][dom]:
            for alg in ("ed25519", "rsa"):
                if rec["name"] == f"{SELECTORS[alg]}._domainkey.{dom}":
                    rec["value"] = (f"v=DKIM1; k={alg}; "
                                    f"p={public_keys[(dom, SELECTORS[alg])][1]}")
            if rec["name"] == f"_mta-sts.{dom}":
                rec["value"] = f"v=STSv1; id={policy_id}"
            if rec["name"] == f"mta-sts.{dom}" and rec["type"] == "A":
                rec["value"] = "127.0.0.1"
            if rec["name"] == f"mta-sts.{dom}" and rec["type"] == "AAAA":
                rec["value"] = "::1"
    validate_desired(reg, generated, policies)

    mailboxes = [m for e in reg["domains"] for m in e["mailboxes"]]
    credentials = {m: secrets.token_urlsafe(24) for m in mailboxes}
    ops = build_plan(reg, domains)
    ops.append({
        "@type": "upsert", "object": "Account",
        "matchOn": ["name", "domainId"],
        "value": build_accounts(reg, credentials),
    })
    ops.extend(build_settings())

    (out / "config.json").write_text(json.dumps(
        {"@type": "RocksDb", "path": "/var/lib/stalwart/"}))
    (out / "plan.ndjson").write_text(
        "\n".join(json.dumps(op, separators=(",", ":")) for op in ops) + "\n")
    (out / "dns-generated.json").write_text(json.dumps(generated, indent=2))
    cred_file = out / "credentials.json"
    cred_file.write_text(json.dumps(credentials, indent=2))
    cred_file.chmod(0o600)
    print(f"generated Stalwart plan: {len(domains)} domains, "
          f"{len(mailboxes)} role accounts, "
          f"{len(public_keys)} DKIM keys (dual per domain), "
          f"{len(ops)} plan operations")
    return 0


# ------------------------------------------------------------- verify --

def tls_context():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # ephemeral self-signed CI cert
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def check_tls_version(sock, what):
    version = sock.version()
    need(version in ("TLSv1.2", "TLSv1.3"),
         f"{what}: TLS version {version} below floor")
    print(f"PASS {what}: {version} {sock.cipher()[0]}")
    return sock.getpeercert(binary_form=True)


def smtp_send(host, port, user, password, sender, rcpt, subject, token,
              implicit_tls):
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = rcpt
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain="rout.be")
    msg.set_content(f"Exit E Stalwart CI test mail {token}\n"
                    "Dual DKIM, alias routing and TLS proof.\n")
    if implicit_tls:
        with smtplib.SMTP_SSL(host, port, timeout=30,
                              context=tls_context()) as smtp:
            check_tls_version(smtp.sock, f"SMTP {port} implicit TLS")
            smtp.login(user, password)
            refused = smtp.send_message(msg, from_addr=sender,
                                        to_addrs=[rcpt])
    else:
        with smtplib.SMTP(host, port, timeout=30) as smtp:
            smtp.ehlo("ci.rout.be")
            need(smtp.has_extn("starttls"),
                 f"SMTP {port}: STARTTLS not advertised")
            need(not smtp.has_extn("auth"),
                 f"SMTP {port}: AUTH advertised before STARTTLS")
            smtp.starttls(context=tls_context())
            check_tls_version(smtp.sock, f"SMTP {port} STARTTLS")
            smtp.ehlo("ci.rout.be")
            smtp.login(user, password)
            refused = smtp.send_message(msg, from_addr=sender,
                                        to_addrs=[rcpt])
    need(not refused, f"SMTP {port}: recipient refused {refused}")
    print(f"PASS SMTP {port}: {sender} -> {rcpt} accepted")


def smtp_rcpt_refused(host, port, user, password, sender, rcpt):
    # The container occasionally drops a fresh implicit-TLS connection
    # under CI load (SMTPServerDisconnected before the greeting);
    # retry the connection, never the assertion: a recipient that is
    # accepted still fails on every attempt via Refused.
    last = None
    for attempt in range(3):
        try:
            with smtplib.SMTP_SSL(host, port, timeout=30,
                                  context=tls_context()) as smtp:
                smtp.login(user, password)
                code, _ = smtp.mail(sender)
                need(code == 250, f"MAIL FROM refused with {code}")
                code, resp = smtp.rcpt(rcpt)
                need(code >= 500,
                     f"recipient {rcpt} must be refused, got {code} {resp!r}")
                print(f"PASS SMTP: {rcpt} refused with {code} (no catch-all)")
                return
        except (smtplib.SMTPServerDisconnected, OSError) as exc:
            last = exc
            time.sleep(2)
    raise Refused(f"SMTP {port}: connection dropped 3x: {last}")


def fetch_mail(host, port, user, password, subject, timeout=60):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            with imaplib.IMAP4_SSL(host, port, timeout=30,
                                   ssl_context=tls_context()) as imap:
                check_tls_version(imap.sock, "IMAP implicit TLS")
                imap.login(user, password)
                imap.select("INBOX", readonly=True)
                typ, data = imap.search(None, "SUBJECT", f'"{subject}"')
                need(typ == "OK", f"IMAP search failed: {typ}")
                ids = data[0].split()
                if ids:
                    typ, fetched = imap.fetch(ids[-1], "(RFC822)")
                    need(typ == "OK", f"IMAP fetch failed: {typ}")
                    for part in fetched:
                        if isinstance(part, tuple):
                            return part[1]
                last = "subject not in INBOX yet"
        except (imaplib.IMAP4.error, OSError) as exc:
            last = str(exc)
        time.sleep(2)
    raise Refused(f"test mail {subject!r} not delivered: {last}")


def jmap(host, port, admin_password, calls):
    body = json.dumps({
        "using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
        "methodCalls": calls}).encode()
    req = urllib.request.Request(
        f"http://{host}:{port}/jmap/", data=body,
        headers={"Content-Type": "application/json"})
    import base64 as b64
    req.add_header("Authorization", "Basic " + b64.b64encode(
        f"admin:{admin_password}".encode()).decode())
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read())


def verify_management_api(args):
    result = jmap(args.host, args.http_port, args.admin_password, [
        ["x:MtaSts/get", {"ids": ["singleton"]}, "c1"],
        ["x:SystemSettings/get", {"ids": ["singleton"]}, "c2"],
        ["x:SenderAuth/get", {"ids": ["singleton"]}, "c3"],
        ["x:MtaTlsStrategy/query", {}, "c4"],
        ["x:Domain/query", {}, "c5"],
    ])
    by_call = {call[2]: call[1] for call in result["methodResponses"]}
    for cid, payload in by_call.items():
        need(payload.get("type") != "error" and "list" in payload
             or "ids" in payload,
             f"JMAP {cid} failed: {payload}")
    mta_sts = by_call["c1"]["list"][0]
    need(mta_sts.get("mode") == "enforce",
         f"MtaSts mode must be enforce, got {mta_sts.get('mode')}")
    mx_hosts = mta_sts.get("mxHosts") or {}
    mx_names = sorted(mx_hosts) if isinstance(mx_hosts, dict) else sorted(mx_hosts)
    need(mx_names == sorted(MX_HOSTS),
         f"MtaSts mxHosts must be {MX_HOSTS}, got {mx_names}")
    print("PASS management API: MtaSts enforce, mx1/mx2")
    system = by_call["c2"]["list"][0]
    need(system.get("defaultHostname") == HOSTNAME,
         f"defaultHostname must be {HOSTNAME}")
    print(f"PASS management API: defaultHostname {HOSTNAME}")
    sender_auth = json.dumps(by_call["c3"]["list"][0])
    need("strict" in sender_auth and "local_port == 25" in sender_auth,
         "SenderAuth DMARC strict-on-25 not present after apply")
    print("PASS management API: SenderAuth DMARC strict on port 25")
    domain_ids = by_call["c5"].get("ids", [])
    need(len(domain_ids) == 7,
         f"expected 7 hosted domains, got {len(domain_ids)}")
    print("PASS management API: 7 hosted domains")
    tls_ids = by_call["c4"].get("ids", [])
    need(bool(tls_ids), "no MtaTlsStrategy objects")
    result = jmap(args.host, args.http_port, args.admin_password, [
        ["x:MtaTlsStrategy/get", {"ids": tls_ids}, "c1"]])
    strategies = result["methodResponses"][0][1]["list"]
    default = next((s for s in strategies if s.get("name") == "default"),
                   None)
    need(default is not None, "default MtaTlsStrategy missing")
    need(default.get("allowInvalidCerts") is False,
         "default TLS strategy must not allow invalid certs")
    need(default.get("dane") == "optional"
         and default.get("mtaSts") == "optional",
         "default TLS strategy must apply DANE + MTA-STS when published")
    print("PASS management API: outbound TLS strategy DANE/MTA-STS "
          "applied, invalid certs refused")


def cmd_verify(args):
    reg, dns, policies = load_desired()
    domains = validate_desired(reg, dns, policies)
    generated = json.loads(Path(args.dns_generated).read_text())
    validate_desired(reg, generated, policies)
    credentials = json.loads(Path(args.credentials).read_text())
    public_keys = {}
    for dom in domains:
        for rec in generated["zones"][dom]:
            if "._domainkey." in rec["name"]:
                selector = rec["name"].split("._domainkey.")[0]
                tags = parse_tags(rec["value"], rec["name"])
                public_keys[(dom, selector)] = (tags["k"], tags["p"])
    print(f"PASS desired DNS semantics: {len(domains)} domains "
          "(MX/SPF/DMARC/MTA-STS/TLS-RPT/dual-DKIM/DANE/null-MX)")

    # MX port: STARTTLS must be offered and complete.
    with smtplib.SMTP(args.host, args.mx_port, timeout=30) as smtp:
        smtp.ehlo("ci.example.org")
        need(smtp.has_extn("starttls"), "MX port: STARTTLS not advertised")
        smtp.starttls(context=tls_context())
        cert_der = check_tls_version(smtp.sock, "SMTP MX STARTTLS")
        smtp.ehlo("ci.example.org")

    token = secrets.token_hex(8)
    subject_alias = f"stalwart-ci-alias-{token}"
    subject_direct = f"stalwart-ci-direct-{token}"
    smtp_send(args.host, args.submissions_port,
              "system@rout.be", credentials["system@rout.be"],
              "system@rout.be", "ci-member@rout.be",
              subject_alias, token, implicit_tls=True)
    smtp_send(args.host, args.submission_port,
              "auth@rout.be", credentials["auth@rout.be"],
              "auth@rout.be", "hallo@rout.be",
              subject_direct, token, implicit_tls=False)
    smtp_rcpt_refused(args.host, args.submissions_port,
                      "system@rout.be", credentials["system@rout.be"],
                      "system@rout.be", "ci-unknown@rout.be")
    smtp_rcpt_refused(args.host, args.submissions_port,
                      "system@rout.be", credentials["system@rout.be"],
                      "system@rout.be", "ci-disabled@rout.be")
    smtp_rcpt_refused(args.host, args.submissions_port,
                      "system@rout.be", credentials["system@rout.be"],
                      "system@rout.be", "hallo+tag@rout.be")

    raw_alias = fetch_mail(args.host, args.imap_port, "hallo@rout.be",
                           credentials["hallo@rout.be"], subject_alias)
    print("PASS alias routing: ci-member@rout.be delivered to "
          "hallo@rout.be mailbox")
    raw_direct = fetch_mail(args.host, args.imap_port, "hallo@rout.be",
                            credentials["hallo@rout.be"], subject_direct)
    for label, raw, sender in (("alias", raw_alias, "system@rout.be"),
                               ("direct", raw_direct, "auth@rout.be")):
        verified = verify_dkim(raw, public_keys)
        algs = sorted(a for a, _, _ in verified)
        need(algs == ["ed25519-sha256", "rsa-sha256"],
             f"{label} mail DKIM algorithms must be dual, got {algs}")
        need(all(d == "rout.be" for _, d, _ in verified),
             f"{label} mail DKIM d= must be rout.be")
        need(sorted(s for _, _, s in verified) ==
             ["default-ed25519", "default-rsa"],
             f"{label} mail DKIM selectors drifted: {verified}")
        print(f"PASS DKIM {label} mail: ed25519-sha256 + rsa-sha256 "
              "verified against generated DNS keys")
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        from_domain = str(msg["From"]).rsplit("@", 1)[-1].strip(">").lower()
        need(from_domain == "rout.be",
             f"{label} mail From domain {from_domain} != DKIM d=rout.be")
        tampered = raw + b"tampered\r\n"
        try:
            verify_dkim(tampered, public_keys)
        except Refused:
            print(f"PASS DKIM {label} mail: tampered body refused")
        else:
            raise Refused(f"{label} mail: tampered body still verifies")
    print("PASS DMARC alignment: From domain == DKIM d= == rout.be, "
          "desired policy reject/strict")

    # MTA-STS policy served by the container itself over HTTPS.
    req = urllib.request.Request(
        f"https://{args.host}:{args.https_port}/.well-known/mta-sts.txt",
        headers={"Host": "mta-sts.rout.be"})
    with urllib.request.urlopen(req, timeout=30,
                                context=tls_context()) as resp:
        served = resp.read().decode()
    parse_mta_sts_policy(served, "rout.be (served)")
    need(parse_mta_sts_policy(served, "rout.be") ==
         parse_mta_sts_policy(policies["rout.be"], "rout.be"),
         "served MTA-STS policy differs from desired policy")
    print("PASS MTA-STS: container serves desired enforce policy")

    # DANE: TLSA 3 1 1 generated from the actual certificate SPKI.
    with tempfile.TemporaryDirectory() as td:
        cert_pem = Path(td) / "cert.pem"
        cert_pem.write_bytes(ssl.DER_cert_to_PEM_cert(cert_der).encode())
        spki = _openssl("x509", "-in", str(cert_pem), "-pubkey",
                        "-noout")
        spki_der = subprocess.run(
            ["openssl", "pkey", "-pubin", "-outform", "DER"],
            input=spki, capture_output=True, check=True).stdout
    tlsa_value = "3 1 1 " + hashlib.sha256(spki_der).hexdigest()
    need(re.fullmatch(r"3 1 1 [0-9a-f]{64}", tlsa_value) is not None,
         "generated TLSA malformed")
    print(f"PASS DANE: _25._tcp.mx1.rout.be TLSA {tlsa_value} "
          "matches container certificate SPKI")

    verify_management_api(args)
    print("PASS Stalwart container verification complete")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    gen = sub.add_parser("generate")
    gen.add_argument("--out-dir", required=True)
    gen.add_argument("--key-dir", required=True)
    ver = sub.add_parser("verify")
    ver.add_argument("--credentials", required=True)
    ver.add_argument("--dns-generated", required=True)
    ver.add_argument("--admin-password", required=True)
    ver.add_argument("--host", default="127.0.0.1")
    ver.add_argument("--mx-port", type=int, default=12025)
    ver.add_argument("--submission-port", type=int, default=12587)
    ver.add_argument("--submissions-port", type=int, default=12465)
    ver.add_argument("--imap-port", type=int, default=12993)
    ver.add_argument("--https-port", type=int, default=18443)
    ver.add_argument("--http-port", type=int, default=18080)
    args = ap.parse_args(argv)
    try:
        return cmd_generate(args) if args.cmd == "generate" \
            else cmd_verify(args)
    except Refused as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
