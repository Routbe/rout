#!/usr/bin/env python3
"""ROUT / Delplanche — WP5 validators (own parsers; named-checkzone/nft kernel
unavailable in this environment, recorded as BLOCKED in REPORT.md).

Every validator returns a list of error strings; empty == PASS.
Negative mutations in tests/run_all.py prove each validator can FAIL.
"""
import ipaddress
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None


def load_yaml(path):
    if yaml is None:
        raise RuntimeError("PyYAML unavailable")
    return yaml.safe_load(Path(path).read_text())


# ---------------------------------------------------------------- DNS ----
DOC_V4 = ipaddress.ip_network("192.0.2.0/24")
DOC_V6 = ipaddress.ip_network("2001:db8::/32")
RECORD_TYPES = {"SOA", "NS", "A", "AAAA", "CNAME", "MX", "TXT", "CAA", "TLSA",
                "SRV", "PTR", "DS", "DNSKEY", "HTTPS", "SVCB"}


def parse_zone(text):
    """Parse a zone file into (origin, ttl, records, errors).
    records: list of dicts {name, type, rdata, raw} with name fully qualified."""
    errors, records = [], []
    origin, ttl = None, None
    # join parenthesised continuations (SOA)
    joined, buf, depth = [], "", 0
    for raw in text.splitlines():
        line = raw
        # strip comment outside quotes
        out, inq = "", False
        for ch in line:
            if ch == '"':
                inq = not inq
            if ch == ";" and not inq:
                break
            out += ch
        line = out.strip()
        if not line:
            continue
        buf = (buf + " " + line).strip() if buf else line
        depth += line.count("(") - line.count(")")
        if depth <= 0:
            joined.append(buf.replace("(", " ").replace(")", " "))
            buf, depth = "", 0
    if buf:
        errors.append("unbalanced parentheses in zone")
    last_name = None
    for line in joined:
        if line.startswith("$ORIGIN"):
            origin = line.split()[1].rstrip(".")
            continue
        if line.startswith("$TTL"):
            try:
                ttl = int(line.split()[1])
            except Exception:
                errors.append(f"bad $TTL: {line}")
            continue
        if line.startswith("$"):
            errors.append(f"unsupported directive: {line}")
            continue
        tokens = re.findall(r'"[^"]*"|\S+', line)
        # forms: name [ttl] IN TYPE rdata | [ttl] IN TYPE rdata (blank name)
        idx = 0
        name = None
        # "mx IN A ..." — a label that collides with a type name is still a
        # label when followed by the class. Only a leading type/class/ttl
        # with no name field means "same name as previous record".
        if tokens and len(tokens) > 1 and tokens[1].upper() == "IN":
            name = tokens[0]
            idx = 1
        elif tokens and tokens[0].upper() not in RECORD_TYPES and tokens[0].upper() != "IN" \
                and not tokens[0].isdigit():
            name = tokens[0]
            idx = 1
        rec_ttl = None
        if idx < len(tokens) and tokens[idx].isdigit():
            rec_ttl = int(tokens[idx]); idx += 1
        if idx < len(tokens) and tokens[idx].upper() == "IN":
            idx += 1
        if idx >= len(tokens) or tokens[idx].upper() not in RECORD_TYPES:
            errors.append(f"unparseable record: {line}")
            continue
        rtype = tokens[idx].upper(); idx += 1
        rdata = " ".join(tokens[idx:])
        if name is None:
            name = last_name
        else:
            last_name = name
        if name is None or origin is None:
            errors.append(f"record before $ORIGIN/name: {line}")
            continue
        fqdn = origin if name == "@" else (name.rstrip(".") if name.endswith(".")
                                           else f"{name}.{origin}")
        records.append({"name": fqdn, "type": rtype, "rdata": rdata,
                        "ttl": rec_ttl, "raw": line})
    return origin, ttl, records, errors


def _txt(records, name):
    return [r["rdata"].strip('"') for r in records
            if r["type"] == "TXT" and r["name"] == name]


def validate_zone(text, origin_expected, profile, required_hosts=(),
                  send_subdomain=False):
    errors = []
    origin, ttl, records, perr = parse_zone(text)
    errors += perr
    if origin != origin_expected:
        errors.append(f"origin {origin!r} != {origin_expected!r}")
        return errors
    if ttl is None or not (60 <= ttl <= 86400):
        errors.append(f"$TTL {ttl} outside 60..86400")
    soa = [r for r in records if r["type"] == "SOA"]
    if len(soa) != 1:
        errors.append(f"exactly one SOA required, found {len(soa)}")
    ns = [r for r in records if r["type"] == "NS" and r["name"] == origin]
    if len(ns) < 2:
        errors.append(f"at least two NS required, found {len(ns)}")
    # CAA pinned
    caa = [r["rdata"] for r in records if r["type"] == "CAA" and r["name"] == origin]
    if not any('issue "letsencrypt.org"' in c for c in caa):
        errors.append("CAA issue pin (letsencrypt.org) missing")
    if not any('issuewild ";"' in c for c in caa):
        errors.append('CAA issuewild ";" (deny wildcard issuance) missing')
    if not any("iodef" in c for c in caa):
        errors.append("CAA iodef missing")
    # SPF exactly one, -all, never +all/~all/?all
    for name in {origin} | ({f"send.{origin}"} if send_subdomain else set()):
        spf = [t for t in _txt(records, name) if t.startswith("v=spf1")]
        if len(spf) != 1:
            errors.append(f"{name}: exactly one SPF required, found {len(spf)}")
        elif not spf[0].rstrip().endswith("-all"):
            errors.append(f"{name}: SPF must end -all: {spf[0]}")
        elif re.search(r"[+~?]all\b", spf[0]):
            errors.append(f"{name}: SPF soft/neutral/plus all forbidden: {spf[0]}")
        if profile == "defensive" and name == origin and spf != ["v=spf1 -all"]:
            errors.append(f"{origin}: defensive SPF must be exactly 'v=spf1 -all'")
    # DMARC reject strict
    for name in {f"_dmarc.{origin}"} | ({f"_dmarc.send.{origin}"} if send_subdomain else set()):
        dm = [t for t in _txt(records, name) if t.startswith("v=DMARC1")]
        if len(dm) != 1:
            errors.append(f"{name}: exactly one DMARC required, found {len(dm)}")
            continue
        for needle in ("p=reject", "sp=reject", "adkim=s", "aspf=s", "pct=100"):
            if needle not in dm[0]:
                errors.append(f"{name}: DMARC missing {needle}: {dm[0]}")
        if re.search(r"\bp=(none|quarantine)\b", dm[0]):
            errors.append(f"{name}: DMARC weaker than reject forbidden")
    # wildcard address records forbidden (wildcard DKIM TXT is the one exception)
    for r in records:
        if r["name"].startswith("*.") and r["type"] in ("A", "AAAA", "CNAME", "MX"):
            errors.append(f"wildcard {r['type']} forbidden: {r['raw']}")
    # addresses: blueprint documentation ranges only
    for r in records:
        if r["type"] == "A":
            try:
                ip = ipaddress.ip_address(r["rdata"].strip())
            except ValueError:
                errors.append(f"bad A rdata: {r['raw']}"); continue
            if ip not in DOC_V4:
                errors.append(f"A {r['name']}={ip} not in documentation range (blueprint)")
        if r["type"] == "AAAA":
            try:
                ip = ipaddress.ip_address(r["rdata"].strip())
            except ValueError:
                errors.append(f"bad AAAA rdata: {r['raw']}"); continue
            if ip not in DOC_V6:
                errors.append(f"AAAA {r['name']}={ip} not in documentation range (blueprint)")
    # MX rules + target never CNAME
    cname_names = {r["name"] for r in records if r["type"] == "CNAME"}
    mx = [r for r in records if r["type"] == "MX" and r["name"] == origin]
    if profile == "defensive":
        if [r["rdata"] for r in mx] != ["0 ."]:
            errors.append(f"{origin}: defensive profile requires Null MX '0 .', found {[r['rdata'] for r in mx]}")
        wk = _txt(records, f"*._domainkey.{origin}")
        if wk != ["v=DKIM1; p="]:
            errors.append(f"{origin}: defensive empty wildcard DKIM required, found {wk}")
    if profile == "active":
        if not mx or any(r["rdata"] == "0 ." for r in mx):
            errors.append(f"{origin}: active profile requires real MX")
        # dual DKIM, no test mode
        for sel, key in (("s1", "ed25519"), ("s2", "rsa")):
            dk = _txt(records, f"{sel}._domainkey.{origin}")
            if len(dk) != 1 or f"k={key}" not in dk[0] or "p=REPLACE_AT_APPLY_GATE" not in dk[0]:
                errors.append(f"{origin}: DKIM {sel} ({key}, apply-gate key) missing/invalid: {dk}")
            elif "t=y" in dk[0]:
                errors.append(f"{origin}: DKIM {sel} test mode t=y forbidden")
        if not any(r["type"] == "TLSA" and r["rdata"].startswith("3 1 1 ")
                   for r in records):
            errors.append(f"{origin}: DANE TLSA 3 1 1 missing")
        if not _txt(records, f"_mta-sts.{origin}"):
            errors.append(f"{origin}: MTA-STS TXT missing")
        if not _txt(records, f"_smtp._tls.{origin}"):
            errors.append(f"{origin}: TLS-RPT TXT missing")
    for r in records:
        if r["type"] == "MX":
            parts = r["rdata"].split()
            if len(parts) == 2 and parts[1] != ".":
                target = parts[1].rstrip(".")
                if target in cname_names:
                    errors.append(f"MX target {target} is a CNAME (forbidden)")
    for host in required_hosts:
        if not any(r["name"] == f"{host}.{origin}" and r["type"] in ("A", "AAAA")
                   for r in records):
            errors.append(f"required host {host}.{origin} has no address record")
    if send_subdomain:
        for sel in ("s1", "s2"):
            if not _txt(records, f"{sel}._domainkey.send.{origin}"):
                errors.append(f"send.{origin}: DKIM {sel} missing (dual-DKIM)")
        if not any(r["type"] == "TLSA" and r["name"] == f"_25._tcp.mx.send.{origin}"
                   for r in records):
            errors.append(f"send.{origin}: DANE TLSA for mx.send missing")
    return errors


# ---------------------------------------------------------------- IaC ----
EXPECTED_PROJECTS = ["rout-staging", "rout-prod-edge", "rout-prod-core",
                     "rout-prod-admin", "rout-prod-mail", "rout-prod-post",
                     "rout-prod-connectors", "rout-worm-vault"]


def validate_inventory(inv):
    errors = []
    names = [p["name"] for p in inv["projects"]]
    if names != EXPECTED_PROJECTS:
        errors.append(f"project list {names} != expected 8 in order")
    ceiling = inv.get("node_ram_ceiling_mib", 8192)
    for p in inv["projects"]:
        if p["name"] == "rout-staging":
            if p.get("managed") is not False or p.get("mode") != "read-only-reference":
                errors.append("rout-staging must be unmanaged read-only reference")
            if p.get("existing_ref") != "PCP-7C2W7G3":
                errors.append("rout-staging existing_ref mismatch")
            if p.get("nodes") or p.get("app_credentials"):
                errors.append("rout-staging must declare no nodes/credentials here")
            continue
        if not p.get("nodes"):
            errors.append(f"{p['name']}: no nodes")
        for n in p.get("nodes", []):
            if n["ram_mib"] > ceiling:
                errors.append(f"{p['name']}/{n['name']}: RAM {n['ram_mib']} > {ceiling}")
        for rule in p.get("ingress", []):
            if 22 in rule.get("ports", []):
                errors.append(f"{p['name']}: SSH ingress forbidden")
            if rule.get("from") in ("0.0.0.0/0", "::/0") and \
                    p["name"] not in ("rout-prod-edge", "rout-prod-mail"):
                errors.append(f"{p['name']}: public ingress only for edge/mail")
        creds = p.get("app_credentials", [])
        if len(creds) != 1:
            errors.append(f"{p['name']}: exactly one app credential expected")
    cidrs = [n["cidr_v4"] for p in inv["projects"] for n in p.get("networks", [])]
    nets = [ipaddress.ip_network(c) for c in cidrs]
    for i, a in enumerate(nets):
        for b in nets[i + 1:]:
            if a.overlaps(b):
                errors.append(f"network CIDRs overlap: {a} {b}")
    return errors


def validate_tf_texts(texts):
    """texts: {relpath: content}. Structural checks over the blueprint."""
    errors = []
    # strip comments: prose mentioning a forbidden construct is not a declaration
    code = {p: re.sub(r"#.*", "", t) for p, t in texts.items()}
    joined = "\n".join(code.values())
    if 'resource "openstack_compute_instance_v2"' not in joined:
        errors.append("compute resource missing")
    if "key_pair" in joined:
        errors.append("key_pair declared: zero-SSH violated")
    if "prevent_destroy = true" not in joined:
        errors.append("prevent_destroy missing on nodes")
    if "port_security_enabled = true" not in joined:
        errors.append("Neutron port security must stay enabled")
    if "delete_default_rules = true" not in joined:
        errors.append("SG default rules must be deleted (default deny)")
    # staging never a module/resource target
    for path, text in texts.items():
        for m in re.finditer(r'module\s+"[^"]+"\s*\{[^}]*project_name\s*=\s*"([^"]+)"',
                             text, re.S):
            if m.group(1) == "rout-staging":
                errors.append(f"{path}: staging used as managed module")
    main = texts.get("iac/main.tf", "")
    for proj in EXPECTED_PROJECTS[1:]:
        if f'project_name = "{proj}"' not in main:
            errors.append(f"iac/main.tf: module for {proj} missing")
    if "PCP-7C2W7G3" not in main:
        errors.append("iac/main.tf: staging read-only ref missing")
    # balanced braces per file (cheap syntax sanity without tofu binary)
    for path, text in texts.items():
        stripped = re.sub(r'"[^"]*"', '""', text)
        stripped = re.sub(r"#.*", "", stripped)
        if stripped.count("{") != stripped.count("}"):
            errors.append(f"{path}: unbalanced braces")
    return errors


def validate_rbac(matrix, inv):
    errors = []
    proj_names = {p["name"] for p in inv["projects"]}
    seen = {}
    for c in matrix["credentials"]:
        if c["project"] not in proj_names:
            errors.append(f"{c['name']}: unknown project {c['project']}")
        if "admin" in c.get("roles", []):
            errors.append(f"{c['name']}: admin role forbidden")
        if c.get("ttl_hours", 99) > matrix["max_ttl_hours"]:
            errors.append(f"{c['name']}: TTL over {matrix['max_ttl_hours']}h")
        if c["name"] in seen and seen[c["name"]] != c["project"]:
            errors.append(f"{c['name']}: credential spans projects (cross-project)")
        seen[c["name"]] = c["project"]
        if c["project"] == "rout-staging" and not c.get("read_only"):
            errors.append("staging credential must be read-only")
        if c["project"] == "rout-worm-vault" and c.get("delete_allowed"):
            errors.append("worm credential must not allow delete")
    if matrix.get("unrestricted") is not False:
        errors.append("unrestricted must be false")
    covered = {c["project"] for c in matrix["credentials"]}
    if covered != proj_names:
        errors.append(f"RBAC coverage {sorted(covered)} != projects {sorted(proj_names)}")
    return errors


def validate_security_groups(sg):
    errors = []
    if sg.get("default_ingress") != "deny" or sg.get("default_egress") != "deny":
        errors.append("SG defaults must be deny/deny")
    for g in sg["groups"]:
        for rule in g.get("ingress", []):
            if 22 in rule.get("ports", []):
                errors.append(f"{g['name']}: SSH ingress forbidden")
            if rule.get("remote") in ("0.0.0.0/0", "::/0") and \
                    g["project"] not in ("rout-prod-edge", "rout-prod-mail"):
                errors.append(f"{g['name']}: public ingress in non-public project")
        for rule in g.get("egress", []):
            if str(rule.get("remote", "")).startswith("169.254"):
                errors.append(f"{g['name']}: metadata egress forbidden")
    return errors


def ssrf_denied(ip_str, policy):
    ip = ipaddress.ip_address(ip_str)
    cidrs = policy["deny_cidrs_v4"] if ip.version == 4 else policy["deny_cidrs_v6"]
    return any(ip in ipaddress.ip_network(c) for c in cidrs)


def validate_ssrf(policy):
    errors = []
    must_deny = ["169.254.169.254", "169.254.170.2", "127.0.0.1", "10.0.0.5",
                 "172.16.0.1", "192.168.1.1", "100.64.0.1", "0.0.0.0",
                 "::1", "fe80::1", "fd00:ec2::254", "::ffff:127.0.0.1"]
    for ip in must_deny:
        if not ssrf_denied(ip, policy):
            errors.append(f"SSRF policy does not deny {ip}")
    must_allow = ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"]
    for ip in must_allow:
        if ssrf_denied(ip, policy):
            errors.append(f"SSRF policy wrongly denies public {ip}")
    if policy.get("allowed_schemes") != ["https"]:
        errors.append("SSRF allowed_schemes must be [https] only")
    if not policy.get("pin_validated_ip") or not policy.get("revalidate_each_redirect"):
        errors.append("SSRF must pin validated IP and revalidate redirects")
    return errors


# ------------------------------------------------------------- templates --
def validate_nft(text, role, public_tcp):
    errors = []
    if text.count("{") != text.count("}"):
        errors.append(f"{role}: unbalanced braces")
    for chain in ("input", "forward", "output"):
        if not re.search(rf"chain {chain} \{{[^}}]*policy drop;", text, re.S):
            errors.append(f"{role}: chain {chain} must default policy drop")
    if "ct state invalid drop" not in text:
        errors.append(f"{role}: invalid-state drop missing")
    if "169.254.169.254 drop" not in text:
        errors.append(f"{role}: metadata egress drop missing")
    if re.search(r"tcp dport \{?[^}\n]*\b22\b", text):
        errors.append(f"{role}: SSH port 22 present")
    if public_tcp:
        ports = ", ".join(str(p) for p in public_tcp)
        if f"tcp dport {{ {ports} }}" not in text:
            errors.append(f"{role}: public tcp ports {ports} missing")
    # no blanket accept
    if re.search(r"^\s*accept\s*$", text, re.M):
        errors.append(f"{role}: blanket accept rule present")
    return errors


def validate_cloud_init(text, role):
    errors = []
    rendered = re.sub(r"\$\{[^}]+\}", "PLACEHOLDER", text)
    try:
        doc = yaml.safe_load(rendered)
    except Exception as e:
        return [f"{role}: cloud-init YAML invalid: {e}"]
    if doc.get("ssh_pwauth") is not False:
        errors.append(f"{role}: ssh_pwauth must be false")
    if doc.get("disable_root") is not True:
        errors.append(f"{role}: disable_root must be true")
    if doc.get("users") not in ([], None):
        errors.append(f"{role}: no users may be created")
    if doc.get("package_update") is not False or doc.get("package_upgrade") is not False:
        errors.append(f"{role}: package update/upgrade must be off (pinned image)")
    cmds = " ".join(str(c) for c in doc.get("runcmd", []))
    if "mask" not in cmds or "ssh" not in cmds:
        errors.append(f"{role}: ssh service must be masked")
    if "authorized_keys" in text or "ssh-rsa" in text or "ssh-ed25519" in text:
        errors.append(f"{role}: SSH key material forbidden (zero-SSH)")
    if "curl" in text or "wget" in text:
        errors.append(f"{role}: cloud-init must not fetch code")
    return errors


def validate_caddy(text, role):
    errors = []
    if text.count("{") != text.count("}"):
        errors.append(f"{role}: unbalanced braces")
    for needle in ("Strict-Transport-Security", "max-age=63072000", "preload",
                   "Content-Security-Policy", "default-src 'none'",
                   "frame-ancestors 'none'", "X-Content-Type-Options",
                   "Referrer-Policy", "Cross-Origin-Opener-Policy",
                   "Cross-Origin-Embedder-Policy", "admin off"):
        if needle not in text:
            errors.append(f"{role}: Caddy missing {needle}")
    if role == "edge":
        for needle in ("id.rout.be", "app.rout.be", "app.routmail.eu",
                       "app.routpost.eu", "rout.dlp.li", "require_and_verify",
                       "redir https://rout.be/ 308"):
            if needle not in text:
                errors.append(f"edge: Caddy missing {needle}")
    if role in ("core", "admin", "mail", "post", "connectors", "worm"):
        if "require_and_verify" not in text:
            errors.append(f"{role}: upstream mTLS client_auth missing")
    return errors
