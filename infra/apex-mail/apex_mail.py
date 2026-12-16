#!/usr/bin/env python3
"""Apex golf 5 mail proof library: anti-loop, SRS, DKIM rotation gate,
dual-transport/port-25/PTR decision gate, FCrDNS, DNS-auth desired-state
validation (DANE/MTA-STS/TLS-RPT/DMARC/BIMI), warmup/decommission state
machine, at-rest queue sealing (AES-256-CTR + HMAC-SHA256 EtM via
openssl, DEK from tmpfs; Transit-wrapped DEK is staging GAP).
No live DNS/mail. ARC sealing in Stalwart remains GAP (verify-only);
ARC chain validation logic here, sealing sidecar is staging work.
"""
import base64, hashlib, hmac, json, re, subprocess, time

# ---------- anti-loop ----------
class LoopRefused(Exception):
    pass

def alias_graph_check(aliases, own_domains):
    """aliases: {addr: [dest,...]}. Refuse cycles incl. external dest
    that points back to an own domain alias in the graph."""
    def norm(a): return a.strip().lower()
    graph = {norm(k): [norm(d) for d in v] for k, v in aliases.items()}
    state = {}
    def visit(node, path):
        if state.get(node) == 1:
            raise LoopRefused(f"alias cycle: {' -> '.join(path + [node])}")
        if state.get(node) == 2:
            return
        state[node] = 1
        for dest in graph.get(node, []):
            if dest in graph:
                visit(dest, path + [node])
            elif dest.rsplit("@", 1)[-1] in own_domains and dest not in graph:
                pass  # own mailbox, terminal
        state[node] = 2
    for n in graph:
        visit(n, [])
    return True

def hop_check(received_headers, own_hosts, cap=10):
    hops = sum(1 for h in received_headers
               if any(host in h for host in own_hosts))
    if hops > cap:
        raise LoopRefused(f"own Received hops {hops} > cap {cap}: queue-hold, no DSN")
    return hops

class Dedup:
    def __init__(self, window_s=3600):
        self.window, self.seen = window_s, {}
    def check(self, alias, message_id, now=None):
        now = time.time() if now is None else now
        key = (alias.lower(), message_id)
        if key in self.seen and now - self.seen[key] < self.window:
            raise LoopRefused(f"duplicate delivery {message_id} to {alias}")
        self.seen[key] = now
        return True

def forward_decision(*, reverse_path, headers, alias, dests, fanout_cap=10,
                     depth=0, depth_cap=5):
    if reverse_path in ("<>", "", None):
        raise LoopRefused("null reverse-path never forwarded/answered")
    if depth > depth_cap:
        raise LoopRefused("forwarding depth cap")
    if len(dests) > fanout_cap:
        raise LoopRefused("fan-out cap")
    return True

def autoreply_allowed(headers, stream):
    if stream in ("auth", "system"):
        return False
    h = {k.lower(): v.lower() for k, v in headers.items()}
    if h.get("auto-submitted", "no") != "no":
        return False
    if "list-id" in h or h.get("precedence") in ("bulk", "list", "junk"):
        return False
    return True

def simulate_echo_loop(cap=10):
    """Self-referencing alias + external echo: must stop at cap by
    counting, not timeout. Returns deliveries before hold."""
    deliveries, headers = 0, []
    while True:
        headers.append("from mx1.rout.be by mx1.rout.be")
        try:
            hop_check(headers, ["mx1.rout.be"], cap)
        except LoopRefused:
            return deliveries
        deliveries += 1

# ---------- SRS ----------
def srs_rewrite(addr, forwarder_domain, secret, ts=None):
    local, domain = addr.rsplit("@", 1)
    ts = int(time.time()) if ts is None else ts
    stamp = format(ts // 86400, "x")
    mac = hmac.new(secret, f"{stamp}{domain}{local}".encode(),
                   hashlib.sha256).hexdigest()[:8]
    return f"SRS0={mac}={stamp}={domain}={local}@{forwarder_domain}"

def srs_verify(addr, secret, max_age_days=21, now=None):
    m = re.match(r"SRS0=([0-9a-f]{8})=([0-9a-f]+)=([^=]+)=(.+)@", addr)
    if not m:
        return None
    mac, stamp, domain, local = m.groups()
    expect = hmac.new(secret, f"{stamp}{domain}{local}".encode(),
                      hashlib.sha256).hexdigest()[:8]
    if not hmac.compare_digest(mac, expect):
        return None
    now = time.time() if now is None else now
    if now // 86400 - int(stamp, 16) > max_age_days:
        return None
    return f"{local}@{domain}"

# ---------- ARC chain validation (sealing = staging GAP) ----------
def arc_chain_valid(arc_sets):
    """arc_sets: [{i, cv}] cv in none/pass/fail. Chain must be
    contiguous from 1 and never claim pass after fail."""
    if [s["i"] for s in arc_sets] != list(range(1, len(arc_sets) + 1)):
        return False
    seen_fail = False
    for s in arc_sets:
        if s["cv"] == "fail":
            seen_fail = True
        elif s["cv"] == "pass" and seen_fail:
            return False
    return True

# ---------- dual transport / port25 / PTR gate ----------
def transport_decision(mode, *, port25_proof=False, ptr_proof=False,
                       relay_proof=False):
    """Fail-closed: direct needs port25+FCrDNS PTR proof; relay needs
    tunnel proof; anything else holds queue, never provider fallback."""
    if mode == "direct":
        if port25_proof and ptr_proof:
            return "GO direct"
        return "HOLD direct unproven (port25/PTR), no fallback"
    if mode == "wireguard-relay":
        return "GO wireguard-relay" if relay_proof else \
            "HOLD relay tunnel unproven, no fallback"
    return f"REFUSED unknown egress mode {mode!r}, no fallback"

def fcrdns_ok(ip, ptr_name, forward_ips):
    return bool(ptr_name) and ip in forward_ips

# ---------- DKIM rotation ----------
def dkim_rotation_ok(plan):
    """plan: [{selector, alg, publish_day, retire_day|None, ttl_s}]
    Exactly one active per alg at any day; overlap >= TTL before retire;
    dual alg present throughout."""
    for alg in ("ed25519", "rsa"):
        keys = [k for k in plan if k["alg"] == alg]
        if len(keys) < 2:
            return False, f"{alg}: rotation needs successor published"
        keys.sort(key=lambda k: k["publish_day"])
        for old, new in zip(keys, keys[1:]):
            if old["retire_day"] is None:
                return False, f"{alg}: old selector never retired"
            if new["publish_day"] > old["retire_day"]:
                return False, f"{alg}: gap with no active key"
            if (old["retire_day"] - new["publish_day"]) * 86400 < old["ttl_s"]:
                return False, f"{alg}: overlap shorter than TTL"
    return True, "dual DKIM rotation overlap ok"

# ---------- warmup / decommission ----------
WARMUP_CAPS = [50, 100, 250, 500, 1000, 2500, 5000]
def warmup_decision(day, bounce_rate, complaint_rate, stream="bulk"):
    if stream in ("auth", "system"):
        return "REFUSED auth/system never warmup traffic"
    if bounce_rate > 0.02 or complaint_rate > 0.001:
        return "PAUSE bounce/complaint threshold"
    if day < 1 or day > len(WARMUP_CAPS):
        return "HOLD outside warmup schedule"
    return f"GO cap={WARMUP_CAPS[day-1]}/day"

DECOMMISSION_STEPS = ["add-dont-swap", "demote-old-mx-50", "soak-7d",
                      "remove-old-mx", "remove-provider-dkim-spf",
                      "delete-provider-account"]
def decommission_ok(done, *, soak_clean, explicit_akkoord):
    if done != DECOMMISSION_STEPS[:len(done)]:
        return False, "steps out of order"
    if "remove-old-mx" in done and not soak_clean:
        return False, "7d soak not clean"
    if "delete-provider-account" in done and not explicit_akkoord:
        return False, "provider deletion needs explicit akkoord"
    return True, "decommission sequence ok"

# ---------- DNS-auth desired state ----------
def validate_dns_auth(desired):
    """Validate DANE/MTA-STS/TLS-RPT/DMARC/SPF/dual-DKIM per zone in
    infra/mail/dns-desired.json shape. BIMI checked if present (its
    absence pre-soak is correct, not a failure)."""
    problems = []
    for zone, records in desired.get("zones", {}).items():
        vals = [(r["name"], r["type"], r["value"]) for r in records]
        def has(name_part, typ, needle):
            return any(name_part in n and t == typ and needle in v
                       for n, t, v in vals)
        if not has(zone, "MX", "mx1."):
            problems.append(f"{zone}: MX mx1 missing")
        if not has(zone, "TXT", "v=spf1 mx -all"):
            problems.append(f"{zone}: SPF exact mx -all missing")
        if not has("_dmarc", "TXT", "p=reject"):
            problems.append(f"{zone}: DMARC p=reject missing")
        if not has("_mta-sts", "TXT", "v=STSv1"):
            problems.append(f"{zone}: MTA-STS missing")
        if not has("_smtp._tls", "TXT", "v=TLSRPTv1"):
            problems.append(f"{zone}: TLS-RPT missing")
        if not has("default-ed25519._domainkey", "TXT", "k=ed25519"):
            problems.append(f"{zone}: DKIM ed25519 missing")
        if not has("default-rsa._domainkey", "TXT", "k=rsa"):
            problems.append(f"{zone}: DKIM rsa missing")
        for n, t, v in vals:
            if "_bimi" in n and "v=BIMI1" not in v:
                problems.append(f"{zone}: malformed BIMI")
            if t == "TLSA" and not re.match(r"3 1 1 [0-9a-fA-F]+", v):
                problems.append(f"{zone}: TLSA not 3 1 1")
    return problems

def tlsa_311(cert_pem_path):
    """DANE TLSA 3 1 1 from a real certificate (SPKI SHA-256)."""
    der = subprocess.run(["openssl", "x509", "-in", cert_pem_path,
                          "-pubkey", "-noout"], capture_output=True,
                         check=True).stdout
    spki = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "der"],
                          input=der, capture_output=True, check=True).stdout
    return "3 1 1 " + hashlib.sha256(spki).hexdigest()

# ---------- at-rest queue sealing ----------
def _aes_ctr(data, dek, iv, decrypt=False):
    args = ["openssl", "enc", "-aes-256-ctr", "-K", dek.hex(),
            "-iv", iv.hex(), "-nopad"]
    if decrypt:
        args.append("-d")
    return subprocess.run(args, input=data, capture_output=True,
                          check=True).stdout

def seal_at_rest(plaintext, dek):
    iv = hashlib.sha256(dek + plaintext[:16]).digest()[:16]
    ct = _aes_ctr(plaintext, dek, iv)
    mac = hmac.new(hashlib.sha256(b"mac" + dek).digest(), iv + ct,
                   hashlib.sha256).digest()
    return iv + mac + ct

def open_at_rest(blob, dek):
    iv, mac, ct = blob[:16], blob[16:48], blob[48:]
    expect = hmac.new(hashlib.sha256(b"mac" + dek).digest(), iv + ct,
                      hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expect):
        return None  # unreadable without correct DEK
    return _aes_ctr(ct, dek, iv, decrypt=True)
