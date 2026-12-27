#!/usr/bin/env python3
"""Populate the nftables neon_pg4/neon_pg6 sets from DATABASE_URL.

The forward chain pins container tcp/5432 egress to these sets (plus
the future EU-PostgreSQL private subnet): a generic br-* 5432 accept
would be an exfiltration channel to any PostgreSQL-shaped listener.
The sets ship empty in nftables-single.nft, so this resolver is the
only thing that opens Neon egress, and it must run before the app
(rout-neon-pg.service is Before=rout-single.service) and after every
bundle install (install_bundle replaces the whole table, wiping the
sets; rout-pull activate() restarts this unit before rout-single).

An address enters the sets only through ALL of these gates:

- Endpoint hostnames come only from DATABASE_URL in the tmpfs runtime
  envs (rout + rout-admin, union). Credentials are parsed in memory,
  never logged, never written to state. Log lines carry counts only.
- Hostname must be an endpoint in a pinned EU region on port 5432:
  ep-<id>[-pooler].[c-<n>.]<region>.aws.neon.tech, where <region> is
  the region of the pinned CIDR file (neon-eu-cidrs.json,
  eu-central-1) and the optional c-<n> cell label is the shape Neon
  actually serves today (verified 2026-12-27 against the live
  endpoint; the 5-label form without a cell is the older shape).
  Any other Neon region is a config error, fail loud: widening the
  pin is a reviewed PR, never a runtime decision.
- A/AAAA answers come only from the local validating Unbound
  (127.0.0.1:53, rout-unbound.service, validator module + root trust
  anchor, harden-dnssec-stripped, val-permissive-mode: no) over the
  wire with DO+AD set. There is no getaddrinfo / host-resolver /
  public-recursive fallback. DNSSEC-strict (AD bit required) applies
  wherever the zone demonstrably signs. The Neon endpoint zone
  demonstrably does not: checked 2026-12-27 through two independent
  validating resolvers, neon.tech is signed (DS/DNSKEY/RRSIG, AD)
  but the aws.neon.tech delegation carries no DS (signed NSEC proof
  of absence in the parent, AD on that proof) and no DNSKEY, so the
  endpoint A/AAAA answers return AD=0 with no RRSIG while signed
  controls return AD=1. Requiring AD here would be a permanent boot
  lockout, not a security gate. So for the aws.neon.tech suffix only
  (DNSSEC_INSECURE_SUFFIXES, evidence-dated), a NOERROR answer from
  the local validator without AD is accepted as what the validator
  proved it to be -- an insecure (provably unsigned) delegation --
  and logged dnssec=insecure_unsigned_zone, never as validated.
  Bogus or stripped signatures in a signed zone still SERVFAIL at
  the validator (harden-dnssec-stripped + val-permissive-mode: no)
  and land in keep-last-good; a dead Unbound does the same. If Neon
  starts signing, AD appears on its own, the marker flips to
  dnssec=ad, and removing the suffix from the insecure list (making
  AD mandatory) is a reviewed PR. Identity in the Neon phase is
  therefore: validating resolver (bogus refused) intersect pinned
  EU CIDRs (below), plus sslmode=verify-full against the pinned
  root CA in rout-secrets.py -- DNS is a locator, TLS is identity.
- Every resolved address must intersect the pinned Neon EU CIDRs:
  neon-eu-cidrs.json is the AWS-published AMAZON prefix set for
  eu-central-1, collapsed, with its ip-ranges.json syncToken pinned
  in git (Neon publishes no proxy CIDRs of its own, so this is the
  EU envelope, not a Neon-only range; identity is the pinned TLS
  root CA in rout-secrets.py, this gate bounds where a resolved
  name may point). One address outside the pin refuses the whole
  answer. A pin older than 180 days is refused as stale.
- Every address must be global unicast (rebinding refusal, kept
  from the first version; Unbound private-address filtering is a
  second layer, not the only one).
- TTL is capped: the effective TTL is min(answer TTL, 300s), the
  2-minute timer revalidates inside it, and rotation grace keeps a
  just-rotated-out address for at most 600s for the same endpoint
  set. Established connections never depend on the set (ct
  established accept precedes it).
- The set replace is ONE nft transaction (flush + add for both
  families in a single `nft -f -` invocation, pre-checked with
  `nft -c`): packets see the old set or the new set, never a
  half-populated one, and a failed apply changes nothing.
- Failure (validator SERVFAIL, DNS, pin, intersection) never widens and never
  flushes while last-good is fresh: the last-good addresses are
  re-applied (covers reboot, where nftables.service loads empty
  sets) and the run exits 0 degraded with an alert marker. Past
  1 hour of last-good age the run exits 1 so OnFailure=
  rout-alert@ fires; past 12 hours last-good expires, the sets are
  flushed empty (fail-closed) and the run exits 1. With no
  last-good at all the sets stay empty and the run exits 1, so a
  generation activate aborts into rollback instead of restarting
  the app without DB egress.
"""
import calendar
import ipaddress
import json
import os
import pathlib
import re
import secrets
import socket
import struct
import subprocess
import sys
import time
import urllib.parse

RUNTIME_ENVS = os.environ.get(
    "ROUT_NEON_PG_RUNTIME_ENVS",
    "/run/rout-app/runtime.env:/run/rout-admin/runtime.env").split(":")
STATE_FILE = pathlib.Path(os.environ.get(
    "ROUT_NEON_PG_STATE", "/var/lib/rout/neon-pg/last-good.json"))
NFT_BIN = os.environ.get("ROUT_NEON_PG_NFT_BIN", "/usr/sbin/nft")
TABLE = os.environ.get("ROUT_NEON_PG_TABLE", "inet rout_single")
PIN_FILE = pathlib.Path(os.environ.get(
    "ROUT_NEON_PG_PIN_FILE",
    str(pathlib.Path(__file__).resolve().parent.parent
        / "neon-eu-cidrs.json")))
DNS_SERVER = os.environ.get("ROUT_NEON_PG_DNS", "127.0.0.1:53")
GRACE_SEC = int(os.environ.get("ROUT_NEON_PG_GRACE_SEC", "600"))
MAX_TTL_SEC = 300
ALERT_AFTER_SEC = 3600
MAX_LAST_GOOD_AGE_SEC = 12 * 3600
MAX_PIN_AGE_SEC = 180 * 86400
MAX_PER_FAMILY = 32
DNS_TIMEOUT_SEC = 5
# Suffixes whose delegation is demonstrably unsigned, so AD can never
# come back and requiring it would lock boot forever. Evidence
# 2026-12-27 (two validating resolvers, signed controls AD=1):
# neon.tech signed, aws.neon.tech DS absent with signed NSEC proof,
# no DNSKEY, endpoint A/AAAA AD=0 without RRSIG. Every other name
# stays DNSSEC-strict: AD required. Re-check before activation and
# whenever Neon announces signing; then delete the entry.
DNSSEC_INSECURE_SUFFIXES = ("aws.neon.tech",)


class ConfigError(Exception):
    """DATABASE_URL/pin shape is wrong; last-good would mask it."""


class ResolutionError(Exception):
    """Transient DNS/DNSSEC/pin problem; last-good is the fallback."""


def parse_database_url(value):
    url = urllib.parse.urlsplit(value)
    if url.scheme not in ("postgres", "postgresql"):
        raise ConfigError("scheme")
    host = (url.hostname or "").lower().rstrip(".")
    labels = host.split(".")
    # ep-<id>[-pooler].[c-<n>.]<region>.aws.neon.tech -- exactly one
    # endpoint label and at most one cell label, so a lookalike
    # suffix cannot smuggle another zone in. The c-<n> form is the
    # shape Neon serves today; rejecting it was a boot lockout.
    if len(labels) == 6:
        endpoint, cell, region = labels[0], labels[1], labels[2]
        if not re.fullmatch(r"c-[0-9]+", cell):
            raise ConfigError("host_shape")
    elif len(labels) == 5:
        endpoint, region = labels[0], labels[1]
    else:
        raise ConfigError("host_shape")
    if labels[-3:] != ["aws", "neon", "tech"] or not region \
            or not re.fullmatch(r"ep-[a-z0-9][a-z0-9-]*", endpoint):
        raise ConfigError("host_shape")
    try:
        port = url.port or 5432
    except ValueError:
        raise ConfigError("port")
    if port != 5432:
        raise ConfigError("port_not_5432")
    return host, region


def read_endpoint_hosts(paths):
    hosts = []
    for path in paths:
        try:
            lines = pathlib.Path(path).read_text().splitlines()
        except OSError:
            raise ConfigError("runtime_env_unreadable")
        found = None
        for line in lines:
            if line.startswith("DATABASE_URL="):
                raw = line[len("DATABASE_URL="):].strip()
                if len(raw) >= 2 and raw[0] == "'" and raw[-1] == "'":
                    raw = raw[1:-1].replace("'\\''", "'")
                found = raw
        if not found:
            raise ConfigError("database_url_missing")
        host_region = parse_database_url(found)
        if host_region not in hosts:
            hosts.append(host_region)
    if not hosts:
        raise ConfigError("no_endpoint")
    return sorted(hosts)


def load_pin(now, check_age=True):
    """Pinned EU CIDRs; malformed pin is config, stale pin transient."""
    try:
        pin = json.loads(PIN_FILE.read_text())
        if pin.get("schema") != 1 or not pin.get("region"):
            raise ValueError("schema")
        nets = {4: [ipaddress.ip_network(c) for c in pin["ipv4"]],
                6: [ipaddress.ip_network(c) for c in pin["ipv6"]]}
        created_epoch = calendar.timegm(time.strptime(
            pin["create_date"], "%Y-%m-%d-%H-%M-%S"))
    except (OSError, ValueError, KeyError, TypeError):
        raise ConfigError("pin_unreadable")
    for family, family_nets in nets.items():
        if not family_nets or len(family_nets) > 1024:
            raise ConfigError("pin_size")
        for net in family_nets:
            if net.version != family or net.prefixlen == 0 \
                    or not net.network_address.is_global:
                raise ConfigError("pin_prefix")
    if check_age and now - created_epoch > MAX_PIN_AGE_SEC:
        raise ResolutionError("pin_stale")
    if created_epoch - now > 86400:
        raise ConfigError("pin_from_future")
    return pin["region"], nets, str(pin.get("sync_token", ""))


def in_pin(ip, nets):
    return any(ip in net for net in nets[ip.version])


# --- DNS wire client to the local validating Unbound -----------------
# Stdlib only, deliberately: the verdict we trust is the local
# validator's (validator + root anchor in unbound/rout.conf: AD
# where the zone signs, SERVFAIL where it is bogus/stripped,
# NOERROR+AD=0 only where the delegation is provably unsigned),
# and this client must not silently fall back to the host resolver,
# /etc/hosts or a public recursive. Anything it cannot parse is a
# ResolutionError.

QTYPE = {"A": 1, "AAAA": 28, "CNAME": 5}


def encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        encoded = label.encode("ascii")
        if not 1 <= len(encoded) <= 63:
            raise ResolutionError("dns_bad_name")
        out += bytes([len(encoded)]) + encoded
    return out + b"\x00"


def decode_name(packet, offset):
    labels, jumped, next_offset = [], False, None
    seen = set()
    while True:
        if offset >= len(packet) or offset in seen:
            raise ResolutionError("dns_bad_packet")
        seen.add(offset)
        length = packet[offset]
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ResolutionError("dns_bad_packet")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                next_offset = offset + 2
            jumped, offset = True, pointer
            continue
        if length & 0xC0:
            raise ResolutionError("dns_bad_packet")
        offset += 1
        if offset + length > len(packet):
            raise ResolutionError("dns_bad_packet")
        try:
            labels.append(packet[offset:offset + length]
                          .decode("ascii").lower())
        except UnicodeDecodeError:
            raise ResolutionError("dns_bad_packet")
        offset += length
    return ".".join(labels), next_offset


def build_query(name, qtype, query_id):
    # RD + AD in the query, DO in the OPT: a validator only sets AD
    # on the response when the request asked for DNSSEC data.
    flags = 0x0100 | 0x0020
    header = struct.pack("!HHHHHH", query_id, flags, 1, 0, 0, 1)
    question = encode_name(name) + struct.pack("!HH", qtype, 1)
    opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0x00008000, 0)
    return header + question + opt


def dnssec_ad_required(name):
    """AD is mandatory except under a demonstrably unsigned suffix."""
    return not any(name == suffix or name.endswith("." + suffix)
                   for suffix in DNSSEC_INSECURE_SUFFIXES)


def parse_response(packet, query_id, name, qtype, require_ad=True):
    """Return (min_ttl, [ip, ...], ad) for one A/AAAA answer.

    require_ad defaults to strict; dns_query relaxes it only for
    DNSSEC_INSECURE_SUFFIXES. A SERVFAIL (bogus/stripped at the
    validator) is refused regardless of require_ad.
    """
    if len(packet) < 12:
        raise ResolutionError("dns_bad_packet")
    rid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", packet[:12])
    if rid != query_id or not flags & 0x8000:
        raise ResolutionError("dns_bad_packet")
    if flags & 0x0200:
        raise ResolutionError("dns_truncated")
    rcode = flags & 0x000F
    if rcode != 0:
        raise ResolutionError(f"dns_rcode_{rcode}")
    ad = bool(flags & 0x0020)
    if require_ad and not ad:
        # No AD where the zone demonstrably signs: stripped
        # signatures or a resolver that did not validate.
        # Refused whole, never downgraded.
        raise ResolutionError("dnssec_not_validated")
    offset = 12
    for _ in range(qd):
        qname, offset = decode_name(packet, offset)
        if offset + 4 > len(packet):
            raise ResolutionError("dns_bad_packet")
        seen_qtype, _qclass = struct.unpack(
            "!HH", packet[offset:offset + 4])
        offset += 4
        if qname != name or seen_qtype != qtype:
            raise ResolutionError("dns_bad_packet")
    records = []
    for _ in range(an):
        owner, offset = decode_name(packet, offset)
        if offset + 10 > len(packet):
            raise ResolutionError("dns_bad_packet")
        rtype, _rclass, ttl, rdlen = struct.unpack(
            "!HHIH", packet[offset:offset + 10])
        offset += 10
        rdata = packet[offset:offset + rdlen]
        if len(rdata) != rdlen:
            raise ResolutionError("dns_bad_packet")
        records.append((owner, rtype, ttl, rdata, offset))
        offset += rdlen
    # Follow the CNAME chain from the queried name; addresses owned
    # by names outside the chain are not ours to trust.
    chain, current, ttls = {name}, name, []
    for _ in range(8):
        target = None
        for owner, rtype, ttl, _rdata, rdata_offset in records:
            if owner == current and rtype == QTYPE["CNAME"]:
                target, _ = decode_name(packet, rdata_offset)
                ttls.append(ttl)
                break
        if target is None or target in chain:
            break
        chain.add(target)
        current = target
    ips = []
    for owner, rtype, ttl, rdata, _off in records:
        if owner not in chain or rtype != qtype:
            continue
        try:
            ip = ipaddress.ip_address(rdata)
        except ValueError:
            raise ResolutionError("dns_bad_address")
        if (qtype == QTYPE["A"]) != (ip.version == 4):
            raise ResolutionError("dns_bad_address")
        ips.append(ip)
        ttls.append(ttl)
    return (min(ttls) if ttls else None), ips, ad


def dns_query(name, qtype_name):
    """One A/AAAA query to the local validating Unbound. No fallback.

    AD is required unless the name sits under a demonstrably
    unsigned suffix; SERVFAIL from the validator always refuses.
    """
    qtype = QTYPE[qtype_name]
    server, _, port = DNS_SERVER.rpartition(":")
    try:
        address = (server.strip("[]"), int(port or 53))
    except ValueError:
        raise ConfigError("dns_server")
    query_id = secrets.randbelow(65536)
    packet = build_query(name, qtype, query_id)
    family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
    last_error = None
    for _attempt in range(2):
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(DNS_TIMEOUT_SEC)
                sock.connect(address)
                sock.send(packet)
                response, _peer = sock.recvfrom(4096)
            try:
                return parse_response(response, query_id, name, qtype,
                                      dnssec_ad_required(name))
            except ResolutionError as e:
                if str(e) != "dns_truncated":
                    raise
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(DNS_TIMEOUT_SEC)
                sock.connect(address)
                sock.sendall(struct.pack("!H", len(packet)) + packet)
                raw_len = sock.recv(2)
                if len(raw_len) != 2:
                    raise ResolutionError("dns_bad_packet")
                want = struct.unpack("!H", raw_len)[0]
                response = b""
                while len(response) < want:
                    chunk = sock.recv(want - len(response))
                    if not chunk:
                        raise ResolutionError("dns_bad_packet")
                    response += chunk
            return parse_response(response, query_id, name, qtype,
                                      dnssec_ad_required(name))
        except ResolutionError:
            raise
        except OSError as e:
            last_error = e
    raise ResolutionError("dns_failed") from last_error


def resolve_hosts(hosts, nets, query=dns_query):
    """Validator answers intersected with the pinned EU CIDRs.

    Returns (v4, v6, effective_ttl, dnssec) where dnssec is "ad"
    only when every answer carried AD, else
    "insecure_unsigned_zone" -- the marker must never claim
    validation the zone does not offer.
    """
    v4, v6, ttls, all_ad = set(), set(), [], True
    for host in hosts:
        for qtype_name, bucket in (("A", v4), ("AAAA", v6)):
            ttl, ips, ad = query(host, qtype_name)
            all_ad = all_ad and ad
            if ttl is not None:
                ttls.append(ttl)
            for ip in ips:
                if not ip.is_global:
                    raise ResolutionError("dns_non_global_address")
                if not in_pin(ip, nets):
                    raise ResolutionError("dns_outside_eu_pin")
                bucket.add(str(ip))
    if not v4 and not v6:
        raise ResolutionError("dns_empty")
    if len(v4) > MAX_PER_FAMILY or len(v6) > MAX_PER_FAMILY:
        raise ResolutionError("dns_too_many_addresses")
    effective_ttl = min([MAX_TTL_SEC] + ttls) if ttls else MAX_TTL_SEC
    return v4, v6, effective_ttl, \
        ("ad" if all_ad else "insecure_unsigned_zone")


def load_state():
    try:
        state = json.loads(STATE_FILE.read_text())
        if state.get("schema") not in (1, 2):
            return None
        return state
    except (OSError, ValueError):
        return None


def save_state(hosts, v4_seen, v6_seen, now, ttl, sync_token,
               dnssec="unknown"):
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    payload = json.dumps(
        {"schema": 2, "updated_at": now, "hosts": hosts,
         "ttl_effective": ttl, "pin_sync_token": sync_token,
         "dnssec": dnssec,
         "v4": v4_seen, "v6": v6_seen}, sort_keys=True) + "\n"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, STATE_FILE)


def transaction(v4, v6):
    lines = [f"flush set {TABLE} neon_pg4",
             f"flush set {TABLE} neon_pg6"]
    if v4:
        lines.append(f"add element {TABLE} neon_pg4 "
                     "{ " + ", ".join(sorted(v4)) + " }")
    if v6:
        lines.append(f"add element {TABLE} neon_pg6 "
                     "{ " + ", ".join(sorted(v6)) + " }")
    return ("\n".join(lines) + "\n").encode()


def apply_sets(v4, v6, run=subprocess.run):
    data = transaction(v4, v6)
    for argv in ([NFT_BIN, "-c", "-f", "-"], [NFT_BIN, "-f", "-"]):
        result = run(argv, input=data, capture_output=True, timeout=15)
        if result.returncode != 0:
            raise RuntimeError("nft_apply_failed")


def pinned_subset(state, nets):
    """Last-good addresses that still intersect the current pin."""
    out = []
    for key in ("v4", "v6"):
        kept = set()
        for raw in state.get(key, {}):
            try:
                ip = ipaddress.ip_address(raw)
            except ValueError:
                continue
            if ip.is_global and in_pin(ip, nets):
                kept.add(str(ip))
        out.append(kept)
    return out


def main(now=None, query=dns_query, run=subprocess.run):
    now = int(time.time()) if now is None else now
    try:
        host_regions = read_endpoint_hosts(RUNTIME_ENVS)
        region, nets, sync_token = load_pin(now)
        if any(r != region for _h, r in host_regions):
            raise ConfigError("region_not_pinned")
    except ConfigError as e:
        print(f"ROUT_NEON_PG fail alert=config reason=config_{e}",
              flush=True)
        return 1
    except ResolutionError as e:
        # Stale pin: same keep-last-good/alert path as a DNS failure,
        # but last-good still gets filtered through the (stale) pin.
        _region, nets, _token = load_pin(now, check_age=False)
        return last_good(host_regions, nets, now, str(e), run)
    hosts = [h for h, _r in host_regions]
    try:
        v4, v6, ttl, dnssec = resolve_hosts(hosts, nets, query)
    except ResolutionError as e:
        return last_good(host_regions, nets, now, str(e), run)
    state = load_state()
    same_hosts = bool(state) and state.get("hosts") == hosts
    # Rotation grace for the same endpoint set only: a DATABASE_URL
    # host change must not keep the old project's addresses alive,
    # and a grace address must still intersect today's pin.
    v4_seen = {ip: now for ip in v4}
    v6_seen = {ip: now for ip in v6}
    if same_hosts and now - int(state.get("updated_at", 0)) \
            <= MAX_LAST_GOOD_AGE_SEC:
        kept4, kept6 = pinned_subset(state, nets)
        for seen, fresh, kept in ((state.get("v4", {}), v4_seen, kept4),
                                  (state.get("v6", {}), v6_seen, kept6)):
            for ip, last_seen in seen.items():
                if ip in kept and ip not in fresh \
                        and now - int(last_seen) <= GRACE_SEC:
                    fresh[ip] = int(last_seen)
    try:
        apply_sets(set(v4_seen), set(v6_seen), run)
    except Exception:
        print("ROUT_NEON_PG fail alert=nft reason=nft_apply_failed",
              flush=True)
        return 1
    save_state(hosts, v4_seen, v6_seen, now, ttl, sync_token, dnssec)
    print(f"ROUT_NEON_PG ok source=validating_resolver "
          f"dnssec={dnssec} ttl={ttl} "
          f"v4={len(v4_seen)} v6={len(v6_seen)}", flush=True)
    return 0


def last_good(host_regions, nets, now, reason, run):
    hosts = [h for h, _r in host_regions]
    state = load_state()
    if not state or state.get("hosts") != hosts:
        print(f"ROUT_NEON_PG fail alert=no_last_good "
              f"reason={reason}_no_last_good", flush=True)
        return 1
    age = now - int(state.get("updated_at", 0))
    if age > MAX_LAST_GOOD_AGE_SEC:
        # Expired last-good is worse than none: the address may have
        # been reassigned. Flush to empty, fail-closed, alert.
        try:
            apply_sets(set(), set(), run)
        except Exception:
            pass
        print(f"ROUT_NEON_PG fail alert=last_good_expired "
              f"reason={reason} age={age}", flush=True)
        return 1
    v4, v6 = pinned_subset(state, nets)
    if not v4 and not v6:
        print(f"ROUT_NEON_PG fail alert=empty_last_good "
              f"reason={reason}_empty_last_good", flush=True)
        return 1
    try:
        apply_sets(v4, v6, run)
    except Exception:
        print("ROUT_NEON_PG fail alert=nft reason=nft_apply_failed",
              flush=True)
        return 1
    if age > ALERT_AFTER_SEC:
        print(f"ROUT_NEON_PG fail alert=last_good_stale "
              f"reason={reason} age={age} v4={len(v4)} v6={len(v6)}",
              flush=True)
        return 1
    print(f"ROUT_NEON_PG ok source=last_good alert=degraded "
          f"reason={reason} age={age} v4={len(v4)} v6={len(v6)}",
          flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
