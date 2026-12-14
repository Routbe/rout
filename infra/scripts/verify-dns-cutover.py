#!/usr/bin/env python3
"""Automated DNS/cutover verification for the dual-stack edge.

Fail-closed checks per public name: A and AAAA both present with
paired counts and equal TTL within budget, expected address sets when
supplied, CAA pinned to one CA account with dns-01 when required,
HTTPS/SVCB hints matching reality when present, DS/TLSA presence when
required. Stdlib only; the DNS transport is injectable for unit tests
so CI never touches live DNS.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import struct
import sys

QTYPE = {"A": 1, "AAAA": 28, "CAA": 257, "HTTPS": 65, "TLSA": 52, "DS": 43, "TXT": 16}


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        encoded = label.encode()
        out += bytes([len(encoded)]) + encoded
    return out + b"\x00"


def build_query(name: str, qtype: int, txid: int = 0x524F) -> bytes:
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    return header + encode_name(name) + struct.pack(">HH", qtype, 1)


def _read_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    end = offset
    while True:
        length = packet[offset]
        if length == 0:
            offset += 1
            if not jumped:
                end = offset
            break
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack(">H", packet[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                end = offset + 2
            offset = pointer
            jumped = True
            continue
        offset += 1
        labels.append(packet[offset:offset + length].decode(errors="replace"))
        offset += length
    return ".".join(labels), end


def parse_answers(packet: bytes, want_type: int) -> list[dict]:
    if len(packet) < 12:
        raise ValueError("short DNS packet")
    _txid, flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", packet[:12])
    if flags & 0x000F:
        raise ValueError(f"DNS rcode {flags & 0x000F}")
    offset = 12
    for _ in range(qdcount):
        _name, offset = _read_name(packet, offset)
        offset += 4
    answers: list[dict] = []
    for _ in range(ancount):
        _name, offset = _read_name(packet, offset)
        rtype, _rclass, ttl, rdlength = struct.unpack(">HHIH", packet[offset:offset + 10])
        offset += 10
        rdata = packet[offset:offset + rdlength]
        offset += rdlength
        if rtype != want_type:
            continue
        answers.append({"ttl": ttl, "rdata": rdata, "packet": packet, "rdata_offset": offset - rdlength})
    return answers


def decode_rdata(record_type: str, answer: dict) -> object:
    rdata: bytes = answer["rdata"]
    if record_type == "A":
        return str(ipaddress.IPv4Address(rdata))
    if record_type == "AAAA":
        return str(ipaddress.IPv6Address(rdata))
    if record_type == "CAA":
        flags = rdata[0]
        tag_length = rdata[1]
        tag = rdata[2:2 + tag_length].decode()
        value = rdata[2 + tag_length:].decode()
        return {"flags": flags, "tag": tag, "value": value}
    if record_type == "TLSA":
        return {"usage": rdata[0], "selector": rdata[1], "matching": rdata[2],
                "data": rdata[3:].hex()}
    if record_type == "HTTPS":
        priority = struct.unpack(">H", rdata[:2])[0]
        _target, pos = _read_name(answer["packet"], answer["rdata_offset"] + 2)
        pos -= answer["rdata_offset"]
        params: dict[int, bytes] = {}
        while pos + 4 <= len(rdata):
            key, length = struct.unpack(">HH", rdata[pos:pos + 4])
            pos += 4
            params[key] = rdata[pos:pos + length]
            pos += length
        hints4 = [str(ipaddress.IPv4Address(params[4][i:i + 4]))
                  for i in range(0, len(params.get(4, b"")), 4)]
        hints6 = [str(ipaddress.IPv6Address(params[6][i:i + 16]))
                  for i in range(0, len(params.get(6, b"")), 16)]
        return {"priority": priority, "alpn": params.get(1, b"").decode(errors="replace"),
                "ipv4hint": hints4, "ipv6hint": hints6, "ech": 5 in params}
    return rdata.hex()


def udp_transport(resolver: str, timeout: float = 5.0):
    def query(name: str, record_type: str) -> list[dict]:
        packet = build_query(name, QTYPE[record_type])
        family = socket.AF_INET6 if ":" in resolver else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (resolver, 53))
            response, _addr = sock.recvfrom(4096)
        return [{"ttl": a["ttl"], "value": decode_rdata(record_type, a)}
                for a in parse_answers(response, QTYPE[record_type])]
    return query


def evaluate(name: str, query, expected_v4: set[str] | None,
             expected_v6: set[str] | None, max_ttl: int,
             require_caa: bool, require_dnssec: bool,
             require_tlsa: bool) -> list[str]:
    failures: list[str] = []
    a_records = query(name, "A")
    aaaa_records = query(name, "AAAA")
    a_values = {r["value"] for r in a_records}
    aaaa_values = {r["value"] for r in aaaa_records}
    if not a_values:
        failures.append(f"{name}: no A record (dual-stack parity requires both families)")
    if not aaaa_values:
        failures.append(f"{name}: no AAAA record (IPv4-only is not an accepted state)")
    if a_values and aaaa_values and len(a_values) != len(aaaa_values):
        failures.append(f"{name}: A/AAAA count mismatch ({len(a_values)} vs {len(aaaa_values)}); pairs move together")
    if expected_v4 is not None and a_values != expected_v4:
        failures.append(f"{name}: A set {sorted(a_values)} != expected {sorted(expected_v4)}")
    if expected_v6 is not None and aaaa_values != expected_v6:
        failures.append(f"{name}: AAAA set {sorted(aaaa_values)} != expected {sorted(expected_v6)}")
    ttls = {r["ttl"] for r in a_records + aaaa_records}
    if ttls and max(ttls) > max_ttl:
        failures.append(f"{name}: TTL {max(ttls)} exceeds cutover budget {max_ttl}")
    if len(ttls) > 1:
        failures.append(f"{name}: A/AAAA TTLs differ {sorted(ttls)}; paired records share one TTL")

    if require_caa:
        caa = [r["value"] for r in query(name, "CAA")]
        for tag in ("issue", "issuewild"):
            records = [c for c in caa if c["tag"] == tag]
            if len(records) != 1:
                failures.append(f"{name}: CAA {tag} must exist exactly once, found {len(records)}")
                continue
            value = records[0]["value"]
            if "accounturi=" not in value or "validationmethods=dns-01" not in value:
                failures.append(f"{name}: CAA {tag} is not pinned to CA account + dns-01")
    https = [r["value"] for r in query(name, "HTTPS")]
    for record in https:
        if record["priority"] == 0:
            continue
        if record["ipv4hint"] and set(record["ipv4hint"]) != a_values:
            failures.append(f"{name}: HTTPS ipv4hint does not match the A set")
        if record["ipv6hint"] and set(record["ipv6hint"]) != aaaa_values:
            failures.append(f"{name}: HTTPS ipv6hint does not match the AAAA set")
        if "h3" in record["alpn"]:
            failures.append(f"{name}: HTTPS alpn claims h3 before UDP is proven on both families")
    if require_dnssec and not query(name, "DS"):
        failures.append(f"{name}: no DS record (DNSSEC delegation not proven)")
    if require_tlsa:
        tlsa = [r["value"] for r in query(f"_443._tcp.{name}", "TLSA")]
        if not any(t["usage"] == 3 and t["selector"] == 1 and t["matching"] == 1 for t in tlsa):
            failures.append(f"{name}: no TLSA 3 1 1 record at _443._tcp")
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", action="append", required=True, help="public name, repeatable")
    parser.add_argument("--resolver", default="1.1.1.1")
    parser.add_argument("--expected-v4", help="comma-separated A set")
    parser.add_argument("--expected-v6", help="comma-separated AAAA set")
    parser.add_argument("--phase", choices=["staging", "cutover"], default="staging")
    parser.add_argument("--max-ttl", type=int)
    parser.add_argument("--require-caa", action="store_true")
    parser.add_argument("--require-dnssec", action="store_true")
    parser.add_argument("--require-tlsa", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    max_ttl = args.max_ttl if args.max_ttl is not None else (60 if args.phase == "cutover" else 300)
    expected_v4 = set(args.expected_v4.split(",")) if args.expected_v4 else None
    expected_v6 = {str(ipaddress.IPv6Address(v)) for v in args.expected_v6.split(",")} if args.expected_v6 else None
    query = udp_transport(args.resolver)
    failures: list[str] = []
    for name in args.name:
        try:
            failures += evaluate(name, query, expected_v4, expected_v6, max_ttl,
                                 args.require_caa, args.require_dnssec, args.require_tlsa)
        except (OSError, ValueError) as exc:
            failures.append(f"{name}: DNS query failed ({exc})")
    if args.json:
        print(json.dumps({"ok": not failures, "failures": failures}, indent=2))
    elif failures:
        for failure in failures:
            print(f"FAIL {failure}")
    else:
        print(f"PASS dns-cutover {args.phase}: A+AAAA parity, TTL budget {max_ttl}, "
              f"{len(args.name)} name(s) verified")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
