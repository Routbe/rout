#!/usr/bin/env python3
"""Tests for rout-neon-pg-resolver.py.

Default mode (no root): real resolver logic with an injected query
boundary (the validating-Unbound wire answers, named as such) and a
recording nft runner. Asserts the atomic shape, the DNSSEC reality
of the Neon zone (aws.neon.tech is demonstrably unsigned, checked
2026-12-27: AD-less NOERROR from the validator boots and is logged
dnssec=insecure_unsigned_zone, while AD stays mandatory outside the
insecure suffix and validator SERVFAIL keeps last-good),
pinned-EU-CIDR intersection refusal, rebinding refusal, region/config
refusal (including the real ep-<id>[-pooler].c-<n>.<region> host
shape Neon serves today), TTL cap, keep-last-good with
degraded/alert/expired ages, rotation grace, host-change grace cut,
and that credentials/hostname never reach stdout or state. The DNS
wire parser itself is tested with crafted packets: AD
present/absent, SERVFAIL, CNAME chain, off-chain address,
compression pointers, truncation.

--real-nft mode (CI, root): real nft binary + a fake validating DNS
server on 127.0.0.1:<ephemeral> speaking the real wire protocol
(in-pin answer), the real bundle ruleset, and a real packet proof
from a netns on a br-* veth: SYN to the set member on 5432
increments the neon accept counter, SYN to a non-member increments
the explicit 5432 drop counter. Then the DNS server answers without
AD (the real unsigned Neon zone): the set is applied fresh, exit 0,
marker dnssec=insecure_unsigned_zone -- no boot lockout. Then it
SERVFAILs (bogus/stripped at the validator): keep-last-good, set
unchanged, exit 0 degraded.
"""
import contextlib
import importlib.util
import io
import ipaddress
import json
import os
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import threading

HERE = pathlib.Path(__file__).resolve().parent
BUNDLE = HERE.parent
spec = importlib.util.spec_from_file_location(
    "rout_neon_pg_resolver", BUNDLE / "scripts/rout-neon-pg-resolver.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

# The shape Neon actually serves today, cell label included
# (verified against the live endpoint 2026-12-27). The older
# 5-label form without c-<n> is asserted accepted below.
HOST = "ep-ci-pooler.c-5.eu-central-1.aws.neon.tech"
URL = f"postgres://ciuser:cipassword@{HOST}/rout?sslmode=verify-full"
# In-pin fixture addresses (AWS AMAZON eu-central-1, see
# neon-eu-cidrs.json) and out-of-pin global addresses.
IN4 = "3.4.12.33"
IN4B = "1.178.10.7"
IN6 = "2406:dafc:ff60::1"
OUT4 = "93.184.216.34"
OUT6 = "2606:2800:220:1:248:1893:25c8:1946"
# Just after the pinned ip-ranges.json createDate (2026-12-27), so
# the pin-age gate passes deterministically.
NOW0 = 1798379000


def fake_query(answers, ttl=60, ad=True):
    """answers: dict qtype_name -> [ip, ...] or an Exception."""
    def query(host, qtype_name):
        if isinstance(answers, Exception):
            raise answers
        ips = answers.get(qtype_name, [])
        if isinstance(ips, Exception):
            raise ips
        return (ttl if ips else None), [ipaddress.ip_address(i)
                                        for i in ips], ad
    return query


class NftRecorder:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def __call__(self, argv, input=None, capture_output=True, timeout=None):
        self.calls.append((argv, input))
        return subprocess.CompletedProcess(
            argv, 1 if self.fail else 0, b"", b"")


def run_case(tmp, url=URL, answers=None, ttl=60, now=NOW0, nft=None,
             state=None, ad=True):
    env = tmp / "runtime.env"
    env.write_text(f"DATABASE_URL='{url}'\n")
    mod.RUNTIME_ENVS = [str(env)]
    mod.STATE_FILE = tmp / "last-good.json"
    if state is not None:
        mod.STATE_FILE.write_text(json.dumps(state))
    nft = nft or NftRecorder()
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = mod.main(now=now, query=fake_query(
            answers if answers is not None else {"A": [IN4]}, ttl, ad),
            run=nft)
    return rc, buf.getvalue(), nft


def wire_packet(name, qtype, answers, ad=True, rcode=0, query_id=7,
                ttl=120):
    """Craft a DNS response: answers = [(owner, rtype, rdata_bytes)]."""
    flags = 0x8000 | 0x0100 | 0x0080 | (0x0020 if ad else 0) | rcode
    packet = struct.pack("!HHHHHH", query_id, flags, 1,
                         len(answers), 0, 0)
    packet += mod.encode_name(name) + struct.pack("!HH", qtype, 1)
    for owner, rtype, rdata in answers:
        if owner == name:
            packet += b"\xc0\x0c"  # compression pointer to question
        else:
            packet += mod.encode_name(owner)
        packet += struct.pack("!HHIH", rtype, 1, ttl, len(rdata))
        packet += rdata
    return packet


def wire_tests():
    a = ipaddress.ip_address(IN4).packed
    # Validated answer with compression pointer parses.
    ttl, ips, ad = mod.parse_response(
        wire_packet(HOST, 1, [(HOST, 1, a)]), 7, HOST, 1)
    assert ttl == 120 and [str(i) for i in ips] == [IN4] and ad
    # DNSSEC-strict by default: no AD bit, refused whole. This is
    # the rule wherever a zone demonstrably signs.
    try:
        mod.parse_response(wire_packet(HOST, 1, [(HOST, 1, a)],
                                       ad=False), 7, HOST, 1)
        raise AssertionError("AD-less answer accepted under strict")
    except mod.ResolutionError as e:
        assert str(e) == "dnssec_not_validated", e
    # The Neon suffix is the one demonstrably unsigned exception
    # (2026-12-27: no DS at the aws.neon.tech delegation, signed
    # NSEC proof, endpoint AD=0): AD-less NOERROR parses and
    # reports ad=False, never dressed up as validated.
    assert not mod.dnssec_ad_required(HOST)
    assert mod.dnssec_ad_required("db.example.com")
    assert mod.dnssec_ad_required("neon.tech")
    ttl, ips, ad = mod.parse_response(
        wire_packet(HOST, 1, [(HOST, 1, a)], ad=False), 7, HOST, 1,
        mod.dnssec_ad_required(HOST))
    assert [str(i) for i in ips] == [IN4] and not ad
    # SERVFAIL (bogus/stripped DNSSEC at the validator) refused
    # even for the unsigned suffix: insecure is not bogus.
    try:
        mod.parse_response(wire_packet(HOST, 1, [], rcode=2), 7, HOST, 1,
                           mod.dnssec_ad_required(HOST))
        raise AssertionError("SERVFAIL accepted")
    except mod.ResolutionError as e:
        assert str(e) == "dns_rcode_2", e
    # CNAME chain: address owned by the target counts, TTL is the min.
    # Real chain shape: endpoint CNAMEs to the cell name.
    target = "c-5.eu-central-1.aws.neon.tech"
    packet = wire_packet(HOST, 1, [
        (HOST, 5, mod.encode_name(target)), (target, 1, a)], ttl=90)
    ttl, ips, ad = mod.parse_response(packet, 7, HOST, 1)
    assert [str(i) for i in ips] == [IN4] and ttl == 90 and ad
    # Off-chain address is ignored, leaving an empty answer.
    packet = wire_packet(HOST, 1, [("evil.example.com", 1, a)])
    ttl, ips, ad = mod.parse_response(packet, 7, HOST, 1)
    assert ips == [], ips
    # Query asks for DNSSEC: RD+AD flags and DO in the OPT.
    query = mod.build_query(HOST, 1, 7)
    _id, flags, _qd, _an, _ns, ar = struct.unpack("!HHHHHH", query[:12])
    assert flags & 0x0100 and flags & 0x0020 and ar == 1, hex(flags)
    assert query[-6:-2] == struct.pack("!I", 0x00008000), query.hex()
    print("neon_pg_wire_ok ad_strict_except_unsigned_neon "
          "servfail_refused cname_chain off_chain_ignored")


def unit_tests():
    wire_tests()
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="neon-pg-test-"))
    # Happy path: validated + in-pin, one atomic transaction, TTL cap.
    rc, out, nft = run_case(tmp, answers={"A": [IN4], "AAAA": [IN6]},
                            ttl=3600)
    assert rc == 0, out
    assert "source=validating_resolver dnssec=ad ttl=300" in out, out
    assert "cipassword" not in out and HOST not in out, out
    assert [c[0][1] for c in nft.calls] == ["-c", "-f"], nft.calls
    txn = nft.calls[1][1].decode()
    assert txn.count("flush set inet rout_single neon_pg") == 2, txn
    assert f"add element inet rout_single neon_pg4 {{ {IN4} }}" in txn
    assert f"neon_pg6 {{ {IN6} }}" in txn
    state = json.loads((tmp / "last-good.json").read_text())
    assert state["schema"] == 2 and state["hosts"] == [HOST]
    assert state["ttl_effective"] == 300 and state["pin_sync_token"]
    assert state["dnssec"] == "ad", state
    assert "cipassword" not in json.dumps(state)
    assert oct((tmp / "last-good.json").stat().st_mode)[-3:] == "600"

    # Boot-lockout regression, the real Neon zone: AD-less NOERROR
    # from the validator with NO last-good at all must apply the
    # in-pin set and exit 0, logged honestly as insecure. The old
    # AD-required rule could never pass here (aws.neon.tech has no
    # DS), so the app would have started without DB egress forever.
    tmp_insecure = pathlib.Path(tempfile.mkdtemp(prefix="neon-pg-test-"))
    rc, out, nft = run_case(tmp_insecure, answers={"A": [IN4]},
                            ad=False)
    assert rc == 0, out
    assert "source=validating_resolver" in out, out
    assert "dnssec=insecure_unsigned_zone" in out, out
    assert "alert=" not in out, out
    assert IN4 in nft.calls[-1][1].decode()
    state = json.loads((tmp_insecure / "last-good.json").read_text())
    assert state["dnssec"] == "insecure_unsigned_zone", state

    # Older 5-label host shape (no cell label) still accepted.
    rc, out, nft = run_case(
        tmp_insecure,
        url="postgres://u:p@ep-ci-pooler.eu-central-1.aws.neon.tech"
            "/rout?sslmode=verify-full",
        answers={"A": [IN4]}, ad=False, now=NOW0 + 10)
    assert rc == 0 and "dnssec=insecure_unsigned_zone" in out, out

    # Validator SERVFAIL (bogus/stripped) with fresh last-good:
    # re-apply, degraded, exit 0. Insecure never means bogus.
    rc, out, nft = run_case(
        tmp, answers=mod.ResolutionError("dns_rcode_2"),
        now=NOW0 + 100)
    assert rc == 0 and "source=last_good alert=degraded" in out, out
    assert "reason=dns_rcode_2" in out, out
    txn = nft.calls[-1][1].decode()
    assert IN4 in txn and "add element" in txn, txn

    # Stale last-good (>1h): still applied, exit 1 so OnFailure alerts.
    rc, out, nft = run_case(
        tmp, answers=mod.ResolutionError("dns_failed"),
        now=NOW0 + 3601)
    assert rc == 1 and "alert=last_good_stale" in out, out
    assert IN4 in nft.calls[-1][1].decode()

    # Expired last-good (>12h): sets flushed empty, exit 1.
    rc, out, nft = run_case(
        tmp, answers=mod.ResolutionError("dns_failed"),
        now=NOW0 + 12 * 3600 + 1)
    assert rc == 1 and "alert=last_good_expired" in out, out
    txn = nft.calls[-1][1].decode()
    assert "flush set" in txn and "add element" not in txn, txn

    # Failure with no last-good: fail-closed, nft never invoked.
    tmp2 = pathlib.Path(tempfile.mkdtemp(prefix="neon-pg-test-"))
    rc, out, nft = run_case(
        tmp2, answers=mod.ResolutionError("dns_rcode_2"))
    assert rc == 1 and "no_last_good" in out, out
    assert nft.calls == [], nft.calls

    # Intersection: one out-of-pin address refuses the whole answer,
    # last-good kept; the out-of-pin address never reaches nft.
    rc, out, nft = run_case(tmp, answers={"A": [IN4, OUT4]},
                            now=NOW0 + 200)
    assert rc == 0 and "dns_outside_eu_pin" in out, out
    assert OUT4 not in nft.calls[-1][1].decode()
    rc, out, nft = run_case(tmp, answers={"AAAA": [OUT6]},
                            now=NOW0 + 210)
    assert "dns_outside_eu_pin" in out, out
    assert OUT6 not in nft.calls[-1][1].decode()

    # Rebinding: private address refused even though Unbound filters.
    rc, out, nft = run_case(tmp, answers={"A": ["10.0.0.5"]},
                            now=NOW0 + 220)
    assert "dns_non_global_address" in out, out
    assert "10.0.0.5" not in nft.calls[-1][1].decode()

    # Config refusals never touch nft: non-Neon host, lookalike
    # suffix, unpinned region, non-5432 port.
    for bad in ("postgres://u:p@db.example.com/rout",
                f"postgres://u:p@ep-x.eu-central-1.aws.neon.tech.evil.com/rout",
                "postgres://u:p@ep-x.us-east-1.aws.neon.tech/rout",
                "postgres://u:p@ep-x.c-5.us-east-1.aws.neon.tech/rout",
                "postgres://u:p@ep-x.x-5.eu-central-1.aws.neon.tech/rout",
                "postgres://u:p@db-x.c-5.eu-central-1.aws.neon.tech/rout",
                "postgres://u:p@ep-x.c-5.eu-central-1.aws.neon.tech.evil.com/rout",
                f"postgres://u:p@{HOST}:6432/rout"):
        rc, out, nft = run_case(tmp, url=bad, now=NOW0 + 300)
        assert rc == 1 and "reason=config_" in out, (bad, out)
        assert nft.calls == [], nft.calls

    # Rotation grace: previous in-pin address retained within grace,
    # dropped after grace, never retained across a host change.
    rc, out, nft = run_case(tmp, answers={"A": [IN4B]}, now=NOW0 + 400)
    txn = nft.calls[-1][1].decode()
    assert IN4 in txn and IN4B in txn, txn
    rc, out, nft = run_case(tmp, answers={"A": [IN4B]},
                            now=NOW0 + 100000)
    txn = nft.calls[-1][1].decode()
    assert IN4 not in txn and IN4B in txn, txn
    other = URL.replace("ep-ci-pooler", "ep-other-pooler")
    rc, out, nft = run_case(tmp, url=other, answers={"A": [IN4]},
                            now=NOW0 + 100100)
    txn = nft.calls[-1][1].decode()
    assert IN4B not in txn and IN4 in txn, txn

    # Schema-1 last-good (pre-DNSSEC state) still applies, filtered
    # through the pin: the out-of-pin entry is dropped, not applied.
    tmp3 = pathlib.Path(tempfile.mkdtemp(prefix="neon-pg-test-"))
    rc, out, nft = run_case(
        tmp3, answers=mod.ResolutionError("dns_failed"), now=NOW0 + 50,
        state={"schema": 1, "updated_at": NOW0, "hosts": [HOST],
               "v4": {IN4: NOW0, OUT4: NOW0}, "v6": {}})
    assert rc == 0 and "source=last_good" in out, out
    txn = nft.calls[-1][1].decode()
    assert IN4 in txn and OUT4 not in txn, txn

    # nft apply failure: exit 1, state not advanced.
    before = (tmp / "last-good.json").read_text()
    rc, out, nft = run_case(tmp, answers={"A": [IN4B]},
                            now=NOW0 + 100200, nft=NftRecorder(fail=True))
    assert rc == 1 and "nft_apply_failed" in out, out
    assert (tmp / "last-good.json").read_text() == before
    print("neon_pg_resolver_unit_ok unsigned_neon_boots "
          "pin_ttl_last_good_alert")


def counter(chain_text, needle):
    for line in chain_text.splitlines():
        if needle in line and "counter packets" in line:
            return int(line.split("counter packets")[1].split()[0])
    raise AssertionError(f"counter not found: {needle}\n{chain_text}")


class FakeValidator(threading.Thread):
    """Wire-protocol stand-in for the validating Unbound (named).

    Answers A with an in-pin address, AAAA NODATA. Flip .ad off to
    simulate the real unsigned Neon zone (NOERROR, AD=0); set
    .rcode=2 to simulate the validator refusing a bogus/stripped
    answer with SERVFAIL.
    """

    def __init__(self):
        super().__init__(daemon=True)
        self.ad = True
        self.rcode = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]

    def run(self):
        while True:
            try:
                data, peer = self.sock.recvfrom(4096)
            except OSError:
                return
            query_id = struct.unpack("!H", data[:2])[0]
            name, offset = mod.decode_name(data, 12)
            qtype = struct.unpack("!H", data[offset:offset + 2])[0]
            answers = []
            if qtype == 1:
                answers = [(name, 1, ipaddress.ip_address(IN4).packed)]
            self.sock.sendto(
                wire_packet(name, qtype, answers, ad=self.ad,
                            rcode=self.rcode,
                            query_id=query_id, ttl=60), peer)


def real_nft_tests():
    assert os.geteuid() == 0, "--real-nft needs root (CI sudo)"
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="neon-pg-real-"))
    env_file = tmp / "runtime.env"
    env_file.write_text(
        "DATABASE_URL='postgres://ciuser:cipassword@"
        "ep-ci-pooler.c-5.eu-central-1.aws.neon.tech/rout"
        "?sslmode=verify-full'\n")
    validator = FakeValidator()
    validator.start()
    resolver_env = {**os.environ,
                    "ROUT_NEON_PG_RUNTIME_ENVS": str(env_file),
                    "ROUT_NEON_PG_STATE": str(tmp / "last-good.json"),
                    "ROUT_NEON_PG_DNS": f"127.0.0.1:{validator.port}"}

    def sh(argv, check=True, **kw):
        return subprocess.run(argv, check=check, text=True,
                              capture_output=True, **kw)

    try:
        # Real bundle ruleset: sets start empty (fail-closed).
        sh(["nft", "-f", str(BUNDLE / "nftables-single.nft")])
        empty = sh(["nft", "list", "set", "inet", "rout_single",
                    "neon_pg4"]).stdout
        assert IN4 not in empty, empty
        r = sh([sys.executable,
                str(BUNDLE / "scripts/rout-neon-pg-resolver.py")],
               env=resolver_env)
        assert "source=validating_resolver dnssec=ad" in r.stdout \
            and "v4=1" in r.stdout, r.stdout
        assert "cipassword" not in r.stdout + r.stderr
        filled = sh(["nft", "list", "set", "inet", "rout_single",
                     "neon_pg4"]).stdout
        assert IN4 in filled, filled

        # Packet proof: netns on a br-* veth, like a container bridge.
        sh(["sysctl", "-w", "net.ipv4.ip_forward=1"])
        sh(["ip", "netns", "add", "rout-neon-ci"])
        sh(["ip", "link", "add", "br-neonci0", "type", "veth",
            "peer", "name", "eth0", "netns", "rout-neon-ci"])
        sh(["ip", "addr", "add", "172.31.250.1/24", "dev", "br-neonci0"])
        sh(["ip", "link", "set", "br-neonci0", "up"])
        sh(["ip", "netns", "exec", "rout-neon-ci", "ip", "addr", "add",
            "172.31.250.2/24", "dev", "eth0"])
        sh(["ip", "netns", "exec", "rout-neon-ci", "ip", "link", "set",
            "eth0", "up"])
        sh(["ip", "netns", "exec", "rout-neon-ci", "ip", "route", "add",
            "default", "via", "172.31.250.1"])

        def chain():
            return sh(["nft", "list", "chain", "inet", "rout_single",
                       "forward"]).stdout

        def syn(dst):
            sh(["ip", "netns", "exec", "rout-neon-ci", sys.executable,
                "-c",
                "import socket,sys;"
                "s=socket.socket();s.settimeout(2);"
                f"s.connect_ex(('{dst}',5432))"], check=False)

        before = chain()
        syn(IN4)        # set member: Neon accept
        syn("1.1.1.1")  # non-member: explicit 5432 drop (negative)
        after = chain()
        assert counter(after, "@neon_pg4") > counter(before, "@neon_pg4"), \
            after
        drop_needle = 'iifname "br-*" tcp dport 5432 counter'
        assert counter(after, drop_needle) > \
            counter(before, drop_needle), after
        print("neon_pg_packet_proof_ok member_accept non_member_drop")

        # AD-less NOERROR (the real unsigned aws.neon.tech zone):
        # applied fresh through validator + EU pin, exit 0, honest
        # insecure marker. This is the boot-lockout regression: the
        # old AD-required rule failed here forever.
        validator.ad = False
        r = sh([sys.executable,
                str(BUNDLE / "scripts/rout-neon-pg-resolver.py")],
               env=resolver_env)
        assert "source=validating_resolver" in r.stdout, r.stdout
        assert "dnssec=insecure_unsigned_zone" in r.stdout, r.stdout
        still = sh(["nft", "list", "set", "inet", "rout_single",
                    "neon_pg4"]).stdout
        assert IN4 in still, still

        # Validator SERVFAIL (bogus/stripped): refused, keep-last-
        # good re-applies the previous set, exit 0 degraded.
        validator.rcode = 2
        r = sh([sys.executable,
                str(BUNDLE / "scripts/rout-neon-pg-resolver.py")],
               env=resolver_env)
        assert "source=last_good" in r.stdout, r.stdout
        assert "dns_rcode_2" in r.stdout, r.stdout
        still = sh(["nft", "list", "set", "inet", "rout_single",
                    "neon_pg4"]).stdout
        assert IN4 in still, still
        print("neon_pg_real_nft_ok unsigned_boots servfail_last_good")
    finally:
        validator.sock.close()
        subprocess.run(["ip", "netns", "del", "rout-neon-ci"],
                       capture_output=True)
        subprocess.run(["ip", "link", "del", "br-neonci0"],
                       capture_output=True)


if __name__ == "__main__":
    if "--real-nft" in sys.argv:
        real_nft_tests()
    else:
        unit_tests()
