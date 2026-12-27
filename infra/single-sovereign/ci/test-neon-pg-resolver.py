#!/usr/bin/env python3
"""Tests for rout-neon-pg-resolver.py.

Default mode (no root): real resolver logic with injected DNS answers
and a recording nft runner -- the boundary stubs are named, the
parsing/validation/last-good/grace logic under test is the real code.
Asserts the atomic shape (one transaction: flush both sets + add),
keep-last-good on DNS failure (never a flush-only transaction),
fail-closed with no last-good (nft never invoked), rebinding refusal
(non-global answer), config refusal (non-Neon host, non-5432 port),
rotation grace, host-change grace cut, and that credentials/hostname
never reach stdout or state.

--real-nft mode (CI, root): real nft binary + real getaddrinfo
against a /etc/hosts fixture (ci-pooler.neon.tech -> 1.1.1.1, named
fixture, no external DNS dependence), the real bundle ruleset, and a
real packet proof from a netns on a br-* veth: SYN to the set member
on 5432 increments the neon accept counter, SYN to a non-member
increments the explicit 5432 drop counter. Then the hosts entry is
removed and DNS pointed at a dead nameserver: keep-last-good, set
contents unchanged, exit 0, source=last_good.
"""
import importlib.util
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
BUNDLE = HERE.parent
spec = importlib.util.spec_from_file_location(
    "rout_neon_pg_resolver", BUNDLE / "scripts/rout-neon-pg-resolver.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

HOST = "ep-ci-pooler.eu-central-1.aws.neon.tech"
URL = f"postgres://ciuser:cipassword@{HOST}/rout?sslmode=require"


def fake_dns(answers):
    def getaddrinfo(host, port, family, socktype):
        if isinstance(answers, Exception):
            raise answers
        out = []
        for ip in answers:
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            out.append((fam, socktype, 6, "", (ip, port)))
        return out
    return getaddrinfo


class NftRecorder:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def __call__(self, argv, input=None, capture_output=True, timeout=None):
        self.calls.append((argv, input))
        return subprocess.CompletedProcess(
            argv, 1 if self.fail else 0, b"", b"")


def run_case(tmp, url=URL, answers=("203.0.113.7",), now=1000,
             nft=None, state=None):
    # 203.0.113.0/24 is documentation space (not global): use a real
    # global fixture address instead in callers below.
    env = tmp / "runtime.env"
    env.write_text(f"DATABASE_URL='{url}'\n")
    mod.RUNTIME_ENVS = [str(env)]
    mod.STATE_FILE = tmp / "last-good.json"
    if state is not None:
        mod.STATE_FILE.write_text(json.dumps(state))
    nft = nft or NftRecorder()
    import io
    import contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = mod.main(now=now, getaddrinfo=fake_dns(answers), run=nft)
    return rc, buf.getvalue(), nft


def unit_tests():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="neon-pg-test-"))
    # Happy path: one atomic transaction, flush+add both families.
    rc, out, nft = run_case(
        tmp, answers=("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"))
    assert rc == 0, out
    assert "source=dns v4=1 v6=1" in out, out
    assert "cipassword" not in out and HOST not in out, out
    assert [c[0][1] for c in nft.calls] == ["-c", "-f"], nft.calls
    txn = nft.calls[1][1].decode()
    assert txn.count("flush set inet rout_single neon_pg") == 2, txn
    assert "add element inet rout_single neon_pg4 { 93.184.216.34 }" in txn
    assert "neon_pg6 { 2606:2800:220:1:248:1893:25c8:1946 }" in txn
    state = json.loads((tmp / "last-good.json").read_text())
    assert state["hosts"] == [HOST]
    assert "cipassword" not in json.dumps(state)
    assert oct((tmp / "last-good.json").stat().st_mode)[-3:] == "600"

    # DNS failure with last-good: re-apply last-good, never flush-only.
    rc, out, nft = run_case(tmp, answers=socket.gaierror("nxdomain"),
                            now=1100)
    assert rc == 0 and "source=last_good" in out, out
    txn = nft.calls[-1][1].decode()
    assert "93.184.216.34" in txn and "add element" in txn, txn

    # DNS failure, no last-good: fail-closed, nft never invoked.
    tmp2 = pathlib.Path(tempfile.mkdtemp(prefix="neon-pg-test-"))
    rc, out, nft = run_case(tmp2, answers=socket.gaierror("nxdomain"))
    assert rc == 1 and "no_last_good" in out, out
    assert nft.calls == [], nft.calls

    # Rebinding: private address in answer refused, last-good kept.
    rc, out, nft = run_case(tmp, answers=("10.0.0.5",), now=1200)
    assert rc == 0 and "dns_non_global_address" in out, out
    assert "10.0.0.5" not in nft.calls[-1][1].decode()

    # Config refusals: non-Neon host and non-5432 port never touch nft.
    for bad in (f"postgres://u:p@db.example.com/rout",
                f"postgres://u:p@{HOST}:6432/rout"):
        rc, out, nft = run_case(tmp, url=bad, now=1300)
        assert rc == 1 and "reason=config_" in out, out
        assert nft.calls == [], nft.calls

    # Rotation grace: previous address retained within grace, dropped
    # after grace, and never retained across a host change.
    rc, out, nft = run_case(tmp, answers=("93.184.216.35",), now=1400)
    txn = nft.calls[-1][1].decode()
    assert "93.184.216.34" in txn and "93.184.216.35" in txn, txn
    rc, out, nft = run_case(tmp, answers=("93.184.216.36",), now=100000)
    txn = nft.calls[-1][1].decode()
    assert "93.184.216.34" not in txn and "93.184.216.36" in txn, txn
    other = URL.replace("ep-ci-pooler", "ep-other-pooler")
    rc, out, nft = run_case(tmp, url=other,
                            answers=("93.184.216.37",), now=100100)
    txn = nft.calls[-1][1].decode()
    assert "93.184.216.36" not in txn and "93.184.216.37" in txn, txn

    # nft apply failure: exit 1, state not advanced.
    before = (tmp / "last-good.json").read_text()
    rc, out, nft = run_case(tmp, answers=("93.184.216.38",), now=100200,
                            nft=NftRecorder(fail=True))
    assert rc == 1 and "nft_apply_failed" in out, out
    assert (tmp / "last-good.json").read_text() == before
    print("neon_pg_resolver_unit_ok")


def counter(chain_text, needle):
    for line in chain_text.splitlines():
        if needle in line and "counter packets" in line:
            return int(line.split("counter packets")[1].split()[0])
    raise AssertionError(f"counter not found: {needle}\n{chain_text}")


def real_nft_tests():
    assert os.geteuid() == 0, "--real-nft needs root (CI sudo)"
    hosts_path = pathlib.Path("/etc/hosts")
    hosts_before = hosts_path.read_bytes()
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="neon-pg-real-"))
    env_file = tmp / "runtime.env"
    env_file.write_text(
        "DATABASE_URL='postgres://ciuser:cipassword@"
        "ci-pooler.neon.tech/rout?sslmode=require'\n")
    resolver_env = {**os.environ,
                    "ROUT_NEON_PG_RUNTIME_ENVS": str(env_file),
                    "ROUT_NEON_PG_STATE": str(tmp / "last-good.json")}

    def sh(argv, check=True, **kw):
        return subprocess.run(argv, check=check, text=True,
                              capture_output=True, **kw)

    try:
        # Fixture DNS: deterministic, no external resolver involved.
        with hosts_path.open("a") as f:
            f.write("1.1.1.1 ci-pooler.neon.tech\n")
        # Real bundle ruleset: sets start empty (fail-closed).
        sh(["nft", "-f", str(BUNDLE / "nftables-single.nft")])
        empty = sh(["nft", "list", "set", "inet", "rout_single",
                    "neon_pg4"]).stdout
        assert "1.1.1.1" not in empty, empty
        r = sh([sys.executable,
                str(BUNDLE / "scripts/rout-neon-pg-resolver.py")],
               env=resolver_env)
        assert "source=dns v4=1" in r.stdout, r.stdout
        assert "cipassword" not in r.stdout + r.stderr
        filled = sh(["nft", "list", "set", "inet", "rout_single",
                     "neon_pg4"]).stdout
        assert "1.1.1.1" in filled, filled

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
        syn("1.1.1.1")   # set member: Neon accept
        syn("1.0.0.1")   # non-member: explicit 5432 drop (negative)
        after = chain()
        assert counter(after, "@neon_pg4") > counter(before, "@neon_pg4"), \
            after
        # nft renders the drop as: iifname "br-*" tcp dport 5432
        # counter packets N bytes M drop
        drop_needle = 'iifname "br-*" tcp dport 5432 counter'
        assert counter(after, drop_needle) > \
            counter(before, drop_needle), after
        print("neon_pg_packet_proof_ok member_accept non_member_drop")

        # DNS failure: fixture removed AND resolver pointed at a dead
        # nameserver (ci-pooler.neon.tech wildcard-resolves publicly,
        # so NXDOMAIN alone is not a failure). Keep-last-good must
        # re-apply the previous set instead of flushing it.
        hosts_path.write_bytes(hosts_before)
        resolv_path = pathlib.Path("/etc/resolv.conf")
        resolv_before = resolv_path.read_bytes()
        try:
            resolv_path.write_text("nameserver 127.0.0.1\n")
            r = sh([sys.executable,
                    str(BUNDLE / "scripts/rout-neon-pg-resolver.py")],
                   env={**resolver_env,
                        "RES_OPTIONS": "attempts:1 timeout:1"})
        finally:
            resolv_path.write_bytes(resolv_before)
        assert "source=last_good" in r.stdout, r.stdout
        still = sh(["nft", "list", "set", "inet", "rout_single",
                    "neon_pg4"]).stdout
        assert "1.1.1.1" in still, still
        print("neon_pg_real_nft_ok dns_failure_keep_last_good")
    finally:
        hosts_path.write_bytes(hosts_before)
        subprocess.run(["ip", "netns", "del", "rout-neon-ci"],
                       capture_output=True)
        subprocess.run(["ip", "link", "del", "br-neonci0"],
                       capture_output=True)


if __name__ == "__main__":
    if "--real-nft" in sys.argv:
        real_nft_tests()
    else:
        unit_tests()
