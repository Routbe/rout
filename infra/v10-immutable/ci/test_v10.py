#!/usr/bin/env python3
"""Track H v10-immutable tests: real sockets, real TLS, real mutants.

Run: python3 -m unittest infra/v10-immutable/ci/test_v10.py
(or discover from repo root). No network beyond loopback, no
production target, throwaway CA material generated in a temp dir.

Proof classification (honest):
- egress proxy: REAL proxy code over REAL loopback sockets, REAL
  TLS tunnel end-to-end (upstream certificate reaches the client
  unchanged, payload absent from proxy decision log). DNS is an
  injected resolver (rebinding answers cannot be produced by a real
  resolver on demand) and the final dial is an injected connector
  that records the validated IPs, because a validated *global* IP
  cannot be a loopback test server. connect_pinned itself is tested
  against a real loopback listener separately.
- admin mTLS: REAL TLS 1.3 handshake with generated CA/certs
  mirroring Caddyfile.admin.example semantics (require_and_verify +
  CN allowlist). The YubiKey PIV hardware step is NOT simulated;
  PIV-RUNBOOK.md is the staging gate. A software key proves the
  TLS/policy half, never the non-exportability half.
- verify-node.sh: REAL script against fixture sysfs/proc trees.
  Staging VM execution remains the gate for the Infomaniak
  vTPM/Secure Boot claims.
- validator mutants: each mutation must make validate() fail.
"""

from __future__ import annotations

import io
import json
import os
import pathlib
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "egress-proxy"))
import proxy  # noqa: E402
import validate  # noqa: E402

GLOBAL_IP = "93.184.216.34"  # example.com A record shape; never dialed


def fake_resolver(answers, calls=None):
    def resolve(host, port, proto=0):
        if calls is not None:
            calls.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))
                for ip in answers]
    return resolve


class TestAuthorityParsing(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(
            proxy.parse_connect_authority("api.brevo.com:443"),
            ("api.brevo.com", 443))

    def test_refused_authorities(self):
        bad = [
            "169.254.169.254:443",      # metadata IP literal
            "10.20.0.21:443",           # internal DB IP literal
            "[::1]:443",                # v6 loopback literal
            "api.brevo.com:80",         # non-443
            "api.brevo.com:8443",
            "*.brevo.com:443",          # wildcard
            "api.brevo.com.:443",       # trailing dot
            "API.BREVO.COM:443",        # case games
            "api_brevo.com:443",        # underscore
            "user@api.brevo.com:443",   # userinfo
            "api.brevo.com/path:443",
            "localhost:443",            # single label
            "api..brevo.com:443",
            "-api.brevo.com:443",
            "api.brevo.com",            # no port
            "api.brevo.com:https",
        ]
        for authority in bad:
            with self.subTest(authority=authority):
                with self.assertRaises(proxy.Refused):
                    proxy.parse_connect_authority(authority)


class TestResolvePinned(unittest.TestCase):
    def test_global_answer_pinned(self):
        calls = []
        ips = proxy.resolve_pinned(
            "api.brevo.com", 443, fake_resolver([GLOBAL_IP], calls))
        self.assertEqual(ips, [GLOBAL_IP])
        self.assertEqual(calls, ["api.brevo.com"])  # resolved once

    def test_rebinding_answers_refused(self):
        cases = {
            "loopback": ["127.0.0.1"],
            "private": ["10.20.0.21"],
            "metadata": ["169.254.169.254"],
            "cgnat": ["100.64.0.1"],
            "link-local v6": ["fe80::1"],
            "ula": ["fd00::1"],
            "mixed public+private (rebinding)": [GLOBAL_IP, "10.0.0.1"],
            "mixed private+public": ["192.168.1.1", GLOBAL_IP],
            "documentation range": ["203.0.113.9"],
            "empty": [],
        }
        for name, answers in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(proxy.Refused):
                    proxy.resolve_pinned("evil.example", 443,
                                         fake_resolver(answers))


class TestAllowlistLoad(unittest.TestCase):
    def _load(self, obj):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False) as fh:
            json.dump(obj, fh)
            path = fh.name
        try:
            return proxy.load_allowlist(path)
        finally:
            os.unlink(path)

    def test_example_loads(self):
        allow = proxy.load_allowlist(
            str(ROOT / "egress-proxy" / "allowlist.example.json"))
        self.assertEqual(allow["rout-public"], frozenset())
        self.assertIn(("api.brevo.com", 443), allow["rout-mail-worker"])

    def test_wildcard_and_port_refused_at_load(self):
        for obj in ({"c": ["*.brevo.com:443"]},
                    {"c": ["api.brevo.com:80"]},
                    {"c": ["10.0.0.1:443"]},
                    {}):
            with self.subTest(obj=obj):
                with self.assertRaises((ValueError, proxy.Refused)):
                    self._load(obj)


def make_ca_and_certs(work: pathlib.Path):
    """Throwaway CA + server + client certs via openssl (real X.509)."""
    def run(*args):
        subprocess.run(["openssl", *args], check=True,
                       capture_output=True, cwd=work)
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", "ca.key", "-out", "ca.crt", "-days", "2",
        "-subj", "/CN=rout-v10-test-ca")
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", "rogue-ca.key", "-out", "rogue-ca.crt", "-days", "2",
        "-subj", "/CN=rogue-ca")
    certs = {}
    for name, cn, san in [
            ("upstream", "api.brevo.com", "DNS:api.brevo.com"),
            ("proxy", "egress-proxy", "IP:127.0.0.1"),
            ("admin-edge", "10.20.0.13", "IP:127.0.0.1"),
            ("client-mail", "rout-mail-worker", None),
            ("client-public", "rout-public", None),
            ("client-rogue", "rout-mail-worker", None)]:
        ca = "rogue-ca" if name == "client-rogue" else "ca"
        run("req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", f"{name}.key", "-out", f"{name}.csr",
            "-subj", f"/CN={cn}")
        args = ["x509", "-req", "-in", f"{name}.csr",
                "-CA", f"{ca}.crt", "-CAkey", f"{ca}.key",
                "-CAcreateserial", "-out", f"{name}.crt", "-days", "2"]
        if san:
            ext = work / f"{name}.ext"
            ext.write_text(f"subjectAltName={san}\n")
            args += ["-extfile", str(ext)]
        run(*args)
        certs[name] = (str(work / f"{name}.crt"), str(work / f"{name}.key"))
    return str(work / "ca.crt"), certs


class TlsEchoUpstream(threading.Thread):
    """TLS server that echoes one line; proves tunnel opacity."""

    def __init__(self, cert, key):
        super().__init__(daemon=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.ctx = ctx
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.received = b""

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                tls = self.ctx.wrap_socket(conn, server_side=True)
                data = tls.recv(4096)
                self.received += data
                tls.sendall(b"echo:" + data)
                tls.close()
            except (ssl.SSLError, OSError):
                pass


class TestProxyTunnel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = pathlib.Path(tempfile.mkdtemp(prefix="v10-proxy-"))
        cls.ca, cls.certs = make_ca_and_certs(cls.work)
        cls.upstream = TlsEchoUpstream(*cls.certs["upstream"])
        cls.upstream.start()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.work, ignore_errors=True)

    def _proxy(self, allowlist, answers=(GLOBAL_IP,)):
        dialed = []

        def connector(ips, port):
            dialed.append((list(ips), port))
            return socket.create_connection(
                ("127.0.0.1", self.upstream.port), timeout=5)

        log = io.StringIO()
        p = proxy.Proxy(allowlist, resolver=fake_resolver(list(answers)),
                        connector=connector, log=log)
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]

        def accept_loop():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                threading.Thread(
                    target=p.handle, args=(conn, "rout-mail-worker"),
                    daemon=True).start()
        threading.Thread(target=accept_loop, daemon=True).start()
        self.addCleanup(srv.close)
        return p, port, dialed, log

    def test_connect_tunnel_is_opaque_and_pinned(self):
        allow = {"rout-mail-worker": frozenset({("api.brevo.com", 443)})}
        p, port, dialed, log = self._proxy(allow)
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        raw.sendall(b"CONNECT api.brevo.com:443 HTTP/1.1\r\n"
                    b"Host: api.brevo.com:443\r\n\r\n")
        resp = raw.recv(4096)
        self.assertIn(b"200", resp)
        # Connector received exactly the validated global IP.
        self.assertEqual(dialed, [([GLOBAL_IP], 443)])
        # Real TLS through the tunnel, validated against upstream SAN:
        # if the proxy terminated TLS, this handshake would present
        # the proxy's certificate and hostname verification would fail.
        ctx = ssl.create_default_context(cafile=self.ca)
        tls = ctx.wrap_socket(raw, server_hostname="api.brevo.com")
        secret = b"payload-must-not-appear-in-proxy-log"
        tls.sendall(secret)
        self.assertEqual(tls.recv(4096), b"echo:" + secret)
        tls.close()
        self.assertNotIn(secret.decode(), log.getvalue())
        self.assertEqual(p.decisions[-1]["decision"], "allow")

    def test_refusals_over_the_wire(self):
        allow = {"rout-mail-worker": frozenset({("api.brevo.com", 443)})}
        cases = [
            (b"CONNECT evil.example:443 HTTP/1.1\r\n\r\n", b"403"),
            (b"CONNECT api.brevo.com:80 HTTP/1.1\r\n\r\n", b"403"),
            (b"CONNECT 169.254.169.254:443 HTTP/1.1\r\n\r\n", b"403"),
            (b"GET http://api.brevo.com/ HTTP/1.1\r\n\r\n", b"405"),
            (b"CONNECT api.brevo.com:443 HTTP/1.1\r\n\r\nPAYLOAD", b"400"),
        ]
        for request, want in cases:
            with self.subTest(request=request[:40]):
                _p, port, dialed, _log = self._proxy(allow)
                raw = socket.create_connection(("127.0.0.1", port),
                                               timeout=5)
                raw.sendall(request)
                resp = raw.recv(4096)
                self.assertIn(want, resp)
                self.assertEqual(dialed, [])  # never dialed upstream
                raw.close()

    def test_rebinding_answer_refused_over_the_wire(self):
        allow = {"rout-mail-worker": frozenset({("api.brevo.com", 443)})}
        _p, port, dialed, _log = self._proxy(
            allow, answers=(GLOBAL_IP, "10.20.0.21"))
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        raw.sendall(b"CONNECT api.brevo.com:443 HTTP/1.1\r\n\r\n")
        self.assertIn(b"403", raw.recv(4096))
        self.assertEqual(dialed, [])
        raw.close()

    def test_connect_pinned_real_socket(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        conn = proxy.connect_pinned(["127.0.0.1"], port)
        accepted, _ = srv.accept()
        conn.sendall(b"ping")
        self.assertEqual(accepted.recv(4), b"ping")
        conn.close(); accepted.close(); srv.close()


class TestAdminMtls(unittest.TestCase):
    """Mirror of Caddyfile.admin.example: require_and_verify + CN pin."""

    @classmethod
    def setUpClass(cls):
        cls.work = pathlib.Path(tempfile.mkdtemp(prefix="v10-mtls-"))
        cls.ca, cls.certs = make_ca_and_certs(cls.work)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(*cls.certs["admin-edge"])
        ctx.load_verify_locations(cafile=cls.ca)
        ctx.verify_mode = ssl.CERT_REQUIRED
        cls.ctx = ctx
        cls.allowed_cn = {"rout-mail-worker"}  # stand-in operator CN
        cls.srv = socket.socket()
        cls.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        cls.srv.bind(("127.0.0.1", 0))
        cls.srv.listen(5)
        cls.port = cls.srv.getsockname()[1]
        cls.verdicts = []
        threading.Thread(target=cls._accept, daemon=True).start()

    @classmethod
    def _accept(cls):
        while True:
            try:
                conn, _ = cls.srv.accept()
            except OSError:
                return
            try:
                tls = cls.ctx.wrap_socket(conn, server_side=True)
                cn = proxy.client_cn(tls)
                if cn not in cls.allowed_cn:
                    cls.verdicts.append(("refuse-cn", cn))
                    tls.sendall(b"403")
                else:
                    cls.verdicts.append(("allow", cn))
                    tls.sendall(b"200 admin")
                tls.close()
            except (ssl.SSLError, OSError, proxy.Refused) as exc:
                cls.verdicts.append(("refuse-tls", type(exc).__name__))

    def _client(self, cert_name=None):
        ctx = ssl.create_default_context(cafile=self.ca)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        if cert_name:
            ctx.load_cert_chain(*self.certs[cert_name])
        raw = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        return ctx.wrap_socket(raw, server_hostname="127.0.0.1")

    def test_valid_operator_cert_accepted(self):
        tls = self._client("client-mail")
        self.assertEqual(tls.recv(64), b"200 admin")
        tls.close()

    def test_no_cert_refused(self):
        with self.assertRaises((ssl.SSLError, OSError)):
            tls = self._client(None)
            tls.recv(64)

    def test_rogue_ca_cert_refused(self):
        with self.assertRaises((ssl.SSLError, OSError)):
            tls = self._client("client-rogue")
            tls.recv(64)

    def test_wrong_cn_refused(self):
        tls = self._client("client-public")
        self.assertEqual(tls.recv(64), b"403")
        tls.close()


class TestVerifyNode(unittest.TestCase):
    def _fixture(self, sb=1, setup=0, tpm=True, pcr7="ab" * 32,
                 cmdline="roothash=deadbeef panic-on-corruption",
                 mounts="/dev/mapper/root-verity / erofs ro,relatime 0 0\n",
                 sshd=False):
        work = pathlib.Path(tempfile.mkdtemp(prefix="v10-verify-"))
        self.addCleanup(shutil.rmtree, work, True)
        efivars = work / "sys/firmware/efi/efivars"
        efivars.mkdir(parents=True)
        guid = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
        (efivars / f"SecureBoot-{guid}").write_bytes(b"\x07\x00\x00\x00" + bytes([sb]))
        (efivars / f"SetupMode-{guid}").write_bytes(b"\x07\x00\x00\x00" + bytes([setup]))
        if tpm:
            (work / "dev").mkdir()
            (work / "dev/tpmrm0").touch()
        pcr_dir = work / "sys/class/tpm/tpm0/pcr-sha256"
        pcr_dir.mkdir(parents=True)
        for i in (0, 2, 4, 11):
            (pcr_dir / str(i)).write_text("cd" * 32)
        (pcr_dir / "7").write_text(pcr7)
        (work / "proc").mkdir()
        (work / "proc/cmdline").write_text(cmdline)
        (work / "proc/mounts").write_text(mounts)
        if sshd:
            (work / "usr/sbin").mkdir(parents=True)
            (work / "usr/sbin/sshd").touch()
        return work

    def _run(self, work, env_extra=None):
        env = dict(os.environ, ROUT_VERIFY_ROOT=str(work))
        env.update(env_extra or {})
        proc = subprocess.run(
            ["bash", str(ROOT / "staging/verify-node.sh")],
            capture_output=True, text=True, env=env)
        return proc.returncode, json.loads(proc.stdout)

    def test_good_node_passes(self):
        code, out = self._run(self._fixture(),
                              {"EXPECTED_ROOT_HASH": "deadbeef"})
        self.assertEqual(code, 0, out)
        self.assertEqual(out["verdict"], "pass")

    def test_each_failure_is_caught(self):
        cases = {
            "secure boot off": dict(sb=0),
            "setup mode open": dict(setup=1),
            "no vtpm": dict(tpm=False),
            "pcr7 zero": dict(pcr7="00" * 32),
            "no roothash": dict(cmdline="quiet"),
            "no panic-on-corruption": dict(cmdline="roothash=deadbeef"),
            "root rw": dict(mounts="/dev/mapper/root-verity / erofs rw 0 0\n"),
            "root not verity": dict(mounts="/dev/vda2 / ext4 ro 0 0\n"),
            "sshd present": dict(sshd=True),
        }
        for name, kw in cases.items():
            with self.subTest(name=name):
                code, out = self._run(self._fixture(**kw))
                self.assertEqual(code, 1)
                self.assertEqual(out["verdict"], "fail")

    def test_roothash_mismatch_caught(self):
        code, _out = self._run(self._fixture(),
                               {"EXPECTED_ROOT_HASH": "other"})
        self.assertEqual(code, 1)


class TestValidatorMutants(unittest.TestCase):
    def _mutated(self, relpath, old, new):
        work = pathlib.Path(tempfile.mkdtemp(prefix="v10-mutant-"))
        self.addCleanup(shutil.rmtree, work, True)
        shutil.copytree(ROOT, work / "v10",
                        ignore=shutil.ignore_patterns("__pycache__"))
        target = work / "v10" / relpath
        text = target.read_text()
        self.assertIn(old, text, f"mutant anchor missing in {relpath}")
        target.write_text(text.replace(old, new, 1))
        return work / "v10"

    def test_unmutated_passes(self):
        self.assertTrue(validate.validate(ROOT))

    def test_mutants_fail(self):
        mutants = [
            ("db egress opened", "nft/db-identity.nft",
             "    counter drop\n  }\n}\n",
             "    tcp dport 443 accept\n    counter drop\n  }\n}\n"),
            ("id internet egress", "nft/id.nft",
             "    counter drop\n  }\n}\n",
             "    tcp dport 443 accept\n    counter drop\n  }\n}\n"),
            ("public to db-identity", "nft/public.nft",
             "ip daddr 10.20.0.22 tcp dport 5432",
             "ip daddr 10.20.0.21 tcp dport 5432"),
            ("policy accept", "nft/admin.nft",
             "policy drop", "policy accept"),
            ("flush ruleset", "nft/public.nft",
             "table inet rout_v10_public",
             "flush ruleset\ntable inet rout_v10_public"),
            ("secureboot off", "mkosi/id/mkosi.conf",
             "SecureBoot=yes", "SecureBoot=no"),
            ("verity off", "mkosi/admin/mkosi.conf",
             "Verity=yes", "Verity=no"),
            ("pcr signing off", "mkosi/public/mkosi.conf",
             "SignExpectedPcr=yes", "SignExpectedPcr=no"),
            ("ssh on", "mkosi/id/mkosi.conf", "Ssh=no", "Ssh=yes"),
            ("autologin on", "mkosi/id/mkosi.conf",
             "Autologin=no", "Autologin=yes"),
            ("handwritten roothash", "mkosi/id/mkosi.conf",
             "lockdown=confidentiality",
             "roothash=abc lockdown=confidentiality"),
            ("verity sig partition dropped",
             "mkosi/id/mkosi.repart/30-root-verity-sig.conf",
             "Verity=signature", "Verity=hash"),
            ("var unencrypted", "mkosi/id/mkosi.repart/40-var.conf",
             "Encrypt=tpm2", "Encrypt=off"),
            ("wg full tunnel", "admin-edge/wg-admin.conf.example",
             "AllowedIPs = 10.20.1.11/32", "AllowedIPs = 0.0.0.0/0"),
            ("mtls optional", "admin-edge/Caddyfile.admin.example",
             "mode require_and_verify", "mode verify_if_given"),
            ("proxy plaintext in unit",
             "egress-proxy/rout-egress-proxy.service",
             "--mtls-cert", "--allow-plaintext-clients --mtls-cert"),
            ("sequence drift", "topology.json",
             '"admin",\n    "id",\n    "public"',
             '"public",\n    "id",\n    "admin"'),
        ]
        for name, rel, old, new in mutants:
            with self.subTest(name=name):
                root = self._mutated(rel, old, new)
                with self.assertRaises(AssertionError):
                    validate.validate(root)


if __name__ == "__main__":
    unittest.main(verbosity=2)
