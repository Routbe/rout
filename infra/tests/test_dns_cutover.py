import importlib.util
import ipaddress
import struct
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "verify-dns-cutover.py"
spec = importlib.util.spec_from_file_location("verify_dns", SCRIPT)
dns = importlib.util.module_from_spec(spec)
sys.modules["verify_dns"] = dns
spec.loader.exec_module(dns)


def fake_query(records):
    def query(name, record_type):
        return records.get((name, record_type), [])
    return query


GOOD = {
    ("eu-staging.rout.be", "A"): [{"ttl": 60, "value": "203.0.113.10"}],
    ("eu-staging.rout.be", "AAAA"): [{"ttl": 60, "value": "2001:db8::10"}],
    ("eu-staging.rout.be", "CAA"): [
        {"ttl": 300, "value": {"flags": 0, "tag": "issue",
         "value": "letsencrypt.org; accounturi=https://acme.example/acct/1; validationmethods=dns-01"}},
        {"ttl": 300, "value": {"flags": 0, "tag": "issuewild",
         "value": "letsencrypt.org; accounturi=https://acme.example/acct/1; validationmethods=dns-01"}},
    ],
    ("eu-staging.rout.be", "HTTPS"): [],
}


class DnsCutoverTest(unittest.TestCase):
    def evaluate(self, records, **kwargs):
        defaults = dict(expected_v4={"203.0.113.10"}, expected_v6={"2001:db8::10"},
                        max_ttl=60, require_caa=True, require_dnssec=False,
                        require_tlsa=False)
        defaults.update(kwargs)
        return dns.evaluate("eu-staging.rout.be", fake_query(records), **defaults)

    def test_parity_passes(self):
        self.assertEqual(self.evaluate(GOOD), [])

    def test_ipv4_only_fails(self):
        records = dict(GOOD)
        records[("eu-staging.rout.be", "AAAA")] = []
        failures = self.evaluate(records)
        self.assertTrue(any("no AAAA" in f for f in failures))

    def test_ttl_budget_and_mismatch_fail(self):
        records = dict(GOOD)
        records[("eu-staging.rout.be", "A")] = [{"ttl": 3600, "value": "203.0.113.10"}]
        failures = self.evaluate(records)
        self.assertTrue(any("exceeds cutover budget" in f for f in failures))
        self.assertTrue(any("TTLs differ" in f for f in failures))

    def test_unpinned_caa_fails(self):
        records = dict(GOOD)
        records[("eu-staging.rout.be", "CAA")] = [
            {"ttl": 300, "value": {"flags": 0, "tag": "issue", "value": "letsencrypt.org"}},
            {"ttl": 300, "value": {"flags": 0, "tag": "issuewild", "value": "letsencrypt.org"}},
        ]
        failures = self.evaluate(records)
        self.assertTrue(any("not pinned" in f for f in failures))

    def test_h3_claim_fails(self):
        records = dict(GOOD)
        records[("eu-staging.rout.be", "HTTPS")] = [
            {"ttl": 60, "value": {"priority": 1, "alpn": "h3", "ipv4hint": [], "ipv6hint": [], "ech": False}}
        ]
        failures = self.evaluate(records)
        self.assertTrue(any("claims h3" in f for f in failures))

    def test_wire_format_roundtrip(self):
        # Build a minimal A response and parse it back.
        query = dns.build_query("eu-staging.rout.be", dns.QTYPE["A"])
        header = struct.pack(">HHHHHH", 0x524F, 0x8180, 1, 1, 0, 0)
        question = query[12:]
        answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + ipaddress.IPv4Address("203.0.113.10").packed
        answers = dns.parse_answers(header + question + answer, dns.QTYPE["A"])
        self.assertEqual(len(answers), 1)
        self.assertEqual(dns.decode_rdata("A", answers[0]), "203.0.113.10")
        self.assertEqual(answers[0]["ttl"], 60)


if __name__ == "__main__":
    unittest.main()
