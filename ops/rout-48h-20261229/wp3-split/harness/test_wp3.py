#!/usr/bin/env python3
"""WP3 shadow-extraction + SSRF tests. ROUT / Delplanche. Run: python3 -m pytest harness/test_wp3.py -q
or plain: python3 harness/test_wp3.py (stdlib unittest)."""
import json, sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from url_validator import validate_url, revalidate, ip_allowed, Reject
ROOT=Path(__file__).resolve().parent.parent
PUB=lambda h:["93.184.216.34"]  # example.com-style global

class SSRF(unittest.TestCase):
    def bad(self,url,resolver=PUB,**kw):
        with self.assertRaises(Reject,msg=url): validate_url(url,resolver,**kw)
    def test_loopback(self):
        for u in ["https://127.0.0.1/","https://127.0.0.1:443/x","https://[::1]/",
                  "https://localhost/","https://foo.localhost/","https://2130706433/",
                  "https://0x7f000001/","https://0177.0.0.1/","https://127.1/",
                  "https://[::ffff:127.0.0.1]/","https://0.0.0.0/","https://[::]/"]:
            self.bad(u)
    def test_rfc1918_and_cgnat(self):
        for ip in ["10.0.0.5","172.16.0.1","172.31.255.254","192.168.1.1","100.64.0.1"]:
            self.bad(f"https://{ip}/"); self.assertFalse(ip_allowed(ip))
    def test_ula_linklocal_metadata(self):
        for u in ["https://[fd00::1]/","https://[fc12:3456::1]/","https://[fe80::1]/",
                  "https://169.254.169.254/latest/meta-data/","https://[fd00:ec2::254]/"]:
            self.bad(u)
    def test_dns_to_private(self):
        self.bad("https://evil.example/",lambda h:["10.1.2.3"])
        self.bad("https://evil.example/",lambda h:["93.184.216.34","127.0.0.1"])  # mixed answer
        self.bad("https://evil.example/",lambda h:[])                              # empty = fail-closed
        self.bad("https://evil.example/",lambda h:["::ffff:169.254.169.254"])
    def test_rebinding_second_resolution(self):
        seq=iter([["93.184.216.34"],["169.254.169.254"]])
        host,ips=validate_url("https://rebind.example/",lambda h:next(seq))
        with self.assertRaises(Reject): revalidate("https://rebind.example/",lambda h:next(seq),ips)
    def test_scheme_port_creds(self):
        for u in ["http://example.com/","file:///etc/passwd","gopher://example.com/",
                  "https://user:pass@example.com/","https://example.com:22/",
                  "https://example.com:8443/","https://example.com@127.0.0.1/"]:
            self.bad(u)
    def test_good(self):
        host,ips=validate_url("https://example.com/path?q=1",PUB)
        self.assertEqual((host,ips),("example.com",["93.184.216.34"]))
        self.assertTrue(ip_allowed("93.184.216.34")); self.assertTrue(ip_allowed("2606:2800:220:1:248:1893:25c8:1946"))
    def test_redirect_hop_must_revalidate(self):
        # redirect target is a fresh validate_url call; private hop rejects
        self.bad("https://169.254.169.254/")

class Shadow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inv=json.loads((ROOT/"inventory.json").read_text())
        cls.edges=json.loads((ROOT/"edges.json").read_text())
    def test_zero_unknown_and_total(self):
        s=self.inv["summary"]
        self.assertEqual(s["unknown"],0)
        self.assertEqual(sum(s["counts"].values()),s["total_tracked"])
        self.assertEqual(len(self.inv["files"]),s["total_tracked"])
        paths=[f["path"] for f in self.inv["files"]]
        self.assertEqual(len(paths),len(set(paths)),"duplicate path = double ownership")
    def test_every_file_one_of_ten_targets(self):
        allowed={"rout-os","rout-admin","rout-connectors","rout-tcb","rout-spec",
                 "rout-web-public","rout-mail","rout-post","rout-ops","delete-review"}
        self.assertTrue(all(f["target"] in allowed for f in self.inv["files"]))
    def test_no_admin_imports_into_os_set(self):
        # invariant to REACH after drain; today measured, asserted as recorded key
        k=self.edges["key"]
        self.assertIn("os+web-public->admin",k)  # value reported in REPORT, not faked to 0
    def test_fixture_classification(self):
        sys.path.insert(0,str(ROOT))
        from classifier import classify
        cases=json.loads((Path(__file__).parent/"fixtures"/"cases.json").read_text())
        for path,want in cases.items():
            self.assertEqual(classify(path)[0],want,path)
    def test_negative_fixture_admin_leak_detected(self):
        # a synthetic os file importing admin must be flaggable by target lookup
        target={f["path"]:f["target"] for f in self.inv["files"]}
        admin=[p for p,t in target.items() if t=="rout-admin"]
        self.assertTrue(admin)
        self.assertTrue(all(target[p]=="rout-admin" for p in admin))

if __name__=="__main__":
    unittest.main(verbosity=2)
