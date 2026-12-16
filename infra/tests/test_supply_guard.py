"""Supply guard: banned hosts stay out of src/, hits are detected."""
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "supply_guard", ROOT / "infra" / "scripts" / "supply-guard.py")
guard = importlib.util.module_from_spec(spec)
sys.modules["supply_guard"] = guard
spec.loader.exec_module(guard)


class SupplyGuardTest(unittest.TestCase):
    def test_repo_src_is_clean(self):
        self.assertEqual(guard.scan(ROOT), [])

    def test_hit_is_detected_with_location(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            src.mkdir()
            (src / "x.ts").write_text(
                'fetch("https://dns.google/resolve");\n'
                'fetch("https://cloudflare-dns.com/dns-query");\n')
            hits = guard.scan(Path(tmp))
            self.assertEqual(len(hits), 2)
            self.assertIn("src/x.ts:1", hits[0])

    def test_tests_may_name_banned_hosts(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            src.mkdir()
            (src / "x.test.ts").write_text('expect(url).not.toContain("dns.google");')
            self.assertEqual(guard.scan(Path(tmp)), [])


if __name__ == "__main__":
    unittest.main()
