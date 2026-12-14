import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "verify-secret-rotation.py"
spec = importlib.util.spec_from_file_location("verify_secrets", SCRIPT)
secrets = importlib.util.module_from_spec(spec)
sys.modules["verify_secrets"] = secrets
spec.loader.exec_module(secrets)
MANIFEST = json.loads((ROOT / "secrets" / "rotation-manifest.json").read_text())
ALL_28 = set(MANIFEST["old_admin_sensitive_rotate_revoke"]) | set(MANIFEST["old_admin_config_delete_copy"])


class SecretRotationTest(unittest.TestCase):
    def test_manifest_has_28_names(self):
        self.assertEqual(len(ALL_28), 28)

    def test_phase5_passes_with_clean_admin(self):
        failures, notes = secrets.evaluate(
            MANIFEST, "phase5", ALL_28,
            {"APP_MODE", "DATABASE_URL", "BETTER_AUTH_SECRET"},
            {"DATABASE_URL", "BETTER_AUTH_SECRET", "BREVO_API_KEY"},
            None, False)
        self.assertEqual(failures, [])
        self.assertTrue(any("rotate at cutover" in n for n in notes))

    def test_forbidden_on_new_admin_fails(self):
        failures, _ = secrets.evaluate(
            MANIFEST, "phase5", ALL_28,
            {"ROUT_VAULT_KEK", "BREVO_API_KEY"}, set(), None, False)
        self.assertTrue(any("forbidden names" in f for f in failures))

    def test_incomplete_old_inventory_fails(self):
        failures, _ = secrets.evaluate(
            MANIFEST, "phase5", ALL_28 - {"SESSION_SECRET"}, set(), set(), None, False)
        self.assertTrue(any("SESSION_SECRET" in f for f in failures))

    def test_phase6a_brevo_left_fails(self):
        public = {"MAIL_PROVIDER", "SMTP_HOST", "SMTP_PORT", "SMTP_USER_AUTH",
                  "SMTP_PASS_AUTH", "SMTP_USER_SYSTEM", "SMTP_PASS_SYSTEM", "BREVO_API_KEY"}
        failures, _ = secrets.evaluate(MANIFEST, "phase6a", None, set(), public, "smtp", True)
        self.assertTrue(any("Brevo names still present" in f for f in failures))

    def test_phase6a_anomalous_mail_provider_fails_without_printing(self):
        public = {"MAIL_PROVIDER", "SMTP_HOST", "SMTP_PORT", "SMTP_USER_AUTH",
                  "SMTP_PASS_AUTH", "SMTP_USER_SYSTEM", "SMTP_PASS_SYSTEM"}
        failures, _ = secrets.evaluate(MANIFEST, "phase6a", None, set(), public, "x" * 980, True)
        self.assertTrue(any("anomalous-long" in f for f in failures))
        self.assertFalse(any("xxxx" in f for f in failures))

    def test_phase6a_passes(self):
        public = {"MAIL_PROVIDER", "SMTP_HOST", "SMTP_PORT", "SMTP_USER_AUTH",
                  "SMTP_PASS_AUTH", "SMTP_USER_SYSTEM", "SMTP_PASS_SYSTEM"}
        failures, _ = secrets.evaluate(MANIFEST, "phase6a", None, set(), public, "infomaniak", True)
        self.assertEqual(failures, [])

    def test_value_in_name_file_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "names.txt"
            path.write_text("DATABASE_URL=postgres://example\nAPP_MODE=\n")
            names, errors = secrets.read_names(str(path))
            self.assertEqual(names, {"APP_MODE"})
            self.assertEqual(len(errors), 1)
            self.assertNotIn("postgres", errors[0])


if __name__ == "__main__":
    unittest.main()
