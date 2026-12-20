#!/usr/bin/env python3
"""Allowlist + cross-file gates for rout-secrets.py (APP_MODE preflight).

Negative-first: against main fefc7ca every refusal below was accepted
(denylist only, files validated separately, unknown keys passed).
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "rout_secrets", ROOT / "infra/single-sovereign/scripts/rout-secrets.py"
)
rs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rs)


def app(**over):
    base = {
        "PUBLIC_ORIGIN": "https://rout.be",
        "DATABASE_URL": "postgres://rout_app:pw@db/rout",
        "CRON_SECRET": "c" * 48,
        "BETTER_AUTH_SECRET": "b" * 48,
        "READYZ_TOKEN": "r-app-" + "1" * 40,
        "MAIL_PROVIDER": "brevo",
        "BREVO_API_KEY": "xkeysib-" + "a" * 32,
        "ROUT_PROVIDER_SIGNING_KEK": "k" * 48,
        "ROUT_AUDIT_SIGNING_SECRET": "s" * 48,
        "SCALEWAY_ACCESS_KEY": "SCWAPP" + "1" * 14,
        "SCALEWAY_SECRET_KEY": "app-scaleway-secret-" + "1" * 20,
    }
    base.update(over)
    return base


def admin(**over):
    base = {
        "PUBLIC_ORIGIN": "https://rout.dlp.li",
        "DATABASE_URL": "postgres://rout_app:pw@db/rout",
        "BETTER_AUTH_SECRET": "b" * 48,
        "READYZ_TOKEN": "r-admin-" + "2" * 40,
        "MAIL_PROVIDER": "brevo",
        "BREVO_API_KEY": "xkeysib-" + "d" * 32,
        "SCALEWAY_ACCESS_KEY": "SCWADM" + "2" * 14,
        "SCALEWAY_SECRET_KEY": "admin-scaleway-secret-" + "2" * 20,
    }
    base.update(over)
    return base


class AllowlistGates(unittest.TestCase):
    def test_distinct_pair_passes(self):
        rs.validate_pair(app(), admin())

    def test_identical_brevo_refused(self):
        with self.assertRaises(rs.SecretsError):
            rs.validate_pair(app(), admin(BREVO_API_KEY="xkeysib-" + "a" * 32))

    def test_identical_readyz_refused(self):
        with self.assertRaises(rs.SecretsError):
            rs.validate_pair(app(), admin(READYZ_TOKEN="r-app-" + "1" * 40))

    def test_identical_scaleway_refused(self):
        with self.assertRaises(rs.SecretsError):
            rs.validate_pair(
                app(),
                admin(
                    SCALEWAY_ACCESS_KEY="SCWAPP" + "1" * 14,
                    SCALEWAY_SECRET_KEY="app-scaleway-secret-" + "1" * 20,
                ),
            )

    def test_admin_migration_signing_stripe_refused(self):
        for key in (
            "MIGRATION_URL",
            "ROUT_PROVIDER_SIGNING_KEK",
            "ROUT_AUDIT_SIGNING_SECRET",
            "ROUT_AUDIT_SIGNING_PRIVATE_KEY",
            "ROUT_PROVIDER_PAIRWISE_SECRET",
            "STRIPE_SECRET_KEY",
            "STRIPE_WEBHOOK_SECRET",
            "S3_SECRET_ACCESS_KEY",
            "AUTH_SECRET",
        ):
            with self.subTest(key=key), self.assertRaises(rs.SecretsError):
                rs.validate_pair(app(), admin(**{key: "x" * 40}))

    def test_unknown_key_refused_both_files(self):
        with self.assertRaises(rs.SecretsError):
            rs.validate_pair(app(TOTALLY_UNKNOWN_KEY="x"), admin())
        with self.assertRaises(rs.SecretsError):
            rs.validate_pair(app(), admin(TOTALLY_UNKNOWN_KEY="x"))

    def test_app_migration_url_refused(self):
        with self.assertRaises(rs.SecretsError):
            rs.validate_pair(app(MIGRATION_URL="postgres://owner:pw@db/rout"), admin())

    def test_app_requires_signing_kek_and_audit_secret(self):
        a = app()
        del a["ROUT_PROVIDER_SIGNING_KEK"]
        with self.assertRaises(rs.SecretsError):
            rs.validate_pair(a, admin())
        a = app()
        del a["ROUT_AUDIT_SIGNING_SECRET"]
        with self.assertRaises(rs.SecretsError):
            rs.validate_pair(a, admin())

    def test_error_names_keys_never_values(self):
        try:
            rs.validate_pair(app(), admin(STRIPE_SECRET_KEY="sk_live_secretvalue"))
        except rs.SecretsError as exc:
            self.assertIn("STRIPE_SECRET_KEY", str(exc))
            self.assertNotIn("sk_live_secretvalue", str(exc))
        else:
            self.fail("expected refusal")


if __name__ == "__main__":
    unittest.main()
