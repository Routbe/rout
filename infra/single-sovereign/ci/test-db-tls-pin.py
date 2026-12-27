#!/usr/bin/env python3
"""Tests for the Neon TLS pin in rout-secrets.py.

A Neon DATABASE_URL must leave rout-secrets as sslmode=verify-full
with DATABASE_TLS_CA_PEM set to exactly the bundle-pinned ISRG roots
(fingerprint-checked, never the OS store), so src/lib/db-tls.ts
verifies chain + hostname with no downgrade path. Competing
DATABASE_TLS_* names in the bundle fail closed; a non-Neon URL
(future EU PostgreSQL, internal CA) passes through untouched.
"""
import importlib.util
import pathlib
import ssl
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
BUNDLE = HERE.parent
spec = importlib.util.spec_from_file_location(
    "rout_secrets", BUNDLE / "scripts/rout-secrets.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

# Real host shape Neon serves today, cell label included
# (verified 2026-12-27): ep-<id>-pooler.c-<n>.<region>.aws.neon.tech
NEON = ("postgres://rout_app:s3cret@ep-ci-pooler.c-5.eu-central-1"
        ".aws.neon.tech/rout?sslmode=require&channel_binding=require"
        "&sslrootcert=/etc/ssl/certs/ca-certificates.crt")


def main():
    pinned = mod.pin_neon_tls({"DATABASE_URL": NEON}, "rout")
    url = pinned["DATABASE_URL"]
    assert "sslmode=verify-full" in url, url
    assert "sslmode=require" not in url, url
    assert "sslrootcert" not in url, url
    assert "channel_binding=require" in url, url
    assert "s3cret@ep-ci-pooler" in url, url  # userinfo byte-identical
    ca = pinned["DATABASE_TLS_CA_PEM"]
    assert "\n" not in ca and "\\n" in ca, "single-line escaped PEM"
    pem = ca.replace("\\n", "\n")
    assert pem.count("BEGIN CERTIFICATE") == 2, pem
    # The pinned bundle really loads as a trust store (both roots,
    # CA:TRUE, in validity) -- the same material db-tls.ts receives.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=pem)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    # Fingerprint gate: exactly the two pinned roots, nothing else.
    assert mod.neon_root_ca_pem() == ca

    # No sslmode at all also becomes verify-full; duplicates collapse.
    for raw in ("postgres://u:p@ep-x.eu-central-1.aws.neon.tech/db",
                "postgres://u:p@ep-x.eu-central-1.aws.neon.tech/db"
                "?sslmode=disable&sslmode=prefer"):
        out = mod.pin_neon_tls({"DATABASE_URL": raw}, "rout")
        assert out["DATABASE_URL"].count("sslmode=verify-full") == 1
        assert "sslmode=disable" not in out["DATABASE_URL"]
        assert "DATABASE_TLS_CA_PEM" in out

    # Competing policy in the bundle: fail closed, name only.
    for name in ("DATABASE_TLS_CA_PEM", "DATABASE_TLS_CERT_PEM",
                 "DATABASE_TLS_KEY_PEM", "DATABASE_TLS_SERVERNAME"):
        try:
            mod.pin_neon_tls({"DATABASE_URL": NEON, name: "x"}, "rout")
            raise AssertionError(f"{name} accepted next to Neon URL")
        except mod.SecretsError as e:
            assert name in str(e) and "s3cret" not in str(e), e

    # Non-Neon (EU PostgreSQL internal CA shape): untouched.
    internal = {"DATABASE_URL":
                "postgres://u:p@postgres.rout.internal:5432/rout"
                "?sslmode=verify-full",
                "DATABASE_TLS_CA_PEM": "internal-ca"}
    assert mod.pin_neon_tls(dict(internal), "rout") == internal
    # Lookalike suffix is not Neon.
    lookalike = {"DATABASE_URL":
                 "postgres://u:p@ep-x.aws.neon.tech.evil.com/db"
                 "?sslmode=require"}
    assert mod.pin_neon_tls(dict(lookalike), "rout") == lookalike

    # Tampered CA file: fingerprint mismatch refuses.
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="neon-ca-test-"))
    bad = tmp / "neon-root-ca.pem"
    bad.write_text((BUNDLE / "tls/neon-root-ca.pem").read_text()
                   .replace("MIIF", "MIIE", 1))
    import os
    os.environ["ROUT_SECRETS_NEON_ROOT_CA"] = str(bad)
    try:
        mod.neon_root_ca_pem()
        raise AssertionError("tampered CA accepted")
    except mod.SecretsError as e:
        assert "fingerprint" in str(e), e
    finally:
        del os.environ["ROUT_SECRETS_NEON_ROOT_CA"]
    print("db_tls_pin_ok verify_full pinned_roots fail_closed")


if __name__ == "__main__":
    main()
