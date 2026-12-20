#!/usr/bin/env python3
"""Decrypt age/SOPS env files into tmpfs for the single-sovereign node.

Production contract:
- ciphertext and the age identity live under /etc/rout/secrets (root-only);
- plaintext is written only to /run/rout-app/runtime.env and
  /run/rout-admin/runtime.env, mode 0600, owned by the app users;
- both files are decrypted and validated before either is installed;
- any failure removes both runtime files (fail closed, no stale secrets);
- secret values are never printed.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

# Mail contract (2026-12-19): sign-in mail leaves via Brevo HTTPS 443
# on both hosts. SMTP 465/587 is dropped by nftables egress, so a
# bundle without MAIL_PROVIDER=brevo + a v3 BREVO_API_KEY silently
# loses every login mail; refuse to boot instead. MAIL_TRANSPORT must
# stay unset (any value disables the legacy Brevo route), and the CI
# fake-Brevo override must never reach production.
MAIL_REQUIRED = {"MAIL_PROVIDER", "BREVO_API_KEY"}
MAIL_FORBIDDEN = {"MAIL_TRANSPORT", "BREVO_ENDPOINT_OVERRIDE", "ROUT_CI_FAKE_BREVO"}
APP_REQUIRED = {
    "PUBLIC_ORIGIN",
    "DATABASE_URL",
    "CRON_SECRET",
    "BETTER_AUTH_SECRET",
    "READYZ_TOKEN",
    # Dedicated signing/audit material is mandatory on the public app:
    # the code no longer derives either from BETTER_AUTH_SECRET.
    "ROUT_PROVIDER_SIGNING_KEK",
    "ROUT_AUDIT_SIGNING_SECRET",
} | MAIL_REQUIRED
ADMIN_REQUIRED = {
    "PUBLIC_ORIGIN",
    "DATABASE_URL",
    "BETTER_AUTH_SECRET",
    "READYZ_TOKEN",
} | MAIL_REQUIRED
ADMIN_FORBIDDEN = {
    "ROUT_VAULT_KEK",
    "PSP_ENCRYPTION_KEY",
    "ROUT_EVIDENCE_KEK",
    "ROUT_EVIDENCE_KEK_PREVIOUS",
    "ROUT_SUBJECT_MASTER_KEY",
    "CRON_SECRET",
    "OPENBAO_TOKEN",
    "VAULT_TOKEN",
    "MIGRATION_URL",
    "AUTH_SECRET",
    "ROUT_PROVIDER_SIGNING_KEK",
    "ROUT_AUDIT_SIGNING_SECRET",
    "ROUT_AUDIT_SIGNING_PRIVATE_KEY",
    "ROUT_PROVIDER_PAIRWISE_SECRET",
    "OAUTH_CLIENT_SECRET_PEPPER",
    "STRIPE_SECRET_KEY",
    "STRIPE_WEBHOOK_SECRET",
    "STRIPE_SUPPORT_WEBHOOK_SECRET",
    "STRIPE_PUBLISHABLE_KEY",
    "S3_ACCESS_KEY_ID",
    "S3_SECRET_ACCESS_KEY",
    "INFOMANIAK_S3_ACCESS_KEY_ID",
    "INFOMANIAK_S3_SECRET_ACCESS_KEY",
}

# Allowlist (APP_MODE-elimination preflight, option B): a bundle key that
# is not listed here refuses boot, by name only. This replaces the old
# denylist-only contract where unknown keys, MIGRATION_URL, signing KEKs
# and Stripe keys all passed on rout-admin. APP_ALLOWED is derived from
# docs/env-inventory.json (2026-12-12; runtime classes only) minus
# compose/build-owned names (APP_MODE, HOST, ROUT_TRUSTED_PEERS, ...),
# mail-transport/SMTP names and one-off tooling keys. Adding a runtime
# key means adding it here and to the inventory in the same review.
# ADMIN_ALLOWED is deliberately narrow: sign-in, mail, readiness and a
# scoped Scaleway key. No migration, signing, vault, cron, Stripe or
# generic S3_* alias material may reach rout-admin.
APP_ALLOWED = {
    "ADMIN_BOOTSTRAP_TOKEN", "ADMIN_EMAIL", "ALTCHA_HMAC_KEY",
    "APPLE_APP_BUNDLE_IDENTIFIER", "APPLE_CLIENT_ID", "APPLE_CLIENT_SECRET",
    "APPLE_WALLET_CERT_PEM", "APPLE_WALLET_KEY_PASSPHRASE", "APPLE_WALLET_KEY_PEM",
    "APPLE_WALLET_NFC_PUBLIC_KEY", "APPLE_WALLET_PASS_TYPE_ID", "APPLE_WALLET_TEAM_ID",
    "APPLE_WALLET_WWDR_PEM", "APP_SESSION_SECRET", "BANKING_WEBHOOK_HMAC_SECRET",
    "BANKING_WEBHOOK_SECRET", "BETTER_AUTH_SECRET", "BETTER_AUTH_URL",
    "BLUESKY_ALLOWED_AUTH_SERVERS", "BOOKING_HMAC_KEY", "BOOKING_SIGNING_SECRET",
    "BOOKING_TOKEN_SECRET", "BREVO_ADMIN_EMAIL", "BREVO_API_KEY",
    "BREVO_REPLY_TO_EMAIL", "BREVO_SENDER_EMAIL", "BREVO_SENDER_NAME",
    "BREVO_SMS_SENDER", "BUNQ_API_KEY", "BUNQ_ENV",
    "BUNQ_OAUTH_CLIENT_ID", "BUNQ_OAUTH_CLIENT_SECRET", "BUNQ_PRIVATE_KEY",
    "BUNQ_PUBLIC_KEY", "BUNQ_SERVER_PUBLIC_KEY", "CARD_LIVENESS_SECRET",
    "CONTACT_ADMIN_EMAIL", "CONTACT_HASH_SALT", "CRON_SECRET",
    "DATABASE_AUTH_URL", "DATABASE_POOL_MAX", "DATABASE_SYSTEM_URL",
    "DATABASE_TLS_CA_PEM", "DATABASE_TLS_CERT_PEM", "DATABASE_TLS_KEY_PEM",
    "DATABASE_TLS_SERVERNAME", "DATABASE_URL", "DIDIT_API_KEY",
    "DIDIT_WEBHOOK_SECRET", "DIDIT_WORKFLOW_ID", "EMAIL_FROM",
    "EMAIL_INBOUND_TOKEN", "ERROR_REPORT_EMAIL", "GITHUB_CLIENT_ID",
    "GITHUB_CLIENT_SECRET", "GITHUB_PUBLIC_TOKEN", "GITHUB_TOKEN",
    "GITLAB_CLIENT_ID", "GITLAB_CLIENT_SECRET", "GITLAB_ISSUER",
    "GITLAB_REDIRECT_URI", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET",
    "GOOGLE_WALLET_ISSUER_ID", "GOOGLE_WALLET_PRIVATE_KEY", "GOOGLE_WALLET_SERVICE_ACCOUNT_EMAIL",
    "GOOGLE_WALLET_SMART_TAP_ISSUER_ID", "GO_LINK_SECRET", "IDENTITY_HASH_PEPPER",
    "IMPROVMX_API_KEY", "INDEXNOW_KEY", "INFOMANIAK_AI_PRODUCT_ID",
    "INFOMANIAK_CLIENT_ID", "INFOMANIAK_CLIENT_SECRET", "INFOMANIAK_S3_ACCESS_KEY_ID",
    "INFOMANIAK_S3_CLIENT_BUCKET", "INFOMANIAK_S3_DEFAULT_BUCKET", "INFOMANIAK_S3_ENDPOINT",
    "INFOMANIAK_S3_INTERNAL_BUCKET", "INFOMANIAK_S3_REGION", "INFOMANIAK_S3_SECRET_ACCESS_KEY",
    "KCHAT_USERNAME", "KCHAT_WEBHOOK_URL", "LASTFM_API_KEY",
    "MAIL_6A_ALIAS_ENDPOINT", "MAIL_6A_ALIAS_TOKEN", "MAIL_ALIAS_PROVIDER",
    "MAIL_PROVIDER", "MASTODON_STATE_SECRET", "NEON_AUTH_COOKIE_SECRET",
    "NEXT_PUBLIC_APP_URL", "OAUTH_CLIENT_SECRET_PEPPER", "OIDC_CLIENT_ID",
    "OIDC_CLIENT_SECRET", "OIDC_DISCOVERY_URL", "OPENBAO_ADDR",
    "OPENBAO_CA_FILE", "OPENBAO_ROLE_ID_FILE", "OPENBAO_SECRET_ID_FILE",
    "OPENBAO_TRANSIT_KEY", "OPENBAO_TRANSIT_MOUNT", "OWNER_EMAILS",
    "PAYMENT_BENEFICIARY", "PEPPER_SECRET", "PHONE_ENCRYPTION_KEY",
    "PIX_CITY", "PIX_KEY", "POW_SECRET",
    "PROMO_CODES", "PROTON_CLIENT_ID", "PROTON_CLIENT_SECRET",
    "PROTON_DISCOVERY_URL", "PSP_ENCRYPTION_KEY", "PUBLIC_ORIGIN",
    "PUBLIC_REF_SECRET", "PUBLIC_SITE_URL", "READYZ_TOKEN",
    "REVIEW_LINK_SECRET", "ROUT_AGENT_PROVIDER_EGRESS_CIDRS", "ROUT_API_KEY",
    "ROUT_AUDIT_ANCHOR_TOKEN", "ROUT_AUDIT_ANCHOR_URL", "ROUT_AUDIT_SIGNING_PRIVATE_KEY",
    "ROUT_AUDIT_SIGNING_SECRET", "ROUT_BILLING_EMAIL", "ROUT_CLIENT_ID",
    "ROUT_CLIENT_SECRET", "ROUT_COMPANY_ADDRESS", "ROUT_COMPANY_NAME",
    "ROUT_DB_ROLE_SPLIT", "ROUT_DEVICE_BINDING", "ROUT_EVIDENCE_KEK",
    "ROUT_EVIDENCE_KEK_PREVIOUS", "ROUT_FORWARD_EMAIL_DOMAIN", "ROUT_HSTS_PRELOAD",
    "ROUT_KEK_PROVIDER", "ROUT_PROVIDER_PAIRWISE_SECRET", "ROUT_PROVIDER_SIGNING_KEK",
    "ROUT_RECOVERY_FACTOR_SECRET", "ROUT_REDIRECT_URI", "ROUT_SESSION_HARDENING",
    "ROUT_SUBJECT_MASTER_KEY", "ROUT_SYBIL_PEPPER", "ROUT_TLOG_APPEND_URL",
    "ROUT_TREASURY_BIC", "ROUT_TREASURY_IBAN", "ROUT_TREASURY_NAME",
    "ROUT_VAT_NUMBER", "ROUT_VAULT_KEK", "S3_ACCESS_KEY_ID",
    "S3_BUCKET_NAME", "S3_REGION", "S3_SECRET_ACCESS_KEY",
    "SCALEWAY_ACCESS_KEY", "SCALEWAY_CLIENT_BUCKET", "SCALEWAY_DEFAULT_BUCKET",
    "SCALEWAY_ENDPOINT", "SCALEWAY_INTERNAL_BUCKET", "SCALEWAY_REGION",
    "SCALEWAY_SECRET_KEY", "SESSION_SECRET", "SMS_ALLOW_INTERNATIONAL",
    "SMS_API_KEY", "SMS_GATEWAY_DEVICE_ID", "SMS_GATEWAY_PASSWORD",
    "SMS_GATEWAY_URL", "SMS_GATEWAY_USER", "SMS_INBOUND_TOKEN",
    "SMS_PROVIDER", "SMS_SENDER_ID", "SNAPCHAT_CLIENT_ID",
    "SNAPCHAT_CLIENT_SECRET", "SOVEREIGN_AI_API_KEY", "SOVEREIGN_AI_BASE_URL",
    "SOVEREIGN_AI_FALLBACK_MODEL", "SOVEREIGN_AI_MODEL", "SPOTIFY_CLIENT_ID",
    "SPOTIFY_CLIENT_SECRET", "STEAM_WEB_API_KEY", "STORAGE_PROVIDER",
    "STRIPE_PUBLISHABLE_KEY", "STRIPE_SECRET_KEY", "STRIPE_SUPPORT_WEBHOOK_SECRET",
    "STRIPE_WEBHOOK_SECRET", "SUBSCRIBER_ENCRYPTION_KEY", "TELEGRAM_BOT_TOKEN",
    "UPI_VPA", "WALLET_ASSET_ORIGIN", "WALLET_ID_SECRET",
    "W_IDENTITY_CLIENT_ID", "W_IDENTITY_CLIENT_SECRET", "W_IDENTITY_ISSUER",
}
ADMIN_ALLOWED = {
    "ADMIN_BOOTSTRAP_TOKEN", "ADMIN_EMAIL", "ALTCHA_HMAC_KEY",
    "BETTER_AUTH_SECRET", "BETTER_AUTH_URL", "BREVO_ADMIN_EMAIL",
    "BREVO_API_KEY", "BREVO_REPLY_TO_EMAIL", "BREVO_SENDER_EMAIL",
    "BREVO_SENDER_NAME", "CONTACT_ADMIN_EMAIL", "DATABASE_AUTH_URL",
    "DATABASE_POOL_MAX", "DATABASE_SYSTEM_URL", "DATABASE_TLS_CA_PEM",
    "DATABASE_TLS_CERT_PEM", "DATABASE_TLS_KEY_PEM", "DATABASE_TLS_SERVERNAME",
    "DATABASE_URL", "EMAIL_FROM", "ERROR_REPORT_EMAIL",
    "MAIL_PROVIDER", "NEXT_PUBLIC_APP_URL", "OWNER_EMAILS",
    "POW_SECRET", "PUBLIC_ORIGIN", "PUBLIC_SITE_URL",
    "READYZ_TOKEN", "ROUT_DB_ROLE_SPLIT", "ROUT_DEVICE_BINDING",
    "ROUT_SESSION_HARDENING", "SCALEWAY_ACCESS_KEY", "SCALEWAY_CLIENT_BUCKET",
    "SCALEWAY_DEFAULT_BUCKET", "SCALEWAY_ENDPOINT", "SCALEWAY_INTERNAL_BUCKET",
    "SCALEWAY_REGION", "SCALEWAY_SECRET_KEY", "STORAGE_PROVIDER",
}

# Keys whose values must differ between the two bundles. Identical
# Brevo/READYZ/Scaleway material means an admin compromise replays as
# the public app (magic-link mail, readiness shield, object storage).
# DATABASE_URL and BETTER_AUTH_SECRET are still shared by design today;
# splitting them is the DB-role/auth track, not this gate.
CROSS_FILE_DISTINCT = {
    "BREVO_API_KEY",
    "READYZ_TOKEN",
    "SCALEWAY_ACCESS_KEY",
    "SCALEWAY_SECRET_KEY",
    "S3_ACCESS_KEY_ID",
    "S3_SECRET_ACCESS_KEY",
    "INFOMANIAK_S3_ACCESS_KEY_ID",
    "INFOMANIAK_S3_SECRET_ACCESS_KEY",
}
APP_FORBIDDEN = MAIL_FORBIDDEN | {
    "MIGRATION_URL",
    "AUTH_SECRET",
    "OPENBAO_TOKEN",
    "VAULT_TOKEN",
    "NEON_API_KEY",
}
MIN_LENGTH = {
    "BETTER_AUTH_SECRET": 32,
    "CRON_SECRET": 32,
    "READYZ_TOKEN": 32,
    "ROUT_PROVIDER_SIGNING_KEK": 32,
    "ROUT_AUDIT_SIGNING_SECRET": 32,
}
KEY_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
PLACEHOLDER_RE = re.compile(r"^<[^>]+>$")


class SecretsError(RuntimeError):
    pass


def env_path(name: str, default: str) -> Path:
    return Path(os.environ.get(name, default))


def check_regular_file(path: Path, label: str, max_mode: int) -> os.stat_result:
    try:
        st = path.lstat()
    except FileNotFoundError as exc:
        raise SecretsError(f"{label} missing: {path}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SecretsError(f"{label} must be a regular file, not a symlink: {path}")
    if stat.S_IMODE(st.st_mode) & ~max_mode:
        raise SecretsError(
            f"{label} mode {stat.S_IMODE(st.st_mode):04o} is wider than {max_mode:04o}: {path}"
        )
    if os.geteuid() == 0 and st.st_uid != 0:
        raise SecretsError(f"{label} must be root-owned in production: {path}")
    return st


def is_tmpfs(path: Path) -> bool:
    """True when the longest matching mount for path is tmpfs."""
    target = str(path.resolve())
    best_len = -1
    best_type = ""
    try:
        lines = Path("/proc/mounts").read_text().splitlines()
    except OSError:
        return False
    for line in lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        mount = parts[1].replace("\\040", " ")
        if target == mount or target.startswith(mount.rstrip("/") + "/"):
            if len(mount) > best_len:
                best_len = len(mount)
                best_type = parts[2]
    return best_type == "tmpfs"


def check_runtime_dir(path: Path, uid: int, label: str) -> None:
    parent = path.parent
    try:
        st = parent.lstat()
    except FileNotFoundError as exc:
        raise SecretsError(f"{label} runtime directory missing: {parent}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise SecretsError(f"{label} runtime parent must be a directory: {parent}")
    if stat.S_IMODE(st.st_mode) != 0o700:
        raise SecretsError(
            f"{label} runtime directory mode must be 0700, got {stat.S_IMODE(st.st_mode):04o}: {parent}"
        )
    # Root-owned 0700 is the systemd RuntimeDirectory shape (owner is
    # reset before every Exec*); app-uid-owned is the activate()/CI
    # shape. Anything else is refused.
    if os.geteuid() == 0 and st.st_uid not in (0, uid):
        raise SecretsError(
            f"{label} runtime directory must be owned by root or uid {uid}: {parent}"
        )
    if os.environ.get("ROUT_SECRETS_ALLOW_NON_TMPFS") != "1" and not is_tmpfs(parent):
        raise SecretsError(f"{label} runtime directory is not tmpfs: {parent}")


def parse_dotenv(data: bytes, label: str) -> dict[str, str]:
    if b"\x00" in data:
        raise SecretsError(f"{label}: NUL byte in decrypted env")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SecretsError(f"{label}: decrypted env is not UTF-8") from exc
    values: dict[str, str] = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            raise SecretsError(f"{label}:{lineno}: export prefix is not allowed")
        key, sep, value = line.partition("=")
        if not sep or not KEY_RE.fullmatch(key):
            raise SecretsError(f"{label}:{lineno}: invalid dotenv line")
        if key in values:
            raise SecretsError(f"{label}:{lineno}: duplicate key {key}")
        if value != value.strip():
            raise SecretsError(f"{label}:{lineno}: surrounding whitespace in value for {key}")
        values[key] = value
    return values


def render_runtime(values: dict[str, str]) -> bytes:
    # Single-quoted dotenv values are literal in every compose/godotenv
    # version: no $VAR interpolation (gen6 blanking + warning leak), no
    # # comment truncation, no whitespace trimming. $$ escaping (gen9)
    # removed the warnings but the VM compose 2.26 may not collapse $$
    # back to $ inside env_file, corrupting passwords (gen11 still
    # database_verification_failed with 5432 egress open). Values with
    # a single quote fall back to double quotes with \\, \" and \$
    # escaped. The VM compose has no env_file raw format (gen7).
    lines = []
    for key, value in values.items():
        if "'" not in value:
            lines.append(f"{key}='{value}'")
        else:
            escaped = (
                value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")
            )
            lines.append(f'{key}="{escaped}"')
    return ("\n".join(lines) + "\n").encode()


def validate(
    values: dict[str, str],
    required: set[str],
    forbidden: set[str],
    allowed: set[str],
    label: str,
) -> None:
    missing = sorted(required - values.keys())
    if missing:
        raise SecretsError(f"{label}: missing required keys {','.join(missing)}")
    present_forbidden = sorted(forbidden & values.keys())
    if present_forbidden:
        raise SecretsError(f"{label}: forbidden keys present {','.join(present_forbidden)}")
    unknown = sorted(values.keys() - allowed)
    if unknown:
        raise SecretsError(
            f"{label}: keys not on the allowlist {','.join(unknown)} "
            "(remove them or add them to rout-secrets.py + env inventory in review)"
        )
    for key, minimum in sorted(MIN_LENGTH.items()):
        if key in values and len(values[key].strip()) < minimum:
            raise SecretsError(f"{label}: {key} is shorter than {minimum} characters")
    for key in sorted(required):
        value = values[key]
        if not value or PLACEHOLDER_RE.fullmatch(value):
            raise SecretsError(f"{label}: required key {key} is empty or a placeholder")
    # Mail contract values (names only in errors, never values).
    if values.get("MAIL_PROVIDER", "").strip().lower() != "brevo":
        raise SecretsError(f"{label}: MAIL_PROVIDER must be brevo (HTTPS 443; SMTP egress is dropped)")
    if not re.fullmatch(r"xkeysib-[A-Za-z0-9_-]{16,}", values.get("BREVO_API_KEY", "").strip()):
        raise SecretsError(f"{label}: BREVO_API_KEY missing or not a v3 xkeysib- key")


def validate_pair(app_values: dict[str, str], admin_values: dict[str, str]) -> None:
    """Both bundles plus the cross-file contract, before either installs."""
    validate(app_values, APP_REQUIRED, APP_FORBIDDEN, APP_ALLOWED, "rout")
    validate(
        admin_values,
        ADMIN_REQUIRED,
        ADMIN_FORBIDDEN | MAIL_FORBIDDEN,
        ADMIN_ALLOWED,
        "rout-admin",
    )
    identical = sorted(
        key
        for key in CROSS_FILE_DISTINCT
        if app_values.get(key)
        and admin_values.get(key)
        and app_values[key] == admin_values[key]
    )
    if identical:
        raise SecretsError(
            "rout/rout-admin: identical values across bundles for "
            + ",".join(identical)
            + " (provision distinct scoped keys per bundle)"
        )


def decrypt(sops_bin: str, identity: Path, ciphertext: Path, label: str) -> bytes:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/root" if os.geteuid() == 0 else os.environ.get("HOME", "/tmp"),
        "SOPS_AGE_KEY_FILE": str(identity),
        # Never let sops phone home for update checks during boot.
        "SOPS_DISABLE_VERSION_CHECK": "1",
    }
    try:
        proc = subprocess.run(
            [
                sops_bin,
                "--decrypt",
                # Binary mode: env names are inside the encrypted payload,
                # not readable metadata as with dotenv-type SOPS.
                "--input-type",
                "binary",
                "--output-type",
                "binary",
                str(ciphertext),
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SecretsError(f"{label}: sops decrypt could not run") from exc
    if proc.returncode != 0:
        # Deliberately do not echo stderr: it can contain file metadata and
        # must never become a secret-bearing boot log.
        raise SecretsError(f"{label}: sops decrypt failed (exit {proc.returncode})")
    if not proc.stdout:
        raise SecretsError(f"{label}: sops decrypt returned empty plaintext")
    return proc.stdout


def write_atomic(path: Path, data: bytes, uid: int) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=".runtime.env.", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        if os.geteuid() == 0:
            os.fchown(fd, uid, uid)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
        raise


def remove_runtime(paths: list[Path]) -> None:
    for path in paths:
        try:
            path.unlink()
        except FileNotFoundError:
            pass


def main() -> int:
    secrets_dir = env_path("ROUT_SECRETS_DIR", "/etc/rout/secrets")
    identity = env_path("ROUT_SECRETS_AGE_KEY", str(secrets_dir / "age.key"))
    app_ciphertext = env_path(
        "ROUT_SECRETS_APP_CIPHERTEXT", str(secrets_dir / "rout.env.sops")
    )
    admin_ciphertext = env_path(
        "ROUT_SECRETS_ADMIN_CIPHERTEXT", str(secrets_dir / "rout-admin.env.sops")
    )
    app_runtime = env_path("ROUT_SECRETS_APP_RUNTIME", "/run/rout-app/runtime.env")
    admin_runtime = env_path(
        "ROUT_SECRETS_ADMIN_RUNTIME", "/run/rout-admin/runtime.env"
    )
    app_uid = int(os.environ.get("ROUT_SECRETS_APP_UID", "10001"))
    admin_uid = int(os.environ.get("ROUT_SECRETS_ADMIN_UID", "10002"))
    sops_bin = os.environ.get("ROUT_SECRETS_SOPS_BIN", "/usr/bin/sops")
    runtime_paths = [app_runtime, admin_runtime]

    try:
        check_regular_file(identity, "age identity", 0o600)
        check_regular_file(app_ciphertext, "rout ciphertext", 0o600)
        check_regular_file(admin_ciphertext, "rout-admin ciphertext", 0o600)
        check_runtime_dir(app_runtime, app_uid, "rout")
        check_runtime_dir(admin_runtime, admin_uid, "rout-admin")

        app_plain = decrypt(sops_bin, identity, app_ciphertext, "rout")
        admin_plain = decrypt(sops_bin, identity, admin_ciphertext, "rout-admin")
        app_values = parse_dotenv(app_plain, "rout")
        admin_values = parse_dotenv(admin_plain, "rout-admin")
        validate_pair(app_values, admin_values)

        # Both plaintexts are valid before either runtime file appears.
        # Render single-quoted (literal dotenv) -- see render_runtime.
        write_atomic(app_runtime, render_runtime(app_values), app_uid)
        try:
            write_atomic(admin_runtime, render_runtime(admin_values), admin_uid)
        except BaseException:
            remove_runtime(runtime_paths)
            raise
    except (SecretsError, OSError, ValueError) as exc:
        remove_runtime(runtime_paths)
        print(f"rout-secrets: FAIL {exc}", file=sys.stderr)
        return 1

    try:
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        boot_id = "unknown"
    # Console-visible reboot proof marker; contains no secret material.
    print(f"ROUT_STEP=secrets_ok boot_id={boot_id} app+admin decrypted to tmpfs mode=0600")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
