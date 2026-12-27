#!/usr/bin/env python3
"""Decrypt age/SOPS env files into tmpfs for the single-sovereign node.

Production contract:
- ciphertext and the age identity live under /etc/rout/secrets (root-only);
- plaintext is written only to /run/rout-app/runtime.env and
  /run/rout-admin/runtime.env, mode 0600, owned by the app users, plus
  /run/rout-cron/runtime.env (root-owned 0600, read by PID 1 for the
  cron units) carrying exactly CRON_SECRET + CLEANUP_ORIGIN — the cron
  runner never sees the full app env;
- an optional rout-only overlay ciphertext
  (/etc/rout/secrets/rout-overlay.env.age, age dual-recipient) may set
  exactly BREVO_API_KEY + SCALEWAY_ACCESS_KEY + SCALEWAY_SECRET_KEY and
  unsets every SMTP_PASS_* key in the rout env; any other overlay key
  fails closed and the admin env is never touched by the overlay;
- an optional rout-only overlay patch ciphertext
  (/etc/rout/secrets/rout-overlay-patch.env.age, age dual-recipient)
  may set exactly SCALEWAY_ACCESS_KEY + SCALEWAY_SECRET_KEY, stacked
  on top of the installed overlay (which must exist, so the overlay
  BREVO_API_KEY and SMTP_PASS_* unset survive a Scaleway-only
  rotation); a patch without an overlay, or with any other key,
  fails closed and the admin env is never touched;
- an optional rout-only audit overlay ciphertext
  (/etc/rout/secrets/rout-overlay-audit.env.age, age dual-recipient)
  may set exactly ROUT_AUDIT_SIGNING_PRIVATE_KEY (Ed25519 PKCS#8),
  ROUT_AUDIT_REQUIRE_ED25519=1 and ROUT_AUDIT_UA_SALT, stacked last
  (#286 checkpoint-signer activation). It touches nothing else: the
  legacy ROUT_AUDIT_SIGNING_SECRET stays in the rout env as the
  retained HMAC verify key until a separate unset generation, and
  the admin env is never touched. Any other key or value shape
  fails closed;
- a Neon DATABASE_URL (*.aws.neon.tech) is pinned to TLS verify-full
  against the bundle root CA (tls/neon-root-ca.pem, ISRG Root X1+X2,
  fingerprint-checked here, never the OS store): sslmode is rewritten
  to verify-full, libpq file parameters are stripped, and
  DATABASE_TLS_CA_PEM is injected into both runtime envs. A bundle
  that already carries DATABASE_TLS_* names next to a Neon URL fails
  closed (two competing TLS policies); a non-Neon URL (future EU
  PostgreSQL) is left exactly as decrypted, internal-CA env included;
- both files are decrypted and validated before either is installed;
- any failure removes both runtime files (fail closed, no stale secrets);
- secret values are never printed.
"""
from __future__ import annotations

import base64
import hashlib
import os
import re
import stat
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path

# Mail contract (2026-12-19, relay prep 2026-12-26): sign-in mail
# leaves via Brevo HTTPS 443. SMTP 465/587 is dropped by nftables
# egress, so a rout bundle without MAIL_PROVIDER=brevo + a v3
# BREVO_API_KEY silently loses every login mail; refuse to boot
# instead. The admin bundle has exactly two legal shapes:
#   legacy  MAIL_PROVIDER=brevo + BREVO_API_KEY (transition only), or
#   relay   MAIL_TRANSPORT=internal-relay + ROUT_MAIL_RELAY_URL +
#           ROUT_MAIL_RELAY_SECRET_NAME, with BREVO_API_KEY, MAIL_PROVIDER
#           and every SMTP_* name forbidden (ADR-4: admin holds zero
#           provider credentials; mail goes through the public app
#           over the internal mail-relay network, HMAC-signed).
# A half-migrated admin bundle (relay + leftover credentials) refuses
# to boot. The CI fake-Brevo override must never reach production.
MAIL_REQUIRED = {"MAIL_PROVIDER", "BREVO_API_KEY"}
MAIL_FORBIDDEN = {"MAIL_TRANSPORT", "BREVO_ENDPOINT_OVERRIDE", "ROUT_CI_FAKE_BREVO"}
ADMIN_MAIL_FORBIDDEN = {"BREVO_ENDPOINT_OVERRIDE", "ROUT_CI_FAKE_BREVO"}
RELAY_URL = "http://rout:3000/api/internal/mail-relay"
RELAY_SECRET_NAME = "ROUT_MAIL_RELAY_" + "SECRET"
APP_REQUIRED = {
    "PUBLIC_ORIGIN",
    "DATABASE_URL",
    "CRON_SECRET",
    "BETTER_AUTH_SECRET",
    "READYZ_TOKEN",
} | MAIL_REQUIRED
# Mail names are validated conditionally in validate() (legacy vs
# relay shape), so they are not unconditional requirements here.
ADMIN_REQUIRED = {
    "PUBLIC_ORIGIN",
    "DATABASE_URL",
    "BETTER_AUTH_SECRET",
    "READYZ_TOKEN",
}
ADMIN_FORBIDDEN = {
    "ROUT_VAULT_KEK",
    "PSP_ENCRYPTION_KEY",
    "ROUT_EVIDENCE_KEK",
    "ROUT_SUBJECT_MASTER_KEY",
    "CRON_SECRET",
    "OPENBAO_TOKEN",
    "VAULT_TOKEN",
}
KEY_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
# Overlay allowlist (fase-5 batch 1): the only keys an overlay may set.
# SMTP_PASS_* keys may appear in the overlay only empty (explicit unset);
# applying an overlay always removes every SMTP_PASS_* from rout.
OVERLAY_SET_KEYS = {"BREVO_API_KEY", "SCALEWAY_ACCESS_KEY", "SCALEWAY_SECRET_KEY"}
# Overlay patch (Scaleway pair rotation): stacked on the overlay, so
# it may replace only the Scaleway pair. BREVO_API_KEY in a patch is
# refused, never silently applied: the overlay Brevo key is preserved
# by construction, not by operator care.
OVERLAY_PATCH_SET_KEYS = {"SCALEWAY_ACCESS_KEY", "SCALEWAY_SECRET_KEY"}
# Audit overlay (#286 Ed25519 checkpoint signer): disjoint from the
# overlay/patch allowlists, so it stacks last and survives overlay or
# patch rotation/removal -- silently dropping it would downgrade
# checkpoint signing back to the legacy HMAC secret. Only an explicit
# rout_overlay_audit:null generation removes it. REQUIRE is pinned to
# exactly "1": an audit overlay that does not require Ed25519 is a
# downgrade carrier, never an activation.
OVERLAY_AUDIT_SET_KEYS = {
    "ROUT_AUDIT_SIGNING_PRIVATE_KEY",
    "ROUT_AUDIT_REQUIRE_ED25519",
    "ROUT_AUDIT_UA_SALT",
}
# Ed25519 PKCS#8 DER is a fixed 48 bytes: SEQUENCE + version +
# AlgorithmIdentifier(OID 1.3.101.112) + OCTET STRING wrapping the
# 32-byte seed. The app accepts base64/base64url/PEM; the overlay
# contract is the single-line base64/base64url form only, so the
# exact DER shape is provable here before install.
ED25519_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
OVERLAY_UNSET_PREFIX = "SMTP_PASS_"
PLACEHOLDER_RE = re.compile(r"^<[^>]+>$")


class SecretsError(RuntimeError):
    pass


# Neon TLS pin (see module docstring). Neon server certificates chain
# to ISRG Root X2, cross-signed by ISRG Root X1 (Neon connect-securely
# docs, checked 2026-12-27); both roots are pinned so either chain
# verifies, and nothing else does. Fingerprints are the SHA-256 of
# the DER, as published by Let's Encrypt; the bundle PEM is refused
# unless it contains exactly these two certificates.
NEON_ROOT_CA_FINGERPRINTS = {
    # ISRG Root X1
    "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6",
    # ISRG Root X2
    "69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470",
}
DATABASE_TLS_NAMES = {
    "DATABASE_TLS_CA_PEM", "DATABASE_TLS_CERT_PEM",
    "DATABASE_TLS_KEY_PEM", "DATABASE_TLS_SERVERNAME",
}
# libpq file parameters that would compete with the pinned CA.
DATABASE_URL_TLS_FILE_PARAMS = {
    "sslcert", "sslkey", "sslrootcert", "sslcrl", "sslpassword",
}


def neon_root_ca_pem() -> str:
    """Bundle-pinned Neon root CA, single-line \\n-escaped for dotenv."""
    path = env_path(
        "ROUT_SECRETS_NEON_ROOT_CA",
        str(Path(__file__).resolve().parent.parent
            / "tls" / "neon-root-ca.pem"))
    check_regular_file(path, "neon root CA", 0o664)  # public CA; fingerprint is the integrity gate
    text = path.read_text()
    blocks = re.findall(
        r"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+?)"
        r"-----END CERTIFICATE-----", text)
    fingerprints = set()
    for body in blocks:
        try:
            der = base64.b64decode(re.sub(r"\s+", "", body),
                                   validate=True)
        except Exception as exc:
            raise SecretsError("neon root CA: invalid PEM") from exc
        fingerprints.add(hashlib.sha256(der).hexdigest())
    if fingerprints != NEON_ROOT_CA_FINGERPRINTS:
        raise SecretsError(
            "neon root CA: fingerprint mismatch against pinned roots")
    pem = "\n".join(
        "-----BEGIN CERTIFICATE-----\n"
        + "\n".join(re.findall(r".{1,64}", re.sub(r"\s+", "", body)))
        + "\n-----END CERTIFICATE-----" for body in blocks)
    # db-tls.ts clean() accepts the literal-\\n single-line form; a
    # real newline would break single-line dotenv rendering.
    return pem.replace("\n", "\\n")


def pin_neon_tls(values: dict[str, str], label: str) -> dict[str, str]:
    """Force verify-full + pinned root CA for a Neon DATABASE_URL.

    Returns values unchanged for a non-Neon host. For Neon: refuses a
    pre-existing DATABASE_TLS_* policy, rewrites sslmode to exactly
    verify-full (dropping duplicates and libpq file parameters,
    keeping every other parameter such as channel_binding), and
    injects DATABASE_TLS_CA_PEM. The URL is rebuilt from parsed
    parts so credentials are never re-encoded differently: userinfo
    and path pass through byte-identical.
    """
    raw = values.get("DATABASE_URL", "")
    try:
        url = urllib.parse.urlsplit(raw)
        host = (url.hostname or "").lower()
    except ValueError:
        return values  # shape errors belong to the app/resolver gates
    if not host.endswith(".aws.neon.tech"):
        return values
    present = sorted(DATABASE_TLS_NAMES & values.keys())
    if present:
        raise SecretsError(
            f"{label}: {','.join(present)} next to a Neon DATABASE_URL "
            "competes with the pinned root CA; remove it from the bundle")
    params = [(k, v) for k, v in urllib.parse.parse_qsl(
        url.query, keep_blank_values=True)
        if k != "sslmode" and k not in DATABASE_URL_TLS_FILE_PARAMS]
    params.append(("sslmode", "verify-full"))
    pinned = dict(values)
    pinned["DATABASE_URL"] = urllib.parse.urlunsplit((
        url.scheme, url.netloc, url.path,
        urllib.parse.urlencode(params), url.fragment))
    pinned["DATABASE_TLS_CA_PEM"] = neon_root_ca_pem()
    return pinned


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


def ensure_runtime_dir(path: Path, label: str) -> None:
    """Create a missing runtime directory (0700); never fix an existing one.

    Gen30 first apply: the running agent was still the previous
    generation, which did not know /run/rout-cron, so this script
    failed on the missing directory, deleted the working runtime
    files and broke the rollback restart. The decryptor must be
    self-sufficient across agent generations. A pre-existing path
    is left untouched here and judged by check_runtime_dir
    (symlink/mode/owner/tmpfs all fail closed there).
    """
    parent = path.parent
    try:
        os.mkdir(parent, 0o700)
    except FileExistsError:
        return
    except OSError as exc:
        raise SecretsError(f"{label} runtime directory cannot be created: {parent}") from exc
    os.chmod(parent, 0o700)  # umask must not widen or narrow it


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


def validate(values: dict[str, str], required: set[str], forbidden: set[str], label: str) -> None:
    missing = sorted(required - values.keys())
    if missing:
        raise SecretsError(f"{label}: missing required keys {','.join(missing)}")
    present_forbidden = sorted(forbidden & values.keys())
    if present_forbidden:
        raise SecretsError(f"{label}: forbidden keys present {','.join(present_forbidden)}")
    for key in sorted(required):
        value = values[key]
        if not value or PLACEHOLDER_RE.fullmatch(value):
            raise SecretsError(f"{label}: required key {key} is empty or a placeholder")
    # Mail contract values (names only in errors, never values).
    if label == "rout-admin" and "MAIL_TRANSPORT" in values:
        if values["MAIL_TRANSPORT"].strip().lower() != "internal-relay":
            raise SecretsError(
                f"{label}: MAIL_TRANSPORT must be internal-relay on admin "
                "(no SMTP/Brevo route from the admin bundle)")
        leftovers = sorted(
            k for k in values
            if k in {"BREVO_API_KEY", "MAIL_PROVIDER"} or k.startswith("SMTP_"))
        if leftovers:
            raise SecretsError(
                f"{label}: provider credentials forbidden in relay mode: "
                f"{','.join(leftovers)}")
        if values.get("ROUT_MAIL_RELAY_URL", "").strip() != RELAY_URL:
            raise SecretsError(
                f"{label}: ROUT_MAIL_RELAY_URL must be exactly {RELAY_URL}")
        if len(values.get(RELAY_SECRET_NAME, "").strip()) < 32:
            raise SecretsError(
                f"{label}: {RELAY_SECRET_NAME} missing or shorter than 32 chars")
        return
    if values.get("MAIL_PROVIDER", "").strip().lower() != "brevo":
        raise SecretsError(f"{label}: MAIL_PROVIDER must be brevo (HTTPS 443; SMTP egress is dropped)")
    if not re.fullmatch(r"xkeysib-[A-Za-z0-9_-]{16,}", values.get("BREVO_API_KEY", "").strip()):
        raise SecretsError(f"{label}: BREVO_API_KEY missing or not a v3 xkeysib- key")
    if label == "rout" and RELAY_SECRET_NAME in values and len(values[RELAY_SECRET_NAME].strip()) < 32:
        raise SecretsError(f"{label}: {RELAY_SECRET_NAME} shorter than 32 chars")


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


def decrypt_age(age_bin: str, identity: Path, ciphertext: Path, label: str) -> bytes:
    """Decrypt a plain age file (overlay) with the node identity.

    The overlay is dual-recipient age (node + operator SSH), not SOPS:
    SOPS binary mode would need the full bundle plaintext off-VM, which
    is exactly what the overlay exists to avoid.
    """
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/root" if os.geteuid() == 0 else os.environ.get("HOME", "/tmp"),
    }
    try:
        proc = subprocess.run(
            [age_bin, "--decrypt", "--identity", str(identity), str(ciphertext)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SecretsError(f"{label}: age decrypt could not run") from exc
    if proc.returncode != 0:
        # Never echo stderr (same rule as sops decrypt above).
        raise SecretsError(f"{label}: age decrypt failed (exit {proc.returncode})")
    if not proc.stdout:
        raise SecretsError(f"{label}: age decrypt returned empty plaintext")
    return proc.stdout


def parse_overlay(data: bytes, set_keys: set[str] = OVERLAY_SET_KEYS,
                  label: str = "rout-overlay",
                  allow_unset: bool = True) -> dict[str, str]:
    """Overlay/patch plaintext -> the exact set-values it may apply.

    Fail closed on anything outside the allowlist: every set-key
    required non-empty, SMTP_PASS_* allowed only empty (explicit
    unset), every other key name refused. Key names in errors are
    names only, never values.
    """
    values = parse_dotenv(data, label)
    unknown = sorted(
        key for key in values
        if key not in set_keys
        and not (allow_unset and key.startswith(OVERLAY_UNSET_PREFIX))
    )
    if unknown:
        raise SecretsError(
            f"{label}: keys outside allowlist {','.join(unknown)}")
    missing = sorted(set_keys - values.keys())
    if missing:
        raise SecretsError(
            f"{label}: missing required keys {','.join(missing)}")
    for key in sorted(set_keys):
        value = values[key]
        if not value or PLACEHOLDER_RE.fullmatch(value):
            raise SecretsError(
                f"{label}: {key} is empty or a placeholder")
        if any(char.isspace() for char in value):
            raise SecretsError(f"{label}: {key} contains whitespace")
    for key in sorted(values):
        if key.startswith(OVERLAY_UNSET_PREFIX) and values[key]:
            raise SecretsError(
                f"{label}: {key} must be empty (unset-only)")
    return {key: values[key] for key in sorted(set_keys)}


def parse_overlay_patch(data: bytes) -> dict[str, str]:
    """Patch plaintext -> exactly the Scaleway pair it may replace."""
    return parse_overlay(data, OVERLAY_PATCH_SET_KEYS,
                         "rout-overlay-patch")


def parse_overlay_audit(data: bytes) -> dict[str, str]:
    """Audit overlay plaintext -> exactly the #286 signer activation.

    Fail closed on value shape, not just key names: REQUIRE must be
    exactly "1", the private key must decode to a 48-byte Ed25519
    PKCS#8 DER (a wrong-algorithm or truncated key would otherwise
    install cleanly and only fail at the daily checkpoint, after
    REQUIRE had already refused the HMAC fallback), and the UA salt
    must be a fresh high-entropy token, never a copy of a signing
    secret by shape. SMTP_PASS_* unset lines are refused here: the
    audit overlay sets its three keys and touches nothing else.
    """
    values = parse_overlay(data, OVERLAY_AUDIT_SET_KEYS,
                           "rout-overlay-audit", allow_unset=False)
    if values["ROUT_AUDIT_REQUIRE_ED25519"] != "1":
        raise SecretsError(
            'rout-overlay-audit: ROUT_AUDIT_REQUIRE_ED25519 must be "1"')
    key_text = values["ROUT_AUDIT_SIGNING_PRIVATE_KEY"]
    try:
        der = base64.b64decode(
            key_text.replace("-", "+").replace("_", "/")
            + "=" * (-len(key_text) % 4),
            validate=True)
    except ValueError as exc:
        raise SecretsError(
            "rout-overlay-audit: ROUT_AUDIT_SIGNING_PRIVATE_KEY "
            "is not base64/base64url") from exc
    if len(der) != 48 or not der.startswith(ED25519_PKCS8_PREFIX):
        raise SecretsError(
            "rout-overlay-audit: ROUT_AUDIT_SIGNING_PRIVATE_KEY "
            "is not an Ed25519 PKCS#8 key")
    salt = values["ROUT_AUDIT_UA_SALT"]
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,}", salt):
        raise SecretsError(
            "rout-overlay-audit: ROUT_AUDIT_UA_SALT must be at "
            "least 32 chars of [A-Za-z0-9_-]")
    return values


def apply_overlay(
    app_values: dict[str, str], overlay_values: dict[str, str]
) -> tuple[dict[str, str], list[str]]:
    """Rout values with overlay set-keys applied and SMTP_PASS_* removed.

    Returns (merged, removed_names). Admin values never pass through
    here; the overlay is rout-only by construction.
    """
    merged = dict(app_values)
    merged.update(overlay_values)
    removed = sorted(
        key for key in merged if key.startswith(OVERLAY_UNSET_PREFIX))
    for key in removed:
        del merged[key]
    return merged, removed


def apply_overlay_audit(
    app_values: dict[str, str], audit_values: dict[str, str]
) -> dict[str, str]:
    """Rout values with the audit signer keys set, nothing else touched.

    Unlike apply_overlay this removes no SMTP_PASS_* and unsets
    nothing: the legacy ROUT_AUDIT_SIGNING_SECRET is retained in the
    rout env as the HMAC verify key for pre-#286 checkpoints until a
    separate unset generation removes it. Admin never passes here.
    """
    merged = dict(app_values)
    merged.update(audit_values)
    return merged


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


def load_values(
    identity: Path,
    app_ciphertext: Path,
    admin_ciphertext: Path,
    overlay_ciphertext: Path | None,
    sops_bin: str,
    age_bin: str,
    overlay_patch_ciphertext: Path | None = None,
    overlay_audit_ciphertext: Path | None = None,
) -> tuple[dict[str, str], dict[str, str], list[str]]:
    """Decrypt + validate rout/admin, applying overlay, patch, audit.

    Returns (app_values, admin_values, removed_smtp_names). Overlay,
    patch and audit touch rout only; admin values are returned
    exactly as decrypted. A patch without an overlay fails closed:
    stacked alone it would revert BREVO_API_KEY to the bundle value
    and restore SMTP_PASS_*. The audit overlay stacks last and is
    disjoint from both, so it needs neither and survives their
    rotation/removal; dropping it silently would downgrade
    checkpoint signing to the legacy HMAC secret.
    """
    check_regular_file(identity, "age identity", 0o600)
    check_regular_file(app_ciphertext, "rout ciphertext", 0o600)
    check_regular_file(admin_ciphertext, "rout-admin ciphertext", 0o600)
    app_plain = decrypt(sops_bin, identity, app_ciphertext, "rout")
    admin_plain = decrypt(sops_bin, identity, admin_ciphertext, "rout-admin")
    app_values = parse_dotenv(app_plain, "rout")
    admin_values = parse_dotenv(admin_plain, "rout-admin")
    removed: list[str] = []
    if overlay_patch_ciphertext is not None and overlay_ciphertext is None:
        raise SecretsError(
            "rout-overlay-patch: installed overlay missing; a "
            "Scaleway-only patch must stack on the overlay")
    if overlay_ciphertext is not None:
        check_regular_file(overlay_ciphertext, "rout overlay ciphertext", 0o600)
        overlay_plain = decrypt_age(
            age_bin, identity, overlay_ciphertext, "rout-overlay")
        app_values, removed = apply_overlay(
            app_values, parse_overlay(overlay_plain))
    if overlay_patch_ciphertext is not None:
        check_regular_file(
            overlay_patch_ciphertext, "rout overlay patch ciphertext",
            0o600)
        patch_plain = decrypt_age(
            age_bin, identity, overlay_patch_ciphertext,
            "rout-overlay-patch")
        app_values, patch_removed = apply_overlay(
            app_values, parse_overlay_patch(patch_plain))
        removed = sorted(set(removed) | set(patch_removed))
    if overlay_audit_ciphertext is not None:
        check_regular_file(
            overlay_audit_ciphertext, "rout overlay audit ciphertext",
            0o600)
        audit_plain = decrypt_age(
            age_bin, identity, overlay_audit_ciphertext,
            "rout-overlay-audit")
        app_values = apply_overlay_audit(
            app_values, parse_overlay_audit(audit_plain))
    validate(app_values, APP_REQUIRED, MAIL_FORBIDDEN, "rout")
    validate(admin_values, ADMIN_REQUIRED,
             ADMIN_FORBIDDEN | ADMIN_MAIL_FORBIDDEN, "rout-admin")
    # Neon TLS pin last, after every overlay: no overlay can widen it
    # (overlays cannot set DATABASE_URL or DATABASE_TLS_* at all).
    app_values = pin_neon_tls(app_values, "rout")
    admin_values = pin_neon_tls(admin_values, "rout-admin")
    # Cross-bundle relay proof: admin relay mode is only bootable when
    # the public app holds the same current relay secret (it verifies;
    # _PREVIOUS on rout is verify-only and needs no admin counterpart).
    # Values are compared, never printed.
    if admin_values.get("MAIL_TRANSPORT", "").strip().lower() == "internal-relay":
        if app_values.get(RELAY_SECRET_NAME, "") != admin_values.get(RELAY_SECRET_NAME, ""):
            raise SecretsError(
                "rout/rout-admin: ROUT_MAIL_RELAY_SECRET mismatch; "
                "admin relay mail would be refused at runtime")
    return app_values, admin_values, removed


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Pre-install proof for rout-pull: decrypt the installed bundles
    # plus a candidate overlay and validate the merged rout env,
    # writing nothing and never removing live runtime files. A bad
    # overlay is refused before it can be installed, so it can never
    # reach a boot where fail-closed would remove the runtime envs.
    check_overlay: Path | None = None
    check_overlay_patch: Path | None = None
    check_overlay_audit: Path | None = None
    if argv:
        if len(argv) == 2 and argv[0] == "--check-overlay":
            check_overlay = Path(argv[1])
        elif len(argv) == 2 and argv[0] == "--check-overlay-patch":
            check_overlay_patch = Path(argv[1])
        elif len(argv) == 2 and argv[0] == "--check-overlay-audit":
            check_overlay_audit = Path(argv[1])
        else:
            print("rout-secrets: FAIL usage: rout-secrets.py "
                  "[--check-overlay <age-file> | "
                  "--check-overlay-patch <age-file> | "
                  "--check-overlay-audit <age-file>]", file=sys.stderr)
            return 2
    secrets_dir = env_path("ROUT_SECRETS_DIR", "/etc/rout/secrets")
    identity = env_path("ROUT_SECRETS_AGE_KEY", str(secrets_dir / "age.key"))
    app_ciphertext = env_path(
        "ROUT_SECRETS_APP_CIPHERTEXT", str(secrets_dir / "rout.env.sops")
    )
    admin_ciphertext = env_path(
        "ROUT_SECRETS_ADMIN_CIPHERTEXT", str(secrets_dir / "rout-admin.env.sops")
    )
    installed_overlay = env_path(
        "ROUT_SECRETS_OVERLAY_CIPHERTEXT",
        str(secrets_dir / "rout-overlay.env.age"),
    )
    installed_patch = env_path(
        "ROUT_SECRETS_OVERLAY_PATCH_CIPHERTEXT",
        str(secrets_dir / "rout-overlay-patch.env.age"),
    )
    installed_audit = env_path(
        "ROUT_SECRETS_OVERLAY_AUDIT_CIPHERTEXT",
        str(secrets_dir / "rout-overlay-audit.env.age"),
    )
    app_runtime = env_path("ROUT_SECRETS_APP_RUNTIME", "/run/rout-app/runtime.env")
    admin_runtime = env_path(
        "ROUT_SECRETS_ADMIN_RUNTIME", "/run/rout-admin/runtime.env"
    )
    cron_runtime = env_path("ROUT_SECRETS_CRON_RUNTIME", "/run/rout-cron/runtime.env")
    app_uid = int(os.environ.get("ROUT_SECRETS_APP_UID", "10001"))
    admin_uid = int(os.environ.get("ROUT_SECRETS_ADMIN_UID", "10002"))
    # Root-owned: systemd (PID 1) reads EnvironmentFile before dropping
    # to the cron uid, so no app/monitor user can read the cron secret.
    cron_uid = int(os.environ.get(
        "ROUT_SECRETS_CRON_UID", "0" if os.geteuid() == 0 else str(os.geteuid())))
    sops_bin = os.environ.get("ROUT_SECRETS_SOPS_BIN", "/usr/bin/sops")
    age_bin = os.environ.get("ROUT_SECRETS_AGE_BIN", "/usr/bin/age")
    runtime_paths = [app_runtime, admin_runtime, cron_runtime]

    if check_overlay is not None:
        try:
            _, _, removed = load_values(
                identity, app_ciphertext, admin_ciphertext,
                check_overlay, sops_bin, age_bin,
                overlay_audit_ciphertext=(
                    installed_audit
                    if os.path.lexists(installed_audit) else None))
        except (SecretsError, OSError, ValueError) as exc:
            print(f"rout-secrets: FAIL check-overlay {exc}", file=sys.stderr)
            return 1
        print("ROUT_STEP=overlay_check_ok rout-only "
              f"set={','.join(sorted(OVERLAY_SET_KEYS))} "
              f"unset={','.join(removed) if removed else 'none'} "
              "admin=untouched")
        return 0

    if check_overlay_patch is not None:
        # Pre-install proof for a Scaleway-pair patch: the installed
        # overlay must exist and the stacked rout env must validate.
        # Writes nothing, never removes live runtime files.
        try:
            if not os.path.lexists(installed_overlay):
                raise SecretsError(
                    "rout-overlay-patch: installed overlay missing; "
                    "a Scaleway-only patch must stack on the overlay")
            _, _, removed = load_values(
                identity, app_ciphertext, admin_ciphertext,
                installed_overlay, sops_bin, age_bin,
                overlay_patch_ciphertext=check_overlay_patch,
                overlay_audit_ciphertext=(
                    installed_audit
                    if os.path.lexists(installed_audit) else None))
        except (SecretsError, OSError, ValueError) as exc:
            print("rout-secrets: FAIL check-overlay-patch "
                  f"{exc}", file=sys.stderr)
            return 1
        print("ROUT_STEP=overlay_patch_check_ok rout-only "
              f"set={','.join(sorted(OVERLAY_PATCH_SET_KEYS))} "
              "brevo=preserved-from-overlay "
              f"unset={','.join(removed) if removed else 'none'} "
              "admin=untouched")
        return 0

    if check_overlay_audit is not None:
        # Pre-install proof for the audit signer overlay: installed
        # overlay/patch (when present) plus the candidate audit
        # overlay must merge into a valid rout env, with the legacy
        # HMAC secret retained for verify-only custody. Writes
        # nothing, never removes live runtime files.
        try:
            app_values, _, removed = load_values(
                identity, app_ciphertext, admin_ciphertext,
                installed_overlay
                if os.path.lexists(installed_overlay) else None,
                sops_bin, age_bin,
                overlay_patch_ciphertext=(
                    installed_patch
                    if os.path.lexists(installed_patch) else None),
                overlay_audit_ciphertext=check_overlay_audit)
        except (SecretsError, OSError, ValueError) as exc:
            print("rout-secrets: FAIL check-overlay-audit "
                  f"{exc}", file=sys.stderr)
            return 1
        print("ROUT_STEP=overlay_audit_check_ok rout-only "
              f"set={','.join(sorted(OVERLAY_AUDIT_SET_KEYS))} "
              "require_ed25519=1 "
              "hmac_verify="
              + ("retained"
                 if app_values.get("ROUT_AUDIT_SIGNING_SECRET")
                 else "absent")
              + f" unset={','.join(removed) if removed else 'none'} "
              "admin=untouched")
        return 0

    # lexists, not exists: a dangling symlink overlay must fail closed
    # in load_values, never be silently ignored as "no overlay".
    overlay_ciphertext = (
        installed_overlay if os.path.lexists(installed_overlay) else None)
    patch_ciphertext = (
        installed_patch if os.path.lexists(installed_patch) else None)
    audit_ciphertext = (
        installed_audit if os.path.lexists(installed_audit) else None)
    try:
        ensure_runtime_dir(app_runtime, "rout")
        ensure_runtime_dir(admin_runtime, "rout-admin")
        ensure_runtime_dir(cron_runtime, "rout-cron")
        check_runtime_dir(app_runtime, app_uid, "rout")
        check_runtime_dir(admin_runtime, admin_uid, "rout-admin")
        check_runtime_dir(cron_runtime, cron_uid, "rout-cron")

        app_values, admin_values, removed = load_values(
            identity, app_ciphertext, admin_ciphertext,
            overlay_ciphertext, sops_bin, age_bin,
            overlay_patch_ciphertext=patch_ciphertext,
            overlay_audit_ciphertext=audit_ciphertext)

        # All plaintexts are valid before any runtime file appears.
        # Render single-quoted (literal dotenv) -- see render_runtime.
        # The cron file is derived, never copied: exactly the two keys
        # the runner needs, origin pinned to the loopback app publish
        # (a CLEANUP_ORIGIN in the app env cannot redirect cron calls).
        cron_values = {
            "CRON_SECRET": app_values["CRON_SECRET"],
            "CLEANUP_ORIGIN": "http://127.0.0.1:3000",
        }
        write_atomic(app_runtime, render_runtime(app_values), app_uid)
        try:
            write_atomic(admin_runtime, render_runtime(admin_values), admin_uid)
            write_atomic(cron_runtime, render_runtime(cron_values), cron_uid)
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
    overlay_state = (
        "rout-only set=" + ",".join(sorted(OVERLAY_SET_KEYS))
        + " unset=" + (",".join(removed) if removed else "none")
        if overlay_ciphertext is not None else "none")
    if patch_ciphertext is not None:
        overlay_state += (
            " patch=rout-only set="
            + ",".join(sorted(OVERLAY_PATCH_SET_KEYS)))
    if audit_ciphertext is not None:
        overlay_state += (
            " audit=rout-only set="
            + ",".join(sorted(OVERLAY_AUDIT_SET_KEYS))
            + " require_ed25519=1 hmac_verify="
            + ("retained"
               if app_values.get("ROUT_AUDIT_SIGNING_SECRET")
               else "absent"))
    # Console-visible reboot proof marker; contains no secret material.
    print(f"ROUT_STEP=secrets_ok boot_id={boot_id} app+admin+cron decrypted to tmpfs mode=0600 overlay={overlay_state}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
