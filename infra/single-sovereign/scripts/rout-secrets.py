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
- an optional internal overlay ciphertext
  (/etc/rout/secrets/rout-overlay-internal.env.age, age
  dual-recipient) may set exactly ALTCHA_HMAC_KEY,
  CARD_LIVENESS_SECRET, MASTODON_STATE_SECRET and CRON_SECRET
  (each a fresh >=43-char base64url token, pairwise distinct and
  different from the installed values) and must carry exactly
  ADMIN_BOOTSTRAP_TOKEN, ALTCHA_HMAC_KEY_PREVIOUS and
  MASTODON_STATE_SECRET_PREVIOUS empty (explicit unset, so no
  tainted dual-secret PREVIOUS survives). It stacks after
  overlay/patch and before the audit overlay. Rout gets the four
  set + three unset; admin is apply-if-present only: an existing
  ALTCHA_HMAC_KEY is replaced with the same new value and an
  existing ADMIN_BOOTSTRAP_TOKEN is removed, nothing is ever
  added to admin, and admin carrying CARD_LIVENESS_SECRET,
  MASTODON_STATE_SECRET or either PREVIOUS name fails closed
  (rotation would otherwise be silently incomplete). The cron
  env is derived from the rout CRON_SECRET, so app and timers
  flip atomically in the same install. Any other key or value
  shape fails closed;
- an optional rout-only audit overlay ciphertext
  (/etc/rout/secrets/rout-overlay-audit.env.age, age dual-recipient)
  may set exactly ROUT_AUDIT_SIGNING_PRIVATE_KEY (Ed25519 PKCS#8),
  ROUT_AUDIT_REQUIRE_ED25519=1 and ROUT_AUDIT_UA_SALT, stacked last
  (#286 checkpoint-signer activation). It touches nothing else: the
  legacy ROUT_AUDIT_SIGNING_SECRET stays in the rout env as the
  retained HMAC verify key until a separate unset generation, and
  the admin env is never touched. Any other key or value shape
  fails closed;
- both files are decrypted and validated before either is installed;
- any failure removes both runtime files (fail closed, no stale secrets);
- secret values are never printed.
"""
from __future__ import annotations

import base64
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
# Internal overlay (blind internal batch): four set + three explicit
# unset, exact shape. The PREVIOUS names must go with the rotation:
# dual-secret verification accepts [CURRENT, PREVIOUS], so leaving a
# tainted PREVIOUS installed would keep the old key valid. The
# bootstrap token is unset-only here: a non-empty value in this
# overlay would be a bootstrap (re)install carrier, never a rotation.
OVERLAY_INTERNAL_SET_KEYS = {
    "ALTCHA_HMAC_KEY",
    "CARD_LIVENESS_SECRET",
    "MASTODON_STATE_SECRET",
    "CRON_SECRET",
}
OVERLAY_INTERNAL_UNSET_KEYS = {
    "ADMIN_BOOTSTRAP_TOKEN",
    "ALTCHA_HMAC_KEY_PREVIOUS",
    "MASTODON_STATE_SECRET_PREVIOUS",
}
# Admin names whose presence would make the rotation silently
# incomplete: this overlay never writes them into admin, so an admin
# bundle carrying one must stop the install for its own decision.
# (CRON_SECRET in admin is already ADMIN_FORBIDDEN.)
OVERLAY_INTERNAL_ADMIN_REFUSE_KEYS = {
    "CARD_LIVENESS_SECRET",
    "MASTODON_STATE_SECRET",
    "ALTCHA_HMAC_KEY_PREVIOUS",
    "MASTODON_STATE_SECRET_PREVIOUS",
}
# token_urlsafe(32) is 43 chars; the maker uses token_urlsafe(48).
OVERLAY_INTERNAL_VALUE_RE = re.compile(r"^[A-Za-z0-9_-]{43,}$")
OVERLAY_UNSET_PREFIX = "SMTP_PASS_"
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
    if values.get("MAIL_PROVIDER", "").strip().lower() != "brevo":
        raise SecretsError(f"{label}: MAIL_PROVIDER must be brevo (HTTPS 443; SMTP egress is dropped)")
    if not re.fullmatch(r"xkeysib-[A-Za-z0-9_-]{16,}", values.get("BREVO_API_KEY", "").strip()):
        raise SecretsError(f"{label}: BREVO_API_KEY missing or not a v3 xkeysib- key")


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


def parse_overlay_internal(data: bytes) -> dict[str, str]:
    """Internal overlay plaintext -> exactly the four blind set-values.

    Exact shape, fail closed: the four set-keys required, the three
    unset-keys required empty (a missing unset line is refused, so
    bootstrap/PREVIOUS removal is explicit in the ciphertext, never
    assumed), every other key name refused -- including SMTP_PASS_*
    unset lines and any admin-only name. Values must be fresh
    high-entropy base64url tokens, pairwise distinct: reusing one
    value across ALTCHA/card/Mastodon/cron would collapse the
    separation the rotation exists to create.
    """
    label = "rout-overlay-internal"
    values = parse_dotenv(data, label)
    allowed = OVERLAY_INTERNAL_SET_KEYS | OVERLAY_INTERNAL_UNSET_KEYS
    unknown = sorted(set(values) - allowed)
    if unknown:
        raise SecretsError(
            f"{label}: keys outside allowlist {','.join(unknown)}")
    missing = sorted(allowed - set(values))
    if missing:
        raise SecretsError(
            f"{label}: missing required keys {','.join(missing)}")
    for key in sorted(OVERLAY_INTERNAL_UNSET_KEYS):
        if values[key]:
            raise SecretsError(
                f"{label}: {key} must be empty (unset-only)")
    for key in sorted(OVERLAY_INTERNAL_SET_KEYS):
        if not OVERLAY_INTERNAL_VALUE_RE.fullmatch(values[key]):
            raise SecretsError(
                f"{label}: {key} must be at least 43 chars of "
                "base64url [A-Za-z0-9_-]")
    if len({values[key] for key in OVERLAY_INTERNAL_SET_KEYS}) != \
            len(OVERLAY_INTERNAL_SET_KEYS):
        raise SecretsError(
            f"{label}: set values must be pairwise distinct")
    return {key: values[key] for key in sorted(OVERLAY_INTERNAL_SET_KEYS)}


def apply_overlay_internal(
    app_values: dict[str, str],
    admin_values: dict[str, str],
    internal_values: dict[str, str],
) -> tuple[dict[str, str], dict[str, str], tuple[str, str]]:
    """Rout 4-set/3-unset + admin apply-if-present; state for markers.

    Returns (app, admin, (admin_altcha, admin_bootstrap)) with each
    state replaced|removed|absent -- names/states only, never
    values. A new value equal to the installed rout (or admin
    ALTCHA) value, or to a PREVIOUS value it replaces, is refused:
    re-encrypting the old secret is not a rotation. Admin gains no
    key it did not already carry.
    """
    label = "rout-overlay-internal"
    refuse = sorted(OVERLAY_INTERNAL_ADMIN_REFUSE_KEYS & set(admin_values))
    if refuse:
        raise SecretsError(
            f"{label}: admin carries {','.join(refuse)}; internal "
            "rotation would be incomplete, refusing")
    for key in sorted(OVERLAY_INTERNAL_SET_KEYS):
        if app_values.get(key) == internal_values[key]:
            raise SecretsError(
                f"{label}: {key} equals the installed rout value; "
                "not a rotation")
    if admin_values.get("ALTCHA_HMAC_KEY") == \
            internal_values["ALTCHA_HMAC_KEY"]:
        raise SecretsError(
            f"{label}: ALTCHA_HMAC_KEY equals the installed admin "
            "value; not a rotation")
    for previous, current in (
            ("ALTCHA_HMAC_KEY_PREVIOUS", "ALTCHA_HMAC_KEY"),
            ("MASTODON_STATE_SECRET_PREVIOUS", "MASTODON_STATE_SECRET")):
        if app_values.get(previous) and \
                app_values[previous] == internal_values[current]:
            raise SecretsError(
                f"{label}: {current} equals the installed "
                f"{previous} value; not a rotation")
    app = dict(app_values)
    app.update(internal_values)
    for key in OVERLAY_INTERNAL_UNSET_KEYS:
        app.pop(key, None)
    admin = dict(admin_values)
    if "ALTCHA_HMAC_KEY" in admin:
        admin["ALTCHA_HMAC_KEY"] = internal_values["ALTCHA_HMAC_KEY"]
        admin_altcha = "replaced"
    else:
        admin_altcha = "absent"
    if "ADMIN_BOOTSTRAP_TOKEN" in admin:
        del admin["ADMIN_BOOTSTRAP_TOKEN"]
        admin_bootstrap = "removed"
    else:
        admin_bootstrap = "absent"
    return app, admin, (admin_altcha, admin_bootstrap)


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
    overlay_internal_ciphertext: Path | None = None,
) -> tuple[dict[str, str], dict[str, str], list[str],
           tuple[str, str] | None]:
    """Decrypt + validate rout/admin, applying every overlay slot.

    Returns (app_values, admin_values, removed_smtp_names,
    internal_admin_state). Overlay, patch and audit touch rout only.
    The internal overlay stacks after overlay/patch and before
    audit: rout gets its 4 set + 3 unset, admin only the
    apply-if-present ALTCHA replace / bootstrap removal (state
    reported, values never). A patch without an overlay fails
    closed: stacked alone it would revert BREVO_API_KEY to the
    bundle value and restore SMTP_PASS_*. The audit overlay stacks
    last and is disjoint from the rest, so it needs none of them
    and survives their rotation/removal; dropping it silently
    would downgrade checkpoint signing to the legacy HMAC secret.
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
    internal_state: tuple[str, str] | None = None
    if overlay_internal_ciphertext is not None:
        check_regular_file(
            overlay_internal_ciphertext,
            "rout overlay internal ciphertext", 0o600)
        internal_plain = decrypt_age(
            age_bin, identity, overlay_internal_ciphertext,
            "rout-overlay-internal")
        app_values, admin_values, internal_state = \
            apply_overlay_internal(
                app_values, admin_values,
                parse_overlay_internal(internal_plain))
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
    validate(admin_values, ADMIN_REQUIRED, ADMIN_FORBIDDEN | MAIL_FORBIDDEN, "rout-admin")
    return app_values, admin_values, removed, internal_state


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
    check_overlay_internal: Path | None = None
    if argv:
        if len(argv) == 2 and argv[0] == "--check-overlay":
            check_overlay = Path(argv[1])
        elif len(argv) == 2 and argv[0] == "--check-overlay-patch":
            check_overlay_patch = Path(argv[1])
        elif len(argv) == 2 and argv[0] == "--check-overlay-audit":
            check_overlay_audit = Path(argv[1])
        elif len(argv) == 2 and argv[0] == "--check-overlay-internal":
            check_overlay_internal = Path(argv[1])
        else:
            print("rout-secrets: FAIL usage: rout-secrets.py "
                  "[--check-overlay <age-file> | "
                  "--check-overlay-patch <age-file> | "
                  "--check-overlay-internal <age-file> | "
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
    installed_internal = env_path(
        "ROUT_SECRETS_OVERLAY_INTERNAL_CIPHERTEXT",
        str(secrets_dir / "rout-overlay-internal.env.age"),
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
            _, _, removed, _ = load_values(
                identity, app_ciphertext, admin_ciphertext,
                check_overlay, sops_bin, age_bin,
                overlay_audit_ciphertext=(
                    installed_audit
                    if os.path.lexists(installed_audit) else None),
                overlay_internal_ciphertext=(
                    installed_internal
                    if os.path.lexists(installed_internal) else None))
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
            _, _, removed, _ = load_values(
                identity, app_ciphertext, admin_ciphertext,
                installed_overlay, sops_bin, age_bin,
                overlay_patch_ciphertext=check_overlay_patch,
                overlay_audit_ciphertext=(
                    installed_audit
                    if os.path.lexists(installed_audit) else None),
                overlay_internal_ciphertext=(
                    installed_internal
                    if os.path.lexists(installed_internal) else None))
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
            app_values, _, removed, _ = load_values(
                identity, app_ciphertext, admin_ciphertext,
                installed_overlay
                if os.path.lexists(installed_overlay) else None,
                sops_bin, age_bin,
                overlay_patch_ciphertext=(
                    installed_patch
                    if os.path.lexists(installed_patch) else None),
                overlay_audit_ciphertext=check_overlay_audit,
                overlay_internal_ciphertext=(
                    installed_internal
                    if os.path.lexists(installed_internal) else None))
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

    if check_overlay_internal is not None:
        # Pre-install proof for the blind internal batch: installed
        # overlay/patch/audit (when present) plus the candidate
        # internal overlay must merge into valid rout+admin envs --
        # exact 4 set / 3 unset, fresh distinct values, admin
        # apply-if-present state -- before rout-pull may install
        # it. Writes nothing, never removes live runtime files.
        try:
            app_values, admin_values, removed, internal_state = \
                load_values(
                    identity, app_ciphertext, admin_ciphertext,
                    installed_overlay
                    if os.path.lexists(installed_overlay) else None,
                    sops_bin, age_bin,
                    overlay_patch_ciphertext=(
                        installed_patch
                        if os.path.lexists(installed_patch) else None),
                    overlay_audit_ciphertext=(
                        installed_audit
                        if os.path.lexists(installed_audit) else None),
                    overlay_internal_ciphertext=check_overlay_internal)
            assert internal_state is not None
            # Cron derivation proof, names only: the cron env is
            # built from this exact rout CRON_SECRET in main(), so
            # app and timers cannot flip to different values.
            if not app_values.get("CRON_SECRET"):
                raise SecretsError(
                    "rout-overlay-internal: rout CRON_SECRET missing "
                    "after merge; cron derivation would fail")
            if "CRON_SECRET" in admin_values:
                raise SecretsError(
                    "rout-overlay-internal: CRON_SECRET present in "
                    "admin after merge")
        except (SecretsError, OSError, ValueError) as exc:
            print("rout-secrets: FAIL check-overlay-internal "
                  f"{exc}", file=sys.stderr)
            return 1
        print("ROUT_STEP=overlay_internal_check_ok "
              "scope=rout+admin-apply-if-present "
              f"set={','.join(sorted(OVERLAY_INTERNAL_SET_KEYS))} "
              f"unset={','.join(sorted(OVERLAY_INTERNAL_UNSET_KEYS))} "
              f"admin_altcha={internal_state[0]} "
              f"admin_bootstrap={internal_state[1]} "
              "cron=derived-from-rout")
        return 0

    # lexists, not exists: a dangling symlink overlay must fail closed
    # in load_values, never be silently ignored as "no overlay".
    overlay_ciphertext = (
        installed_overlay if os.path.lexists(installed_overlay) else None)
    patch_ciphertext = (
        installed_patch if os.path.lexists(installed_patch) else None)
    audit_ciphertext = (
        installed_audit if os.path.lexists(installed_audit) else None)
    internal_ciphertext = (
        installed_internal
        if os.path.lexists(installed_internal) else None)
    try:
        ensure_runtime_dir(app_runtime, "rout")
        ensure_runtime_dir(admin_runtime, "rout-admin")
        ensure_runtime_dir(cron_runtime, "rout-cron")
        check_runtime_dir(app_runtime, app_uid, "rout")
        check_runtime_dir(admin_runtime, admin_uid, "rout-admin")
        check_runtime_dir(cron_runtime, cron_uid, "rout-cron")

        app_values, admin_values, removed, internal_state = load_values(
            identity, app_ciphertext, admin_ciphertext,
            overlay_ciphertext, sops_bin, age_bin,
            overlay_patch_ciphertext=patch_ciphertext,
            overlay_audit_ciphertext=audit_ciphertext,
            overlay_internal_ciphertext=internal_ciphertext)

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
    if internal_ciphertext is not None and internal_state is not None:
        overlay_state += (
            " internal=rout+admin-apply-if-present set="
            + ",".join(sorted(OVERLAY_INTERNAL_SET_KEYS))
            + " unset="
            + ",".join(sorted(OVERLAY_INTERNAL_UNSET_KEYS))
            + f" admin_altcha={internal_state[0]}"
            + f" admin_bootstrap={internal_state[1]}"
            + " cron=derived-from-rout")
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
