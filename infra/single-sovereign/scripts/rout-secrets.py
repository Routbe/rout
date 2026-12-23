#!/usr/bin/env python3
"""Decrypt age/SOPS env files into tmpfs for the single-sovereign node.

Production contract:
- ciphertext and the age identity live under /etc/rout/secrets (root-only);
- plaintext is written only to /run/rout-app/runtime.env and
  /run/rout-admin/runtime.env, mode 0600, owned by the app users, plus
  /run/rout-cron/runtime.env (root-owned 0600, read by PID 1 for the
  cron units) carrying exactly CRON_SECRET + CLEANUP_ORIGIN — the cron
  runner never sees the full app env;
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

# Mail contract (2026-12-23, ADR-4): rout sends via Brevo HTTPS 443;
# rout-admin sends via its own Infomaniak SMTP device passwords and
# carries NO Brevo key. nftables opens TCP 465 only from the admin
# bridge (172.31.241.0/24) to the pinned mail.infomaniak.com addresses.
# A bundle that does not match its contract silently loses login mail;
# refuse to boot instead. CI fake-Brevo overrides never reach prod.
APP_MAIL_REQUIRED = {"MAIL_PROVIDER", "BREVO_API_KEY"}
APP_MAIL_FORBIDDEN = {"MAIL_TRANSPORT", "BREVO_ENDPOINT_OVERRIDE", "ROUT_CI_FAKE_BREVO"}
ADMIN_MAIL_REQUIRED = {
    "MAIL_TRANSPORT", "SMTP_HOST", "SMTP_PORT",
    "SMTP_USER_AUTH", "SMTP_PASS_AUTH",
    "SMTP_USER_SYSTEM", "SMTP_PASS_SYSTEM",
}
ADMIN_MAIL_FORBIDDEN = {
    "MAIL_PROVIDER", "BREVO_API_KEY",
    "BREVO_ENDPOINT_OVERRIDE", "ROUT_CI_FAKE_BREVO",
}
APP_REQUIRED = {
    "PUBLIC_ORIGIN",
    "DATABASE_URL",
    "CRON_SECRET",
    "BETTER_AUTH_SECRET",
    "READYZ_TOKEN",
} | APP_MAIL_REQUIRED
ADMIN_REQUIRED = {
    "PUBLIC_ORIGIN",
    "DATABASE_URL",
    "BETTER_AUTH_SECRET",
    "READYZ_TOKEN",
} | ADMIN_MAIL_REQUIRED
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


def validate(values: dict[str, str], required: set[str], forbidden: set[str], label: str, mail: str) -> None:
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
    if mail == "brevo":
        if values.get("MAIL_PROVIDER", "").strip().lower() != "brevo":
            raise SecretsError(f"{label}: MAIL_PROVIDER must be brevo (HTTPS 443)")
        if not re.fullmatch(r"xkeysib-[A-Za-z0-9_-]{16,}", values.get("BREVO_API_KEY", "").strip()):
            raise SecretsError(f"{label}: BREVO_API_KEY missing or not a v3 xkeysib- key")
    elif mail == "smtp":
        # Exact pin: nft egress 465 reaches only mail.infomaniak.com,
        # so any other host/port/user would silently lose login mail.
        exact = {
            "MAIL_TRANSPORT": "infomaniak-smtp",
            "SMTP_HOST": "mail.infomaniak.com",
            "SMTP_PORT": "465",
            "SMTP_USER_AUTH": "auth@rout.be",
            "SMTP_USER_SYSTEM": "system@rout.be",
        }
        for key, want in exact.items():
            if values.get(key, "").strip() != want:
                raise SecretsError(f"{label}: {key} must be {want}")
    else:
        raise SecretsError(f"{label}: unknown mail contract {mail}")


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
    cron_runtime = env_path("ROUT_SECRETS_CRON_RUNTIME", "/run/rout-cron/runtime.env")
    app_uid = int(os.environ.get("ROUT_SECRETS_APP_UID", "10001"))
    admin_uid = int(os.environ.get("ROUT_SECRETS_ADMIN_UID", "10002"))
    # Root-owned: systemd (PID 1) reads EnvironmentFile before dropping
    # to the cron uid, so no app/monitor user can read the cron secret.
    cron_uid = int(os.environ.get(
        "ROUT_SECRETS_CRON_UID", "0" if os.geteuid() == 0 else str(os.geteuid())))
    sops_bin = os.environ.get("ROUT_SECRETS_SOPS_BIN", "/usr/bin/sops")
    runtime_paths = [app_runtime, admin_runtime, cron_runtime]

    try:
        check_regular_file(identity, "age identity", 0o600)
        check_regular_file(app_ciphertext, "rout ciphertext", 0o600)
        check_regular_file(admin_ciphertext, "rout-admin ciphertext", 0o600)
        ensure_runtime_dir(app_runtime, "rout")
        ensure_runtime_dir(admin_runtime, "rout-admin")
        ensure_runtime_dir(cron_runtime, "rout-cron")
        check_runtime_dir(app_runtime, app_uid, "rout")
        check_runtime_dir(admin_runtime, admin_uid, "rout-admin")
        check_runtime_dir(cron_runtime, cron_uid, "rout-cron")

        app_plain = decrypt(sops_bin, identity, app_ciphertext, "rout")
        admin_plain = decrypt(sops_bin, identity, admin_ciphertext, "rout-admin")
        app_values = parse_dotenv(app_plain, "rout")
        admin_values = parse_dotenv(admin_plain, "rout-admin")
        validate(app_values, APP_REQUIRED, APP_MAIL_FORBIDDEN, "rout", "brevo")
        validate(admin_values, ADMIN_REQUIRED, ADMIN_FORBIDDEN | ADMIN_MAIL_FORBIDDEN, "rout-admin", "smtp")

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
    # Console-visible reboot proof marker; contains no secret material.
    print(f"ROUT_STEP=secrets_ok boot_id={boot_id} app+admin+cron decrypted to tmpfs mode=0600")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
