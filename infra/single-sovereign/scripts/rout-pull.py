#!/usr/bin/env python3
"""GitOps pull agent for the single-sovereign VM.

Management route when inbound/WireGuard management is unavailable: the VM
polls desired-state.json from the protected main branch over HTTPS, deploys
only commits that are ancestors of origin/main, downloads age/SOPS secret
ciphertext from a private Infomaniak Object Storage bucket via short-lived
presigned URLs (sha256 verified before install); production ciphertext is
never stored in this public repo, builds images locally from the pinned commit, and restarts the
bundle. No inbound management port, no token on the VM, no plaintext secret
in Git, cloud-init or metadata.

Trust root, stated plainly: TLS to GitHub + branch protection / required
signed squash merges on main. A compromised GitHub account with merge rights
can deploy code here; that is the same trust already placed in main. Secret ciphertext lives only in a private
Infomaniak Object Storage bucket; desired-state carries a presigned URL
valid at most 3600s plus the sha256 pin, and the object is deleted after
install. Ciphertext is age-encrypted to an identity generated on the VM
whose private key never leaves it.
"""
import calendar
import fcntl
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REPO = "Routbe/rout"
DESIRED_BASE_URL = os.environ.get(
    "ROUT_PULL_DESIRED_BASE_URL",
    f"https://raw.githubusercontent.com/{REPO}/main/infra/single-sovereign/gitops",
)
# Explicit full URL wins (CI fixture); otherwise the file name is
# derived from the instance pin below. Legacy VMs (no instance-id)
# keep polling desired-state.json exactly as before.
DESIRED_URL = os.environ.get("ROUT_PULL_DESIRED_URL")
REPO_URL = os.environ.get("ROUT_PULL_REPO_URL", f"https://github.com/{REPO}.git")
ROOT = Path(os.environ.get("ROUT_PULL_ROOT", "/"))
STATE_DIR = ROOT / "var/lib/rout-pull"
REPO_DIR = ROOT / "opt/rout/repo"
BUNDLE_DIR = ROOT / "opt/rout/single-sovereign"
PULL_DIR = ROOT / "opt/rout/pull"
SECRETS_DIR = ROOT / "etc/rout/secrets"
ENV_FILE = ROOT / "etc/rout/single-sovereign.env"
SYSTEMD_DIR = ROOT / "etc/systemd/system"
NFT_CONF = ROOT / "etc/nftables.conf"
# Instance pin (blue/green): written by cloud-init only, never touched
# by install_bundle (which overwrites systemd units every apply, so
# unit env cannot carry identity). Absent = legacy single VM (v8):
# desired-state.json, schema-1 strict, byte-identical behaviour.
# Present = this VM polls desired-state-<instance>.json and refuses
# any desired-state whose instance field differs, before any secret
# download (ciphertext is age-encrypted to one VM; installing the
# other VM's ciphertext would destroy this VM's working copy).
INSTANCE_ID_FILE = ROOT / "etc/rout/instance-id"
DOCKER_DAEMON_JSON = ROOT / "etc/docker/daemon.json"
DOCKER_ROOT = ROOT / "var/lib/docker"
JOURNALD_DROPIN = ROOT / "etc/systemd/journald.conf.d/rout.conf"
# Cron schedule state: standby marker (world-readable, no secret; the
# cron units ExecCondition on it and the heartbeat checker skips on
# standby) + heartbeat state dir (enabled-at baseline, per-job
# heartbeats written by rout-cron.py as uid 10004).
CRON_STANDBY_MARKER = ROOT / "etc/rout/cron-standby"
CRON_STATE_DIR = ROOT / "var/lib/rout-cron"
# Last generation whose custody export was successfully started by
# activate() (see trigger_custody_export); no secret material.
CUSTODY_EXPORT_STATE = STATE_DIR / "custody-export.json"
# Last generation whose storage check was successfully started by
# activate() (see trigger_storage_check); no secret material.
STORAGE_CHECK_STATE = STATE_DIR / "storage-check.json"
# Shared with rout-prune.py: a prune must never race a deploy.
DEPLOY_LOCK = ROOT / "run/rout-deploy.lock"
# Disk preflight: prune below 15GiB free, abort the apply below 8GiB
# (gen27 filled the disk with per-generation images/build cache and
# the agent could no longer self-update a fix). Env overrides exist
# for CI fixtures, like the docker/systemctl boundary overrides.
DISK_PRUNE_BYTES = int(float(os.environ.get("ROUT_PULL_DISK_PRUNE_GIB", "15")) * 1024**3)
DISK_ABORT_BYTES = int(float(os.environ.get("ROUT_PULL_DISK_ABORT_GIB", "8")) * 1024**3)
BUILDER_KEEP_STORAGE = "15GB"
# Command overrides exist for CI tests (docker/systemctl boundary only).
DOCKER = os.environ.get("ROUT_PULL_DOCKER", "docker")
DOCKERD = os.environ.get("ROUT_PULL_DOCKERD", "dockerd")
SYSTEMCTL = os.environ.get("ROUT_PULL_SYSTEMCTL", "systemctl")
GIT = os.environ.get("ROUT_PULL_GIT", "git")
SKIP_SYSTEMD = os.environ.get("ROUT_PULL_SKIP_SYSTEMD") == "1"
SKIP_NFT = os.environ.get("ROUT_PULL_SKIP_NFT") == "1"
# Pre-host-network IPv6 shim units; removed/disabled on every apply so
# they can never hold [::]:80/443 against Caddy's dual-stack bind.
LEGACY_V6_UNITS = ("rout-v6-http.socket", "rout-v6-https.socket",
                   "rout-v6-https-udp.socket", "rout-v6-http.service",
                   "rout-v6-https.service", "rout-v6-https-udp.service")

COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# Production ciphertext: private Infomaniak Object Storage only, fetched
# via a short-lived presigned URL. Never a public GitHub release asset.
SECRET_HOSTS_SUFFIX = (".infomaniak.cloud", ".infomaniak.com")
# 60 min cap: raw.githubusercontent cache (~5 min) + 2 min timer +
# secret download (now before the repo fetch) must fit inside the
# presign window; generate the URL immediately before merging the
# desired-state PR. Note: a VM still running the pre-fix agent caps at
# 900s until its first successful apply self-updates this file, so the
# first generation after this change must still fit 900s.
MAX_PRESIGN_SECONDS = 3600
CONSOLE = os.environ.get("ROUT_PULL_CONSOLE", "/dev/console")
CURRENT_GENERATION = -1
CURRENT_PHASE = "start"
STATUS_RESULT = "failed"  # disk_abort/instance_mismatch set this before raising
# Auto-rollback + circuit breaker (gen8 outage: activate failed every
# 2 min forever, caddy stuck `created`, no fallback to the healthy
# stack). Before any bundle swap the agent snapshots the last healthy
# bundle + rendered env (image tags inside) as N-1; a failed
# install/activate/health-gate restores N-1 atomically and restarts
# it. After MAX_IDENTICAL_FAILURES identical failures for one
# generation/commit the breaker opens: no more retries until a new
# generation lands. The agent itself is never rolled back, or the
# breaker would roll itself away.
PREV_BUNDLE_DIR = ROOT / "opt/rout/single-sovereign.prev"
PREV_ENV_FILE = STATE_DIR / "prev-single-sovereign.env"
FAILURES_FILE = STATE_DIR / "failures.json"
MAX_IDENTICAL_FAILURES = 3
HEALTH_TIMEOUT = float(os.environ.get("ROUT_PULL_HEALTH_TIMEOUT", "240"))
HEALTH_POLL = float(os.environ.get("ROUT_PULL_HEALTH_POLL", "5"))


class ExpiredSecretUrlError(ValueError):
    """Presigned secret URL whose expiry is not in the future."""


class InstanceMismatchError(ValueError):
    """Desired-state addressed to a different instance than this VM."""


class DiskPreflightError(RuntimeError):
    """Free disk below the abort threshold even after pruning."""


INSTANCE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}$")
INSTANCE_ROLES = ("standby", "active")
CADDY_MODES = ("internal", "acme")


def read_instance_id():
    """None = legacy VM. A present but unreadable/invalid pin fails
    closed: silently falling back to the legacy file on a blue/green
    VM would make both VMs fight over one desired-state again."""
    if not INSTANCE_ID_FILE.exists():
        return None
    instance = INSTANCE_ID_FILE.read_text().strip()
    if not INSTANCE_RE.match(instance):
        raise ValueError(f"instance-id invalid: {instance!r}")
    return instance


def desired_url(instance):
    if DESIRED_URL:
        return DESIRED_URL
    name = "desired-state.json" if instance is None \
        else f"desired-state-{instance}.json"
    return f"{DESIRED_BASE_URL}/{name}"


def validate_secret_url(url, now=None):
    u = urllib.parse.urlparse(url)
    if u.scheme != "https" or not u.hostname:
        raise ValueError("secret url must be https")
    if u.username or u.password:
        raise ValueError("secret url must not embed credentials")
    if not u.hostname.endswith(SECRET_HOSTS_SUFFIX):
        raise ValueError(f"secret url host not Infomaniak Object Storage: {u.hostname}")
    q = urllib.parse.parse_qs(u.query)
    now = int(time.time()) if now is None else int(now)
    # S3 SigV4 presign or Swift TempURL; both must carry a signature and
    # a strict 0 < expiry - vm_epoch <= MAX_PRESIGN_SECONDS window. An
    # already-expired URL is its own error class so console/journal and
    # status.json say "expired" instead of a generic validation failure
    # (gen1/gen2 failed invisibly this way).
    if "X-Amz-Signature" in q:
        exp = q.get("X-Amz-Expires", [""])[0]
        if not exp.isdigit() or not (0 < int(exp) <= MAX_PRESIGN_SECONDS):
            raise ValueError(
                f"presigned url expiry must be 1..{MAX_PRESIGN_SECONDS} seconds")
        amz_date = q.get("X-Amz-Date", [""])[0]
        if amz_date:
            try:
                minted = calendar.timegm(time.strptime(
                    amz_date, "%Y%m%dT%H%M%SZ"))
            except (ValueError, OverflowError):
                raise ValueError("presigned url X-Amz-Date invalid")
            if minted + int(exp) - now <= 0:
                raise ExpiredSecretUrlError(
                    f"presigned url expired expiry_epoch={minted + int(exp)} vm_epoch={now}")
    elif "temp_url_sig" in q:
        exp = q.get("temp_url_expires", [""])[0]
        if not exp.isdigit():
            raise ValueError("tempurl expiry must be an epoch integer")
        remaining = int(exp) - now
        if remaining <= 0:
            raise ExpiredSecretUrlError(
                f"tempurl expired expiry_epoch={exp} vm_epoch={now}")
        if remaining > MAX_PRESIGN_SECONDS:
            raise ValueError(
                f"tempurl expiry must be within {MAX_PRESIGN_SECONDS} seconds")
    else:
        raise ValueError("secret url is not presigned (no signature)")
    return url


EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


_SENSITIVE_QS = re.compile(
    r"((?:^|[?&;\s])(?:temp_url_sig|temp_url_expires|X-Amz-[A-Za-z-]+|sig|"
    r"signature|token|secret|password|key)=)[^&\s'\"]+",
    re.IGNORECASE | re.MULTILINE)
_URL_QUERY = re.compile(r"(https?://[^\s'\"?]+)\?[^\s'\"]+")
_URL_USERINFO = re.compile(r"(://)[^/@\s'\"]+@")
_BEARER = re.compile(r"(?i)(authorization:\s*bearer\s+)[^\s'\"]+")


def redact(text):
    """Strip every URL query string and any sensitive key=value pair.
    TempURL/SigV4 signatures and tokens must never reach journal,
    console or status; env names/values are never logged at all."""
    out = _URL_QUERY.sub(r"\1?<redacted>", str(text))
    out = _URL_USERINFO.sub(r"\1<redacted>@", out)
    out = _BEARER.sub(r"\1<redacted>", out)
    return _SENSITIVE_QS.sub(r"\1<redacted>", out)


def _emit(line):
    print(line, flush=True)  # journal via systemd stdout
    try:
        with open(CONSOLE, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass  # console is best-effort diagnostics, never a failure mode


def log(msg):
    _emit(f"rout-pull: {redact(msg)}")


def marker(phase, http_status=None, exit_code=None, error=None):
    parts = [f"ROUT_PULL vm_epoch={int(time.time())}",
             f"generation={CURRENT_GENERATION}", f"phase={phase}"]
    if http_status is not None:
        parts.append(f"http_status={http_status}")
    if exit_code is not None:
        parts.append(f"exit_code={exit_code}")
    if error is not None:
        short = redact(str(error))[:160].replace(" ", "_")
        parts.append(f"error={type(error).__name__}:{short}")
    _emit(" ".join(parts))


def _stderr_tail(text, lines=15):
    """Last lines of captured stderr, redacted and length-capped, for
    console/journal. Gen3 failed with docker exit 1 and no visible
    reason because stderr went only to the journal; the Nova console
    is the only vantage point, so the tail must reach it. Redaction
    strips URL query strings and sensitive key=value pairs first."""
    if not text:
        return []
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    return [redact(line)[:240] for line in text.strip().splitlines()[-lines:]
            if line.strip()]


def run(cmd, timeout=300, **kw):
    log("+ " + " ".join(str(c) for c in cmd))
    # Capture stderr (stdout stays inherited for journal): on failure
    # the redacted tail is emitted to console+journal, on success it
    # is dropped so build progress cannot flood the console.
    kw.setdefault("stderr", subprocess.PIPE)
    try:
        return subprocess.run(cmd, check=True, text=True, timeout=timeout, **kw)
    except subprocess.CalledProcessError as e:
        marker("subprocess", exit_code=e.returncode, error=e)
        for line in _stderr_tail(e.stderr):
            log(f"stderr: {line}")
        raise
    except subprocess.TimeoutExpired as e:
        marker("subprocess_timeout", error=e)
        for line in _stderr_tail(e.stderr):
            log(f"stderr: {line}")
        raise


class _ForceIPv4:
    """urllib has no Happy Eyeballs: a broken IPv6 route hangs/fails the
    whole download. Retry with getaddrinfo filtered to AF_INET."""

    def __enter__(self):
        self._orig = socket.getaddrinfo
        orig = self._orig

        def filtered(host, port, family=0, *a, **kw):
            return orig(host, port, socket.AF_INET, *a, **kw)
        socket.getaddrinfo = filtered
        return self

    def __exit__(self, *exc):
        socket.getaddrinfo = self._orig
        return False


def fetch(url, limit=2_000_000, timeout=30, phase="fetch",
          cache_bust=False, ipv4_fallback=False):
    if cache_bust:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}_rout_pull={int(time.time())}"
    headers = {"User-Agent": "rout-pull/1", "Cache-Control": "no-cache",
               "Pragma": "no-cache"}

    def _once():
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            marker(phase, http_status=resp.status)
            return resp.read(limit + 1)

    try:
        data = _once()
    except urllib.error.HTTPError as e:
        marker(phase, http_status=e.code, error=e)
        raise
    except (urllib.error.URLError, OSError) as e:
        marker(phase, error=e)
        if not ipv4_fallback:
            raise
        log(f"{phase}: retrying over IPv4 only")
        with _ForceIPv4():
            try:
                data = _once()
            except urllib.error.HTTPError as e2:
                marker(phase, http_status=e2.code, error=e2)
                raise
            except (urllib.error.URLError, OSError) as e2:
                marker(phase, error=e2)
                raise
    if len(data) > limit:
        raise ValueError(f"response too large: {redact(url)}")
    return data


def validate_desired(d, instance=None):
    if not isinstance(d, dict):
        raise ValueError("desired-state must be an object")
    allowed = {"schema", "generation", "enabled", "commit", "acme_email", "secrets"}
    if instance is not None:
        # Blue/green file: schema 1 plus the instance pin and the two
        # cutover switches. Legacy validation above stays exact, so a
        # v9 file landing in the legacy path is refused on v8 too.
        allowed |= {"instance", "role", "caddy_mode"}
    if set(d) != allowed:
        raise ValueError(f"desired-state keys must be exactly {sorted(allowed)}")
    if instance is not None:
        if d["instance"] != instance:
            raise InstanceMismatchError(
                f"desired-state instance {d['instance']!r} != VM instance {instance!r}")
        if d["role"] not in INSTANCE_ROLES:
            raise ValueError(f"role must be one of {INSTANCE_ROLES}")
        if d["caddy_mode"] not in CADDY_MODES:
            raise ValueError(f"caddy_mode must be one of {CADDY_MODES}")
    if d["schema"] != 1:
        raise ValueError("schema must be 1")
    if not isinstance(d["generation"], int) or d["generation"] < 0:
        raise ValueError("generation must be a non-negative integer")
    if not isinstance(d["enabled"], bool):
        raise ValueError("enabled must be boolean")
    if not COMMIT_RE.match(d["commit"] or ""):
        raise ValueError("commit must be a full 40-hex SHA")
    if not EMAIL_RE.match(d["acme_email"] or ""):
        raise ValueError("acme_email invalid")
    if d["enabled"] and d["secrets"] is not None:
        s = d["secrets"]
        # Six shapes only: full bundles (rout+rout_admin), rout-only
        # overlay install (rout_overlay url+sha256), rout-only overlay
        # patch install (rout_overlay_patch url+sha256, Scaleway pair
        # stacked on the installed overlay), internal overlay install
        # (rout_overlay_internal url+sha256, blind 4-set/3-unset
        # stacked after overlay/patch, before audit), rout-only audit
        # overlay install (rout_overlay_audit url+sha256, #286 Ed25519
        # signer stacked last), or overlay/patch/internal/audit
        # removal (null, the rollback). Anything else fails closed in
        # the agent that would have to install it.
        if not isinstance(s, dict) or set(s) not in (
                {"rout", "rout_admin"}, {"rout_overlay"},
                {"rout_overlay_patch"}, {"rout_overlay_internal"},
                {"rout_overlay_audit"}):
            raise ValueError(
                "secrets must be null (keep installed ciphertext), "
                "rout+rout_admin, rout_overlay, rout_overlay_patch, "
                "rout_overlay_internal, or rout_overlay_audit")
        if set(s) in ({"rout_overlay"}, {"rout_overlay_patch"},
                      {"rout_overlay_internal"},
                      {"rout_overlay_audit"}) \
                and next(iter(s.values())) is None:
            return d
        for name, spec in s.items():
            if not isinstance(spec, dict) or set(spec) != {"url", "sha256"}:
                raise ValueError(f"secrets.{name} must have url+sha256")
            # In tests the asset server is local; production requires a
            # short-lived presigned Infomaniak Object Storage URL.
            if os.environ.get("ROUT_PULL_ALLOW_LOCAL_ASSETS") != "1":
                try:
                    validate_secret_url(spec["url"])
                except ValueError as e:
                    raise type(e)(f"secrets.{name}.url: {e}") from e
            if not SHA256_RE.match(spec["sha256"] or ""):
                raise ValueError(f"secrets.{name}.sha256 invalid")
    return d


def read_state():
    p = STATE_DIR / "applied.json"
    if p.exists():
        return json.loads(p.read_text())
    return {"generation": -1, "desired_sha256": None, "commit": None}


def write_json_atomic(path, obj, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(obj, f, indent=2, sort_keys=True)
            f.write("\n")
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def write_bytes_atomic(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def write_applied(applied):
    """Rotate applied -> applied-prev before overwriting, but only
    when the commit actually changes: a secrets-url-removal noop or a
    same-commit re-apply must not evict the N-1 rollback images from
    the prune keep-set."""
    current = STATE_DIR / "applied.json"
    if current.exists():
        try:
            previous = json.loads(current.read_text())
        except ValueError:
            previous = {}
        if previous.get("commit") != applied.get("commit"):
            write_json_atomic(STATE_DIR / "applied-prev.json", previous)
    write_json_atomic(current, applied)


def keep_image_tags():
    tags = set()
    for name in ("applied.json", "applied-prev.json"):
        try:
            state = json.loads((STATE_DIR / name).read_text())
        except (OSError, ValueError):
            continue
        for image in (state.get("images") or {}).values():
            if isinstance(image, dict) and image.get("tag"):
                tags.add(image["tag"])
    # N-1 snapshot env carries the exact rollback image tags even if
    # applied-prev.json was rotated by a later same-commit noop.
    try:
        for line in PREV_ENV_FILE.read_text().splitlines():
            key, _, value = line.partition("=")
            if key in ("ROUT_IMAGE", "ROUT_ADMIN_IMAGE",
                       "ROUT_UNBOUND_IMAGE") and value:
                tags.add(value)
    except OSError:
        pass
    return tags


def prune_docker(keep):
    """Same logic as scripts/rout-prune.py (timer), inline here
    because the pre-secrets preflight runs before any bundle install
    could provide the script -- on the first apply of this agent the
    bundle on disk predates it. Only old rout-single tags outside the
    active+N-1 keep-set, dangling images and BuildKit cache above
    15GB. Never `docker system prune -a`, never volumes (caddy-data
    is certificates). Best-effort: the disk recheck decides."""
    env = docker_env()

    def quiet(cmd, timeout=300):
        try:
            return subprocess.run(cmd, text=True, timeout=timeout,
                                  capture_output=True, env=env)
        except (OSError, subprocess.TimeoutExpired) as e:
            log(f"prune: {cmd[0]} failed: {e}")
            return None

    out = quiet([DOCKER, "images", "--format", "{{.Repository}}:{{.Tag}}"],
                timeout=120)
    if out is not None and out.returncode == 0:
        for tag in sorted(set(out.stdout.split())):
            if not tag.startswith(("rout-single:rout-",
                                   "rout-single:rout-admin-",
                                   "rout-single:unbound-")) or tag in keep:
                continue
            r = quiet([DOCKER, "rmi", tag])
            log(f"prune: rmi {tag} rc={None if r is None else r.returncode}")
    out = quiet([DOCKER, "images", "-f", "dangling=true", "-q"], timeout=120)
    if out is not None and out.returncode == 0:
        for image_id in sorted(set(out.stdout.split())):
            quiet([DOCKER, "rmi", image_id])
    quiet([DOCKER, "builder", "prune", "-f",
           "--keep-storage", BUILDER_KEEP_STORAGE], timeout=600)
    if (REPO_DIR / ".git").exists():
        quiet([GIT, "-C", str(REPO_DIR), "gc", "--auto"])


def disk_free_bytes():
    """Minimum free bytes over the root filesystem and the docker
    root (separate filesystems in the split-volume layout)."""
    paths, seen = [], set()
    for path in (ROOT, DOCKER_ROOT):
        if path.exists() and path.stat().st_dev not in seen:
            seen.add(path.stat().st_dev)
            paths.append(path)
    return min(shutil.disk_usage(p).free for p in paths)


def disk_preflight(phase):
    """Prune below 15GiB free, abort below 8GiB. Runs before
    install_secrets (do not burn the presign window on an apply that
    will abort) and again before install_bundle/activate (the build
    itself can fill the disk; aborting there leaves the old stack
    running)."""
    free = disk_free_bytes()
    log(f"disk_preflight {phase}: free_gib={free / 1024**3:.1f}")
    if free < DISK_PRUNE_BYTES:
        marker("disk_preflight")
        log(f"disk_preflight {phase}: below prune threshold, pruning")
        prune_docker(keep_image_tags())
        free = disk_free_bytes()
        log(f"disk_preflight {phase}: after prune free_gib={free / 1024**3:.1f}")
    if free < DISK_ABORT_BYTES:
        raise DiskPreflightError(
            f"disk_preflight {phase}: free_gib={free / 1024**3:.1f} "
            f"below abort threshold {DISK_ABORT_BYTES / 1024**3:.0f}GiB")


def acquire_deploy_lock():
    """Exclusive, non-blocking: the timer already serialises
    pull-vs-pull, this serialises pull-vs-prune. Returns the open fd
    (keep it referenced) or None when another deploy/prune holds it;
    the caller then no-ops instead of failing into the alert path."""
    DEPLOY_LOCK.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(DEPLOY_LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    return fd


def ensure_repo(commit):
    REPO_DIR.parent.mkdir(parents=True, exist_ok=True)
    if not (REPO_DIR / ".git").exists():
        run([GIT, "clone", "--no-checkout", REPO_URL, str(REPO_DIR)], timeout=600)
    run([GIT, "-C", str(REPO_DIR), "fetch", "--prune", "origin",
         "+refs/heads/main:refs/remotes/origin/main"], timeout=300)
    # Only commits merged into main may deploy. This is the negative proof
    # against deploying an arbitrary pushed branch commit.
    run([GIT, "-C", str(REPO_DIR), "merge-base", "--is-ancestor", commit, "origin/main"])
    run([GIT, "-C", str(REPO_DIR), "checkout", "--detach", "--force", commit])
    head = subprocess.check_output(
        [GIT, "-C", str(REPO_DIR), "rev-parse", "HEAD"], text=True, timeout=60
    ).strip()
    if head != commit:
        raise RuntimeError(f"checkout mismatch: {head} != {commit}")


OVERLAY_FILENAME = "rout-overlay.env.age"
OVERLAY_PATCH_FILENAME = "rout-overlay-patch.env.age"
OVERLAY_AUDIT_FILENAME = "rout-overlay-audit.env.age"
OVERLAY_INTERNAL_FILENAME = "rout-overlay-internal.env.age"
# Dual-recipient age header stanzas, in order: node X25519 + operator
# ssh-ed25519. An overlay decryptable only by this VM (or only by the
# operator) is refused before install; custody must survive either.
OVERLAY_STANZAS = ("X25519", "ssh-ed25519")


def _check_installed_ciphertext(check_overlay=True):
    for filename in ("rout.env.sops", "rout-admin.env.sops"):
        p = SECRETS_DIR / filename
        if not p.is_file() or p.is_symlink() \
                or (p.stat().st_mode & 0o777) != 0o600:
            raise RuntimeError(f"{filename}: installed ciphertext missing or not 0600")
    for filename in (OVERLAY_FILENAME, OVERLAY_PATCH_FILENAME,
                     OVERLAY_INTERNAL_FILENAME, OVERLAY_AUDIT_FILENAME):
        overlay = SECRETS_DIR / filename
        if check_overlay and os.path.lexists(overlay) and (
                not overlay.is_file() or overlay.is_symlink()
                or (overlay.stat().st_mode & 0o777) != 0o600):
            raise RuntimeError(
                f"{filename}: installed overlay not a 0600 regular file")


def _download_age_candidate(spec, filename, candidate_name):
    """Download + sha256 + dual-recipient header proof; candidate 0600."""
    data = fetch(spec["url"], timeout=60, phase="secrets_download",
                 ipv4_fallback=True)
    digest = hashlib.sha256(data).hexdigest()
    if digest != spec["sha256"]:
        raise RuntimeError(f"{filename}: sha256 mismatch, refusing install")
    if not data.startswith(b"age-encryption.org/v1\n"):
        raise RuntimeError(f"{filename}: not an age v1 file")
    header = data.split(b"\n---", 1)[0]
    stanzas = tuple(
        line.split()[1].decode("ascii", "replace")
        for line in header.splitlines()
        if line.startswith(b"-> ") and len(line.split()) > 1)
    if stanzas != OVERLAY_STANZAS:
        raise RuntimeError(
            f"{filename}: recipient stanzas {stanzas} "
            f"!= dual-recipient {OVERLAY_STANZAS}, refusing install")
    candidate = SECRETS_DIR / candidate_name
    write_bytes_atomic(candidate, data, 0o600)
    return candidate, digest


def _bundle_secrets_env():
    return {**os.environ,
            "ROUT_SECRETS_DIR": str(SECRETS_DIR),
            "ROUT_SECRETS_SOPS_BIN": os.environ.get(
                "ROUT_SECRETS_SOPS_BIN", "/usr/bin/sops"),
            "ROUT_SECRETS_AGE_BIN": os.environ.get(
                "ROUT_SECRETS_AGE_BIN", "/usr/bin/age")}


def _run_preinstall_gate(label, argv, env, timeout=120):
    """Run one installed-bundle pre-install gate; fail closed.

    The installed bundle's scripts judge the candidate: they are the
    same code activate() and every boot will run. A bundle without
    the gate fails here, closed. Only the gate's names/status marker
    lines reach the log.
    """
    result = subprocess.run(argv, capture_output=True, text=True,
                            timeout=timeout, env=env)
    for line in (result.stdout + result.stderr).splitlines()[-15:]:
        log(f"{label}: " + line[:300])
    if result.returncode != 0:
        raise RuntimeError(
            f"{label} pre-install gate failed; "
            "installed state untouched")


def _replace_candidate(candidate, filename):
    os.replace(candidate, SECRETS_DIR / filename)
    dir_fd = os.open(SECRETS_DIR, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _install_overlay(spec):
    """Download, verify and pre-check the rout-only overlay, then install.

    Order is the safety property: sha256 + dual-recipient header +
    rout-secrets.py --check-overlay (real decrypt of installed bundles
    + candidate, allowlist merge, full validation, writes nothing)
    all pass before the candidate replaces the installed overlay.
    A refused overlay leaves the previous state byte-identical. A
    fresh full overlay evicts any stacked patch: the patch pair must
    never silently override keys the new overlay just rotated.
    """
    candidate, digest = _download_age_candidate(
        spec, OVERLAY_FILENAME, ".rout-overlay.candidate.age")
    try:
        _run_preinstall_gate(
            "overlay-check",
            [sys.executable, str(BUNDLE_DIR / "scripts/rout-secrets.py"),
             "--check-overlay", str(candidate)],
            _bundle_secrets_env())
        _replace_candidate(candidate, OVERLAY_FILENAME)
    finally:
        candidate.unlink(missing_ok=True)
    if os.path.lexists(SECRETS_DIR / OVERLAY_PATCH_FILENAME):
        (SECRETS_DIR / OVERLAY_PATCH_FILENAME).unlink()
        log(f"removed stale {OVERLAY_PATCH_FILENAME} "
            "after full-overlay install")
    log(f"installed {OVERLAY_FILENAME} sha256={digest[:12]} rout-only dual-recipient")


def _install_overlay_patch(spec):
    """Install a Scaleway-pair patch stacked on the installed overlay.

    Gates, all before the candidate replaces the installed patch:
    sha256 + dual-recipient header, rout-secrets.py
    --check-overlay-patch (installed overlay required, stacked rout
    env validates, Brevo/SMTP-unset preserved), and the strict blind
    pair-test (rout-storage-check.py --pair-test-overlay-patch:
    throwaway PUT/GET/DELETE in every production bucket with exactly
    the candidate pair). Any gate failure leaves the installed
    overlay and patch byte-identical and the old pair live; there is
    no install-then-discover path for a bad pair.
    """
    if not os.path.lexists(SECRETS_DIR / OVERLAY_FILENAME):
        raise RuntimeError(
            f"{OVERLAY_PATCH_FILENAME}: installed overlay missing; "
            "a Scaleway-only patch must stack on the overlay")
    candidate, digest = _download_age_candidate(
        spec, OVERLAY_PATCH_FILENAME,
        ".rout-overlay-patch.candidate.age")
    try:
        _run_preinstall_gate(
            "overlay-patch-check",
            [sys.executable, str(BUNDLE_DIR / "scripts/rout-secrets.py"),
             "--check-overlay-patch", str(candidate)],
            _bundle_secrets_env())
        pair_env = {**os.environ,
                    "ROUT_STORAGE_CHECK_AGE_KEY":
                        str(SECRETS_DIR / "age.key"),
                    "ROUT_STORAGE_CHECK_AGE_BIN": os.environ.get(
                        "ROUT_STORAGE_CHECK_AGE_BIN",
                        os.environ.get("ROUT_SECRETS_AGE_BIN",
                                       "/usr/bin/age"))}
        _run_preinstall_gate(
            "overlay-patch-pair-test",
            [sys.executable,
             str(BUNDLE_DIR / "scripts/rout-storage-check.py"),
             "--pair-test-overlay-patch", str(candidate)],
            pair_env, timeout=180)
        _replace_candidate(candidate, OVERLAY_PATCH_FILENAME)
    finally:
        candidate.unlink(missing_ok=True)
    log(f"installed {OVERLAY_PATCH_FILENAME} sha256={digest[:12]} "
        "rout-only dual-recipient pair-test-pass")

def _install_overlay_internal(spec):
    """Install the blind internal overlay, stacked before audit.

    Gates, all before the candidate replaces the installed internal
    overlay: sha256 + dual-recipient header, and rout-secrets.py
    --check-overlay-internal (real decrypt of installed bundles +
    overlay/patch/audit when present + candidate, exact 4-set/
    3-unset allowlist, fresh distinct values, admin apply-if-present
    state, cron derived from the new rout CRON_SECRET). Any gate
    failure leaves the installed state byte-identical and the old
    internal secrets live. The internal keys are disjoint from
    overlay/patch/audit keys, so it needs none of them and survives
    their rotation/removal: silently dropping it would restore the
    tainted bundle values and the bootstrap token.
    """
    candidate, digest = _download_age_candidate(
        spec, OVERLAY_INTERNAL_FILENAME,
        ".rout-overlay-internal.candidate.age")
    try:
        _run_preinstall_gate(
            "overlay-internal-check",
            [sys.executable, str(BUNDLE_DIR / "scripts/rout-secrets.py"),
             "--check-overlay-internal", str(candidate)],
            _bundle_secrets_env())
        _replace_candidate(candidate, OVERLAY_INTERNAL_FILENAME)
    finally:
        candidate.unlink(missing_ok=True)
    log(f"installed {OVERLAY_INTERNAL_FILENAME} sha256={digest[:12]} "
        "rout+admin-apply-if-present dual-recipient "
        "set=ALTCHA_HMAC_KEY,CARD_LIVENESS_SECRET,CRON_SECRET,"
        "MASTODON_STATE_SECRET unset=ADMIN_BOOTSTRAP_TOKEN,"
        "ALTCHA_HMAC_KEY_PREVIOUS,MASTODON_STATE_SECRET_PREVIOUS")


def _install_overlay_audit(spec):
    """Install the #286 audit signer overlay, stacked last.

    Gates, all before the candidate replaces the installed audit
    overlay: sha256 + dual-recipient header, and rout-secrets.py
    --check-overlay-audit (real decrypt of installed bundles +
    overlay/patch when present + candidate, exact allowlist and
    value shapes: Ed25519 PKCS#8, REQUIRE=1, fresh UA salt; legacy
    HMAC retained). Any gate failure leaves the installed state
    byte-identical and the previous signer live. The audit overlay
    is disjoint from overlay/patch keys, so it needs neither and
    survives their rotation/removal: silently dropping it would
    downgrade checkpoint signing to the legacy HMAC secret.
    """
    candidate, digest = _download_age_candidate(
        spec, OVERLAY_AUDIT_FILENAME,
        ".rout-overlay-audit.candidate.age")
    try:
        _run_preinstall_gate(
            "overlay-audit-check",
            [sys.executable, str(BUNDLE_DIR / "scripts/rout-secrets.py"),
             "--check-overlay-audit", str(candidate)],
            _bundle_secrets_env())
        _replace_candidate(candidate, OVERLAY_AUDIT_FILENAME)
    finally:
        candidate.unlink(missing_ok=True)
    log(f"installed {OVERLAY_AUDIT_FILENAME} sha256={digest[:12]} "
        "rout-only dual-recipient require-ed25519")


def install_secrets(desired):
    if desired["secrets"] is None:
        # Follow-up generation after the presigned URLs were removed:
        # ciphertext already persisted on disk (0600) is the source,
        # overlay included when one is installed.
        _check_installed_ciphertext()
        log("secrets null in desired-state; keeping installed ciphertext 0600")
        return
    SECRETS_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(SECRETS_DIR, 0o700)
    if not (SECRETS_DIR / "age.key").exists():
        raise RuntimeError("age identity missing on VM; refusing to deploy secrets")
    if set(desired["secrets"]) == {"rout_overlay"}:
        spec = desired["secrets"]["rout_overlay"]
        if spec is None:
            # Overlay rollback: bundles stay, overlay and any stacked
            # patch go (a patch alone is invalid at boot). Old keys
            # are still active at the providers, so rout falls back to
            # the bundle values on the next activate/boot.
            # Bundles only: removal must work even if the overlay
            # file itself is malformed (that is the rollback case).
            _check_installed_ciphertext(check_overlay=False)
            (SECRETS_DIR / OVERLAY_FILENAME).unlink(missing_ok=True)
            (SECRETS_DIR / OVERLAY_PATCH_FILENAME).unlink(missing_ok=True)
            # Internal + audit overlays deliberately preserved:
            # disjoint keys; dropping internal would restore the
            # tainted bundle values + bootstrap, dropping audit
            # would downgrade checkpoint signing.
            log(f"removed {OVERLAY_FILENAME}; rout back to bundle values")
            return
        _check_installed_ciphertext()
        _install_overlay(spec)
        return
    if set(desired["secrets"]) == {"rout_overlay_patch"}:
        spec = desired["secrets"]["rout_overlay_patch"]
        if spec is None:
            # Patch rollback: overlay stays (Brevo new + SMTP unset),
            # rout falls back to the overlay Scaleway pair.
            _check_installed_ciphertext(check_overlay=False)
            (SECRETS_DIR / OVERLAY_PATCH_FILENAME).unlink(missing_ok=True)
            log(f"removed {OVERLAY_PATCH_FILENAME}; "
                "rout back to overlay Scaleway pair")
            return
        _check_installed_ciphertext()
        _install_overlay_patch(spec)
        return
    if set(desired["secrets"]) == {"rout_overlay_internal"}:
        spec = desired["secrets"]["rout_overlay_internal"]
        if spec is None:
            # Internal rollback: only the internal overlay goes;
            # bundles, overlay, patch and audit stay. Rout+admin
            # fall back to bundle values on the next activate/boot
            # -- including the bootstrap token and PREVIOUS keys,
            # which is exactly why this removal is its own explicit
            # generation (emergency brake only; re-rotate after),
            # never a side effect of another install.
            _check_installed_ciphertext(check_overlay=False)
            (SECRETS_DIR / OVERLAY_INTERNAL_FILENAME).unlink(
                missing_ok=True)
            log(f"removed {OVERLAY_INTERNAL_FILENAME}; "
                "rout+admin back to bundle internal values")
            return
        _check_installed_ciphertext()
        _install_overlay_internal(spec)
        return
    if set(desired["secrets"]) == {"rout_overlay_audit"}:
        spec = desired["secrets"]["rout_overlay_audit"]
        if spec is None:
            # Audit rollback: only the audit overlay goes; bundles,
            # overlay, patch and internal stay. Rout falls back to bundle
            # signer values on the next activate/boot -- with
            # REQUIRE gone that is the legacy HMAC signer, which is
            # exactly why this removal is its own explicit
            # generation, never a side effect of another install.
            _check_installed_ciphertext(check_overlay=False)
            (SECRETS_DIR / OVERLAY_AUDIT_FILENAME).unlink(missing_ok=True)
            log(f"removed {OVERLAY_AUDIT_FILENAME}; "
                "rout back to bundle signer values")
            return
        _check_installed_ciphertext()
        _install_overlay_audit(spec)
        return
    # Full-bundle install while an internal or audit overlay is
    # installed fails closed: fresh bundles are the source of truth
    # for overlay and patch (evicted below), but evicting the
    # internal overlay as a side effect would silently restore the
    # tainted bundle values + bootstrap token, evicting the audit
    # overlay would silently downgrade checkpoint signing, and
    # keeping either would silently override keys the new bundles
    # may carry. The operator removes each in its own explicit
    # generation first, then installs bundles.
    if os.path.lexists(SECRETS_DIR / OVERLAY_INTERNAL_FILENAME):
        raise RuntimeError(
            f"{OVERLAY_INTERNAL_FILENAME}: installed internal "
            "overlay blocks full-bundle install; remove it in its "
            "own rout_overlay_internal:null generation first")
    if os.path.lexists(SECRETS_DIR / OVERLAY_AUDIT_FILENAME):
        raise RuntimeError(
            f"{OVERLAY_AUDIT_FILENAME}: installed audit overlay "
            "blocks full-bundle install; remove it in its own "
            "rout_overlay_audit:null generation first")
    for key, filename in (("rout", "rout.env.sops"), ("rout_admin", "rout-admin.env.sops")):
        spec = desired["secrets"][key]
        data = fetch(spec["url"], timeout=60, phase="secrets_download",
                     ipv4_fallback=True)
        digest = hashlib.sha256(data).hexdigest()
        if digest != spec["sha256"]:
            raise RuntimeError(f"{filename}: sha256 mismatch, refusing install")
        # Binary-mode SOPS JSON: {"data":"ENC[...]","sops":{...}}; the
        # sops metadata sits after the encrypted payload, so scan all.
        if b"ENC[" not in data or b'"sops"' not in data:
            raise RuntimeError(f"{filename}: does not look like binary SOPS ciphertext")
        write_bytes_atomic(SECRETS_DIR / filename, data, 0o600)
        log(f"installed {filename} sha256={digest[:12]}")
    # Fresh full bundles are the source of truth: a stale overlay or
    # patch must never silently override keys the new bundles rotated.
    for filename in (OVERLAY_FILENAME, OVERLAY_PATCH_FILENAME):
        if os.path.lexists(SECRETS_DIR / filename):
            (SECRETS_DIR / filename).unlink()
            log(f"removed stale {filename} after full-bundle install")

def docker_env():
    """Environment for docker CLI calls from the pull agent.

    rout-pull.service runs as root with ProtectHome=yes, so HOME=/root
    is inaccessible (tmpfs, EACCES). Buildx keeps its builder state in
    $HOME/.docker/buildx (or $DOCKER_CONFIG/buildx) and `docker build`
    exits 1 instantly when it cannot create that directory -- gen3 on
    the v5 VM failed exactly this way, twice, within a second, while
    CI (writable HOME, no ProtectHome) stayed green. Point HOME and
    DOCKER_CONFIG at the agent state dir, which is writable under the
    unit sandbox and persists builder state across timer runs."""
    home = STATE_DIR / "home"
    config = STATE_DIR / "docker"
    for d in (home, config):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)
    return {**os.environ, "HOME": str(home), "DOCKER_CONFIG": str(config)}


def build_images(commit):
    short = commit[:12]
    tags = {}
    env = docker_env()
    # Prove the buildx plugin is present and runnable under the unit
    # sandbox before the real builds; its stderr tail now reaches the
    # console if it is not.
    run([DOCKER, "buildx", "version"], timeout=60, env=env)
    # Build only stages the pinned Dockerfile actually defines. The
    # agent executing a generation is the PREVIOUS bundle's agent
    # (self-update happens in install_bundle, after the build), so a
    # rollback pinning a pre-Unbound commit must not demand an
    # unbound stage that commit never had -- and an upgrade pinning
    # a commit with one must build it even under an older agent that
    # only knew rout/rout-admin is impossible; that direction is
    # covered by rendering ROUT_UNBOUND_IMAGE only when built and
    # by the two-step generation rule in the bundle README.
    dockerfile = (REPO_DIR / "Dockerfile").read_text()
    stages = {line.rsplit(" AS ", 1)[-1].strip().lower()
              for line in dockerfile.splitlines()
              if line.startswith("FROM ") and " AS " in line}
    targets = [("public", "rout"), ("admin", "rout-admin")]
    if "unbound" in stages:
        targets.append((None, "unbound"))
    for mode, name in targets:
        tag = f"rout-single:{name}-{short}"
        build = [DOCKER, "build", "--target", "runtime" if mode else "unbound"]
        if mode:
            build += ["--build-arg", f"VITE_APP_MODE={mode}"]
        run(build + ["-t", tag, str(REPO_DIR)], timeout=1500, env=env)
        image_id = subprocess.check_output(
            [DOCKER, "image", "inspect", "--format", "{{.Id}}", tag],
            text=True, timeout=60, env=env
        ).strip()
        tags[name] = (tag, image_id)
        log(f"built {tag} id={image_id}")
    return tags


def _install_config_file(src, target, mode=0o644):
    """Copy a bundle config file only when content changes; returns
    True when the target changed (caller restarts the daemon). An
    absent bundle file (older bundle pinned by a rollback generation)
    leaves the installed config untouched."""
    if not src.is_file():
        return False
    data = src.read_bytes()
    if target.is_file() and target.read_bytes() == data:
        return False
    write_bytes_atomic(target, data, mode)
    return True


def instance_env_switches(desired, instance):
    """Compose interpolation switches for a pinned instance, in render
    order. Single source for install_bundle (writer) and
    rendered_env_matches (noop guard) so they cannot drift."""
    return (
        ("ROUT_INSTANCE", instance),
        ("ROUT_INSTANCE_ROLE", desired["role"]),
        # From role alone, never caddy_mode: standby gates cron off
        # beside live even if its Caddy later flips to ACME.
        ("ROUT_STANDBY", "true" if desired["role"] == "standby" else "false"),
        ("CADDYFILE", "./Caddyfile.internal"
         if desired["caddy_mode"] == "internal" else "./Caddyfile"),
    )


def rendered_env_matches(desired, instance):
    """True when the installed single-sovereign.env already carries
    exactly the switches this desired-state would render. Legacy
    (unpinned) nodes always match: their env is the pre-blue/green
    three lines and compose defaults reproduce it. A pinned node
    whose env lacks a switch -- the bootstrap agent that first
    applied gen2 predates ROUT_STANDBY rendering, so its env has
    role/caddy but no standby key and compose defaults cron ON --
    must re-apply once under the self-updated agent instead of
    noop-ing on applied.json alone."""
    if instance is None:
        return True
    try:
        lines = ENV_FILE.read_text().splitlines()
    except OSError:
        return False
    rendered = dict(line.split("=", 1) for line in lines if "=" in line)
    return all(rendered.get(k) == v
               for k, v in instance_env_switches(desired, instance))


def install_bundle(desired, tags, instance=None):
    src = REPO_DIR / "infra/single-sovereign"
    if not src.is_dir():
        raise RuntimeError("bundle missing in checkout")
    staging = BUNDLE_DIR.with_name("single-sovereign.new")
    if staging.exists():
        shutil.rmtree(staging)
    shutil.copytree(src, staging)
    run([sys.executable, str(staging / "scripts/verify-bundle.py"), str(staging)])
    old = BUNDLE_DIR.with_name("single-sovereign.old")
    if old.exists():
        shutil.rmtree(old)
    if BUNDLE_DIR.exists():
        os.replace(BUNDLE_DIR, old)
    os.replace(staging, BUNDLE_DIR)
    # Self-update the pull agent for the next timer run.
    PULL_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(BUNDLE_DIR / "scripts/rout-pull.py", PULL_DIR / "rout-pull.py")
    # Bundle-managed docker daemon config (log caps + BuildKit GC):
    # validate before installing, restart docker only on change
    # (live-restore keeps containers running) and before activate.
    # A daemon.json this dockerd rejects aborts the apply here with
    # the old stack still running, never half-activated.
    daemon_src = BUNDLE_DIR / "docker/daemon.json"
    if daemon_src.is_file():
        json.loads(daemon_src.read_text())  # malformed bundle fails closed
        run([DOCKERD, "--validate", f"--config-file={daemon_src}"], timeout=60)
    daemon_changed = _install_config_file(daemon_src, DOCKER_DAEMON_JSON)
    if not SKIP_SYSTEMD and daemon_changed:
        run([SYSTEMCTL, "restart", "docker"])
    elif not SKIP_SYSTEMD:
        # A previous apply may have installed daemon.json and then
        # failed the docker restart; content-equal must not skip the
        # restart forever while docker is down.
        active = subprocess.run([SYSTEMCTL, "is-active", "docker"],
                                capture_output=True, text=True, timeout=60)
        if active.returncode != 0:
            run([SYSTEMCTL, "restart", "docker"])
    journald_changed = _install_config_file(
        BUNDLE_DIR / "systemd/journald.conf.d/rout.conf", JOURNALD_DROPIN)
    if journald_changed and not SKIP_SYSTEMD:
        run([SYSTEMCTL, "restart", "systemd-journald"])
    env = (
        f"ROUT_IMAGE={tags['rout'][0]}\n"
        f"ROUT_ADMIN_IMAGE={tags['rout-admin'][0]}\n"
        + (f"ROUT_UNBOUND_IMAGE={tags['unbound'][0]}\n"
           if "unbound" in tags else "")
        + f"ACME_EMAIL={desired['acme_email']}\n"
    )
    if instance is not None:
        # Cutover switches consumed by compose.yml interpolation.
        # Legacy env stays byte-identical above: compose defaults
        # ${CADDYFILE:-./Caddyfile} and ${ROUT_STANDBY:-false}
        # reproduce the pre-blue/green node.
        env += "".join(f"{k}={v}\n"
                       for k, v in instance_env_switches(desired, instance))
    write_bytes_atomic(ENV_FILE, env.encode(), 0o600)
    if not SKIP_SYSTEMD:
        for unit in sorted((BUNDLE_DIR / "systemd").glob("*")):
            if unit.suffix in (".service", ".timer", ".socket"):
                shutil.copyfile(unit, SYSTEMD_DIR / unit.name)
        # Legacy IPv6 socket-proxyd units (pre-host-network Caddy): the
        # files must go too, or a later enable resurrects a [::]:80/443
        # listener that conflicts with Caddy's own dual-stack bind.
        for legacy in LEGACY_V6_UNITS:
            (SYSTEMD_DIR / legacy).unlink(missing_ok=True)
        _prune_stale_cron_units()
        run([SYSTEMCTL, "daemon-reload"])
    # Persist exactly this ruleset as /etc/nftables.conf: nftables.service
    # loads that file at boot, and the Debian package default there
    # (flush ruleset + forward policy drop) blackholes container egress
    # and wipes Docker's NAT chains -- gen4's 1500s bun-install hang, and
    # a dead app after any reboot. The bundle file replaces only its own
    # table and allows bridge egress/published ports beside Docker's
    # chains. Written even when SKIP_NFT (CI) so persistence is testable.
    NFT_CONF.parent.mkdir(parents=True, exist_ok=True)
    write_bytes_atomic(NFT_CONF, (BUNDLE_DIR / "nftables-single.nft").read_bytes(), 0o644)
    if not SKIP_NFT:
        run(["nft", "-c", "-f", str(NFT_CONF)])
        run(["nft", "-f", str(NFT_CONF)])


def snapshot_healthy():
    """Snapshot last healthy bundle + rendered env as N-1 before a
    bundle swap. Only when a generation is actually applied; a first
    apply has nothing to roll back to. Copy via staging + rename so
    a crash mid-copy never leaves a half snapshot."""
    state = read_state()
    if state.get("generation", -1) < 0 or not BUNDLE_DIR.is_dir() \
            or not ENV_FILE.is_file():
        log("snapshot: no applied generation yet, nothing to preserve")
        return False
    staging = PREV_BUNDLE_DIR.with_name("single-sovereign.prev.new")
    if staging.exists():
        shutil.rmtree(staging)
    shutil.copytree(BUNDLE_DIR, staging)
    if PREV_BUNDLE_DIR.exists():
        shutil.rmtree(PREV_BUNDLE_DIR)
    os.replace(staging, PREV_BUNDLE_DIR)
    write_bytes_atomic(PREV_ENV_FILE, ENV_FILE.read_bytes(), 0o600)
    log(f"snapshot: N-1 preserved generation={state.get('generation')} "
        f"commit={str(state.get('commit'))[:12]}")
    marker("snapshot_ok")
    return True


def diag_all_services():
    """Redacted diag for EVERY rout-single container (incl. future
    sidecars like unbound -- gen8 diag missed exactly that one) plus
    the units. Never raises."""
    cmds = [[SYSTEMCTL, "status", "rout-single.service", "--no-pager", "-l"],
            ["journalctl", "-u", "rout-single.service", "-n", "40",
             "--no-pager"]]
    try:
        out = subprocess.run(
            [DOCKER, "ps", "-a", "--filter", "name=rout-single-",
             "--format", "{{.Names}}"],
            capture_output=True, text=True, timeout=60, env=docker_env())
        names = sorted(set(out.stdout.split()))
    except Exception as e:
        names = []
        log(f"diag-all: container list failed: {e}")
    if not names:
        names = ["rout-single-rout-1", "rout-single-rout-admin-1",
                 "rout-single-caddy-1"]
    for name in names:
        log(f"diag-all: container {name}")
        cmds.append([DOCKER, "inspect", "--format",
                     "{{.Name}} state={{.State.Status}} "
                     "exit={{.State.ExitCode}} oom={{.State.OOMKilled}} "
                     "restarts={{.RestartCount}} "
                     "health={{if .State.Health}}{{.State.Health.Status}}{{end}}",
                     name])
        cmds.append([DOCKER, "logs", "--tail", "40", name])
    for cmd in cmds:
        try:
            out = subprocess.run(cmd, capture_output=True, text=True,
                                 timeout=60, env=docker_env())
            for line in (out.stdout + out.stderr).splitlines()[-60:]:
                log("diag-all: " + line[:240])
        except Exception as e:
            log(f"diag-all failed: {e}")


class HealthGateError(RuntimeError):
    """rout/rout-admin/caddy not healthy within the deadline."""


def _container_state(name):
    out = subprocess.run(
        [DOCKER, "inspect", "--format",
         "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}",
         name], capture_output=True, text=True, timeout=30,
        env=docker_env())
    if out.returncode != 0:
        return "missing"
    return out.stdout.strip()


def health_gate():
    """Agent-owned gate (compose no longer gates caddy on the apps):
    rout + rout-admin health=healthy, caddy running, within deadline."""
    if SKIP_SYSTEMD:
        log("health_gate skipped (SKIP_SYSTEMD, CI boundary stub)")
        return
    # Unbound verified separately when the bundle defines it (gen11):
    # apps never depends_on it, so a deploy-time gate is the only
    # place its health is enforced; at reboot apps start regardless.
    compose = BUNDLE_DIR / "compose.yml"
    want_unbound = compose.is_file() and "\n  unbound:" in compose.read_text()
    deadline = time.time() + HEALTH_TIMEOUT
    while True:
        names = ("rout", "rout-admin", "caddy") + (("unbound",) if want_unbound else ())
        states = {name: _container_state(f"rout-single-{name}-1")
                  for name in names}
        ok = states["rout"].endswith("healthy") \
            and states["rout-admin"].endswith("healthy") \
            and states["caddy"].startswith("running") \
            and (not want_unbound or states["unbound"].endswith("healthy"))
        log(f"health_gate states={states}")
        if ok:
            marker("health_gate_ok")
            return
        if time.time() >= deadline:
            raise HealthGateError(
                f"health gate timeout {HEALTH_TIMEOUT:.0f}s states={states}")
        time.sleep(HEALTH_POLL)


def rollback_to_prev():
    """Atomically restore N-1 bundle + env + units + nft, restart,
    health-gate. The pull agent binary is NOT downgraded (breaker
    must survive). Returns True only when N-1 serves again."""
    if not PREV_BUNDLE_DIR.is_dir() or not PREV_ENV_FILE.is_file():
        log("rollback: no N-1 snapshot available")
        marker("rollback_unavailable")
        return False
    marker("rollback_start")
    staging = BUNDLE_DIR.with_name("single-sovereign.rollback")
    if staging.exists():
        shutil.rmtree(staging)
    shutil.copytree(PREV_BUNDLE_DIR, staging)
    failed = BUNDLE_DIR.with_name("single-sovereign.failed")
    if failed.exists():
        shutil.rmtree(failed)
    if BUNDLE_DIR.exists():
        os.replace(BUNDLE_DIR, failed)
    os.replace(staging, BUNDLE_DIR)
    write_bytes_atomic(ENV_FILE, PREV_ENV_FILE.read_bytes(), 0o600)
    if not SKIP_SYSTEMD:
        for unit in sorted((BUNDLE_DIR / "systemd").glob("*")):
            if unit.suffix in (".service", ".timer", ".socket"):
                shutil.copyfile(unit, SYSTEMD_DIR / unit.name)
        _prune_stale_cron_units()
        run([SYSTEMCTL, "daemon-reload"])
    nft_src = BUNDLE_DIR / "nftables-single.nft"
    if nft_src.is_file():
        write_bytes_atomic(NFT_CONF, nft_src.read_bytes(), 0o644)
        if not SKIP_NFT:
            run(["nft", "-c", "-f", str(NFT_CONF)])
            run(["nft", "-f", str(NFT_CONF)])
    if not SKIP_SYSTEMD:
        run([SYSTEMCTL, "restart", "rout-single.service"])
    health_gate()
    # Cron state follows the restored env/bundle, not the failed one.
    sync_cron_schedule()
    marker("rollback_ok")
    log("rollback: N-1 restored and healthy")
    return True


def _failure_signature(error):
    msg = re.sub(r"[0-9a-f]{12,}", "<hex>", redact(str(error)))[:200]
    return hashlib.sha256(
        f"{CURRENT_PHASE}:{type(error).__name__}:{msg}".encode()
    ).hexdigest()[:16]


def circuit_open(desired, digest):
    try:
        f = json.loads(FAILURES_FILE.read_text())
    except (OSError, ValueError):
        return False
    return bool(f.get("open")) and f.get("digest") == digest


def record_failure(desired, digest, error):
    """Count identical failures per generation/commit; open the
    breaker at MAX_IDENTICAL_FAILURES with one console marker."""
    sig = _failure_signature(error)
    try:
        f = json.loads(FAILURES_FILE.read_text())
    except (OSError, ValueError):
        f = {}
    if f.get("digest") != digest or f.get("signature") != sig:
        f = {"generation": desired["generation"],
             "commit": desired["commit"], "digest": digest,
             "signature": sig, "count": 0, "open": False}
    f["count"] += 1
    f["phase"] = CURRENT_PHASE
    f["error_class"] = type(error).__name__
    f["last_at"] = int(time.time())
    if f["count"] >= MAX_IDENTICAL_FAILURES and not f["open"]:
        f["open"] = True
        f["opened_at"] = int(time.time())
        write_json_atomic(FAILURES_FILE, f)
        marker("circuit_open", error=error)
        log(f"circuit_open generation={desired['generation']} "
            f"commit={desired['commit'][:12]} identical_failures="
            f"{f['count']} phase={CURRENT_PHASE}; retry loop stopped, "
            "last healthy generation keeps serving; bump generation "
            "to retry")
        return f
    write_json_atomic(FAILURES_FILE, f)
    log(f"failure recorded count={f['count']}/{MAX_IDENTICAL_FAILURES} "
        f"phase={CURRENT_PHASE} signature={sig}")
    return f


def clear_failures():
    try:
        FAILURES_FILE.unlink()
    except OSError:
        pass


def _cron_timers():
    """Generated cron timers in the installed bundle, heartbeat last.
    Empty for a pre-cron bundle (rollback generation): sync is a no-op
    and stale-unit pruning has already removed any newer units."""
    systemd = BUNDLE_DIR / "systemd"
    if not systemd.is_dir():
        return []
    timers = sorted(u.name for u in systemd.glob("rout-cron-*.timer")
                    if u.name != "rout-cron-heartbeat.timer")
    if (systemd / "rout-cron-heartbeat.timer").is_file():
        timers.append("rout-cron-heartbeat.timer")
    return timers


def _prune_stale_cron_units():
    """Remove installed rout-cron units the bundle no longer carries
    (job removed from the schedule, or rollback to a pre-cron bundle):
    a leftover enabled timer would keep firing a deleted job or point
    at a runner script the restored bundle does not have."""
    bundle_units = {u.name for u in (BUNDLE_DIR / "systemd").glob("rout-cron*")} \
        if (BUNDLE_DIR / "systemd").is_dir() else set()
    stale = [u for u in sorted(SYSTEMD_DIR.glob("rout-cron*"))
             if u.name not in bundle_units]
    if not stale:
        return
    if not SKIP_SYSTEMD:
        subprocess.run([SYSTEMCTL, "disable", "--now",
                        *[u.name for u in stale if u.suffix == ".timer"]],
                       capture_output=True, text=True, timeout=60)
    for unit in stale:
        unit.unlink(missing_ok=True)
        log(f"cron: pruned stale unit {unit.name}")


def sync_cron_schedule():
    """Enable the 16 cron timers + heartbeat on the active node,
    disable them on standby. Role comes from the rendered env file
    (ROUT_STANDBY), the same switch compose uses to 404 cron in the
    app: exactly one node runs scheduled work. The marker file is the
    unit-level second line (ExecCondition) if a timer is ever enabled
    by hand on standby. Enabling is strict (a broken timer must fail
    the apply visibly, CI systemd-analyze-verifies the units);
    disabling is tolerant because marker + app 404 already prevent
    double-runs. The enabled-at baseline is (re)written on first
    enable and on promotion, so the heartbeat checker does not
    false-alarm before the first daily run."""
    timers = _cron_timers()
    if not timers:
        return
    # User=10004 in the cron units needs a passwd entry: systemd
    # refuses a bare numeric uid with 217/USER on Debian (proven in
    # CI). Existing nodes have no rout-cron user yet, so the agent
    # creates it on first apply; fresh nodes get it from install.sh.
    # Fixture roots (CI test-pull) never touch the host passwd file.
    if str(ROOT) == "/" and os.geteuid() == 0:
        import grp
        import pwd
        # Both entries: User=10004 without passwd is 217/USER and
        # Group=10004 without a group entry is 216/GROUP (CI-proven);
        # useradd alone allocates a system-range gid, not 10004.
        try:
            grp.getgrgid(10004)
        except KeyError:
            run(["groupadd", "--system", "--gid", "10004", "rout-cron"])
        try:
            pwd.getpwuid(10004)
        except KeyError:
            run(["useradd", "--system", "--uid", "10004", "--gid", "10004",
                 "--no-create-home", "--shell", "/usr/sbin/nologin",
                 "rout-cron"])
            log("cron: created rout-cron user uid=10004")
    try:
        env_lines = ENV_FILE.read_text().splitlines()
    except OSError:
        env_lines = []
    standby = "ROUT_STANDBY=true" in env_lines
    if standby:
        CRON_STANDBY_MARKER.parent.mkdir(parents=True, exist_ok=True)
        write_bytes_atomic(CRON_STANDBY_MARKER, b"standby\n", 0o644)
        if not SKIP_SYSTEMD:
            subprocess.run([SYSTEMCTL, "disable", "--now", *timers],
                           capture_output=True, text=True, timeout=60)
        log("cron: standby, timers disabled")
        return
    promotion = CRON_STANDBY_MARKER.exists()
    CRON_STANDBY_MARKER.unlink(missing_ok=True)
    baseline = CRON_STATE_DIR / "enabled-at"
    if promotion or not baseline.exists():
        CRON_STATE_DIR.mkdir(parents=True, exist_ok=True)
        write_bytes_atomic(baseline, f"{int(time.time())}\n".encode(), 0o644)
    if not SKIP_SYSTEMD:
        run([SYSTEMCTL, "enable", *timers])
        run([SYSTEMCTL, "start", *timers])
    log(f"cron: active, {len(timers)} timers enabled")


def trigger_custody_export():
    """Start the blind custody export once per generation.

    The timer alone never fires on deploy: OnBootSec is relative to
    boot and Persistent only catches a missed weekly slot, so gen37
    installed the timer long after boot and no export ran. Activate
    is the per-generation moment the tmpfs runtime envs are fresh,
    so after a successful rout-single restart the service is started
    directly; the weekly/boot timer stays as backstop.

    Guarded and log-only throughout: a pre-custody rollback bundle
    (unit or script absent -- a stale unit file can outlive the
    bundle that shipped it), a systemctl failure/timeout, or marker
    IO must never fail activate or the rollback that may follow it.
    The generation marker is written only after a successful start,
    so a failed start may retry on a later activate attempt of the
    same generation while a successful export never repeats for it
    (verify-failure -> rollback -> retry included)."""
    try:
        if SKIP_SYSTEMD:
            return
        if not (SYSTEMD_DIR / "rout-custody-export.service").exists() \
                or not (BUNDLE_DIR / "scripts/rout-custody-export.py").exists():
            log("custody-export: unit/script absent (pre-custody "
                "bundle); skipping")
            return
        if CURRENT_GENERATION >= 0:
            try:
                done = json.loads(
                    CUSTODY_EXPORT_STATE.read_text()).get("generation")
            except (OSError, ValueError, AttributeError):
                done = None
            if done == CURRENT_GENERATION:
                log(f"custody-export: generation {CURRENT_GENERATION} "
                    "already exported; skipping")
                return
        log("custody-export: starting rout-custody-export.service "
            f"generation={CURRENT_GENERATION}")
        # Blocking start of the oneshot (unit TimeoutStartSec=120,
        # 180 here): the export's console markers land before the
        # generation is recorded applied. subprocess.run, not run():
        # a failure here must not emit a subprocess phase marker
        # that reads as an apply failure.
        result = subprocess.run(
            [SYSTEMCTL, "start", "rout-custody-export.service"],
            capture_output=True, text=True, timeout=180)
        if result.returncode != 0:
            for line in _stderr_tail(result.stderr):
                log(f"custody-export stderr: {line}")
            log(f"custody-export: start failed rc={result.returncode} "
                f"generation={CURRENT_GENERATION}; log only, "
                "activate continues")
            return
        if CURRENT_GENERATION >= 0:
            write_json_atomic(CUSTODY_EXPORT_STATE, {
                "generation": CURRENT_GENERATION,
                "triggered_at": int(time.time())})
        log(f"custody-export: export completed "
            f"generation={CURRENT_GENERATION}")
    except Exception as e:
        log(f"custody-export: trigger failed "
            f"({type(e).__name__}: {e}); log only, activate continues")


def trigger_storage_check():
    """Start the blind storage proof once per generation.

    Same shape and contract as trigger_custody_export: after a
    successful restart the oneshot proves write/read/delete of a
    throwaway object with the pair the live resolver picks (and the
    explicit SCALEWAY_* pair when it differs), logging env names,
    status and error codes only. Guarded and log-only throughout: a
    pre-storage-check rollback bundle, a systemctl failure/timeout,
    or marker IO must never fail activate or a later rollback. The
    generation marker is written only after a successful start."""
    try:
        if SKIP_SYSTEMD:
            return
        if not (SYSTEMD_DIR / "rout-storage-check.service").exists() \
                or not (BUNDLE_DIR / "scripts/rout-storage-check.py").exists():
            log("storage-check: unit/script absent (pre-storage-check "
                "bundle); skipping")
            return
        if CURRENT_GENERATION >= 0:
            try:
                done = json.loads(
                    STORAGE_CHECK_STATE.read_text()).get("generation")
            except (OSError, ValueError, AttributeError):
                done = None
            if done == CURRENT_GENERATION:
                log(f"storage-check: generation {CURRENT_GENERATION} "
                    "already checked; skipping")
                return
        log("storage-check: starting rout-storage-check.service "
            f"generation={CURRENT_GENERATION}")
        result = subprocess.run(
            [SYSTEMCTL, "start", "rout-storage-check.service"],
            capture_output=True, text=True, timeout=240)
        if result.returncode != 0:
            for line in _stderr_tail(result.stderr):
                log(f"storage-check stderr: {line}")
            log(f"storage-check: start failed rc={result.returncode} "
                f"generation={CURRENT_GENERATION}; log only, "
                "activate continues")
            return
        if CURRENT_GENERATION >= 0:
            write_json_atomic(STORAGE_CHECK_STATE, {
                "generation": CURRENT_GENERATION,
                "triggered_at": int(time.time())})
        log(f"storage-check: check completed "
            f"generation={CURRENT_GENERATION}")
    except Exception as e:
        log(f"storage-check: trigger failed "
            f"({type(e).__name__}: {e}); log only, activate continues")


def activate():
    # Prove secret decryption into tmpfs before starting the app, exactly
    # like install.sh; rout-secrets.py refuses admin KEK/cron material.
    for d, uid in ((ROOT / "run/rout-app", 10001), (ROOT / "run/rout-admin", 10002)):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)
        if os.geteuid() == 0:
            os.chown(d, uid, uid)
    # Cron runtime dir stays root-owned 0700: PID 1 reads the two-key
    # cron env file, the runner uid never reads it from disk.
    cron_run = ROOT / "run/rout-cron"
    cron_run.mkdir(parents=True, exist_ok=True)
    os.chmod(cron_run, 0o700)
    env = {**os.environ,
           "ROUT_SECRETS_DIR": str(SECRETS_DIR),
           "ROUT_SECRETS_APP_RUNTIME": str(ROOT / "run/rout-app/runtime.env"),
           "ROUT_SECRETS_ADMIN_RUNTIME": str(ROOT / "run/rout-admin/runtime.env"),
           "ROUT_SECRETS_CRON_RUNTIME": str(ROOT / "run/rout-cron/runtime.env"),
           "ROUT_SECRETS_SOPS_BIN": os.environ.get(
               "ROUT_SECRETS_SOPS_BIN", "/usr/bin/sops")}
    run([sys.executable, str(BUNDLE_DIR / "scripts/rout-secrets.py")], env=env)
    if not SKIP_SYSTEMD:
        # Order matters: stop+disable the legacy IPv6 socket-proxyd
        # units BEFORE rout-single restarts, or their [::]:80/443
        # listeners make host-network Caddy fail its dual-stack bind.
        # Tolerant: on a fresh node the units never existed.
        subprocess.run([SYSTEMCTL, "disable", "--now", *LEGACY_V6_UNITS],
                       capture_output=True, text=True, timeout=60)
        run([SYSTEMCTL, "enable", "rout-secrets.service", "rout-single.service",
             "rout-ram-sampler.service", "rout-alert-check.timer", "rout-pull.timer"])
        # Daily disk prune; guarded so a rollback generation pinning a
        # bundle without the unit cannot fail activate on it.
        if (SYSTEMD_DIR / "rout-prune.timer").exists():
            run([SYSTEMCTL, "enable", "rout-prune.timer"])
            run([SYSTEMCTL, "start", "rout-prune.timer"])
        # Blind dual-recipient custody export (weekly + on boot);
        # same rollback guard as prune. Starting the timer alone
        # does not run the export now (OnBootSec is relative to
        # boot, Persistent only catches a missed weekly slot --
        # gen37 proved it), so the service itself is triggered
        # once per generation after the restart below.
        if (SYSTEMD_DIR / "rout-custody-export.timer").exists():
            run([SYSTEMCTL, "enable", "rout-custody-export.timer"])
            run([SYSTEMCTL, "start", "rout-custody-export.timer"])
        # Blind storage proof backstop (weekly + on boot), same
        # rollback guard; the per-generation trigger below is the
        # deploy-time proof, the timer covers reboot/quiet weeks.
        if (SYSTEMD_DIR / "rout-storage-check.timer").exists():
            run([SYSTEMCTL, "enable", "rout-storage-check.timer"])
            run([SYSTEMCTL, "start", "rout-storage-check.timer"])
        try:
            run([SYSTEMCTL, "restart", "rout-single.service"])
        except Exception:
            # Activate failure must be diagnosable from the Nova console
            # alone (no SSH): dump redacted unit journal + compose state.
            # docker logs/inspect by container name, NOT compose:
            # compose needs ROUT_IMAGE etc. from the unit
            # EnvironmentFile (absent here, interpolation error) and
            # would re-parse runtime.env. Container logs are the
            # app crash reason; redact() strips userinfo/query/
            # token material before anything reaches the console.
            diag_cmds = [[SYSTEMCTL, "status", "rout-single.service", "--no-pager", "-l"],
                         ["journalctl", "-u", "rout-single.service", "-n", "40", "--no-pager"],
                         [SYSTEMCTL, "status", "rout-secrets.service", "--no-pager", "-l"],
                         ["journalctl", "-u", "rout-secrets.service", "-n", "20", "--no-pager"]]
            for name in ("rout-single-rout-1", "rout-single-rout-admin-1",
                         "rout-single-caddy-1"):
                diag_cmds.append([DOCKER, "inspect", "--format",
                                  "{{.Name}} state={{.State.Status}} "
                                  "exit={{.State.ExitCode}} "
                                  "oom={{.State.OOMKilled}} "
                                  "restarts={{.RestartCount}} "
                                  "health={{if .State.Health}}{{.State.Health.Status}}{{end}}",
                                  name])
                diag_cmds.append([DOCKER, "logs", "--tail", "40", name])
            for cmd in diag_cmds:
                try:
                    out = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                    for line in (out.stdout + out.stderr).splitlines()[-60:]:
                        log("activate-diag: " + line[:240])
                except Exception as diag_error:
                    log(f"activate-diag failed: {diag_error}")
            # Env shape only (name/length/dollar count, never values):
            # proves whether compose dotenv mangling reached the app.
            for name in ("rout-single-rout-1", "rout-single-rout-admin-1"):
                try:
                    out = subprocess.run(
                        [DOCKER, "inspect", "--format",
                         "{{json .Config.Env}}", name],
                        capture_output=True, text=True, timeout=60)
                    env_list = json.loads(out.stdout or "[]")
                    shape = []
                    for entry in env_list:
                        key, _, value = entry.partition("=")
                        if key in ("DATABASE_URL", "READYZ_TOKEN",
                                   "BETTER_AUTH_SECRET"):
                            shape.append(
                                f"{key}:len={len(value)}"
                                f":dollars={value.count('$')}"
                                f":quotes={value.count(chr(39))}")
                    log(f"activate-diag: env-shape {name} "
                        f"count={len(env_list)} " + " ".join(shape))
                except Exception as diag_error:
                    log(f"activate-diag env-shape failed: {diag_error}")
            # DB probe from a one-off container on the egress network:
            # DNS, TCP 5432 and a real postgres query, printing only
            # error codes/names (never host, user or password). Gen12
            # env is clean yet database_verification_failed persists;
            # this separates DNS/egress/TLS/auth causes.
            try:
                out = subprocess.run(
                    [DOCKER, "inspect", "--format",
                     "{{.Config.Image}}", "rout-single-rout-1"],
                    capture_output=True, text=True, timeout=60)
                image = out.stdout.strip()
                out = subprocess.run(
                    [DOCKER, "inspect", "--format",
                     "{{json .Config.Env}}", "rout-single-rout-1"],
                    capture_output=True, text=True, timeout=60)
                db_url = ""
                tls_shape = []
                for entry in json.loads(out.stdout or "[]"):
                    key, _, value = entry.partition("=")
                    if key == "DATABASE_URL":
                        db_url = value
                    if key.startswith("DATABASE_TLS_"):
                        tls_shape.append(f"{key}:len={len(value)}")
                log("activate-diag: db-tls-shape "
                    + (" ".join(tls_shape) or "none"))
                probe_js = (
                    "const dns=require('dns').promises;"
                    "const net=require('net');"
                    "const u=new URL(process.env.DATABASE_URL);"
                    "console.log('db-probe sslmode='+(u.searchParams.get('sslmode')||'none')"
                    "+' port='+(u.port||'5432')+' user_len='+decodeURIComponent(u.username).length);"
                    "try{const a=await dns.lookup(u.hostname,{all:true});"
                    "console.log('db-probe dns_ok addrs='+a.map(x=>x.family).join(','));}"
                    "catch(e){console.log('db-probe dns_fail code='+(e.code||e.name));}"
                    "await new Promise(r=>{const s=net.connect(Number(u.port||5432),u.hostname);"
                    "s.setTimeout(8000);s.on('connect',()=>{console.log('db-probe tcp_ok');s.end();r();});"
                    "s.on('timeout',()=>{console.log('db-probe tcp_timeout');s.destroy();r();});"
                    "s.on('error',e=>{console.log('db-probe tcp_fail code='+(e.code||e.name));r();});});"
                    "try{const postgres=(await import('postgres')).default;"
                    "const sql=postgres(process.env.DATABASE_URL,{ssl:'require',max:1,connect_timeout:10});"
                    "const rows=await sql`select 1 as ok`;await sql.end();"
                    "console.log('db-probe query_ok rows='+rows.length);}"
                    "catch(e){console.log('db-probe query_fail code='+(e.code||'none')"
                    "+' name='+(e.name||'none'));}"
                    # verify-selfhost demands verify-full (public roots)
                    # when no internal CA is configured; gen13 require
                    # query_ok, so probe the stricter mode + role facts.
                    "try{const postgres=(await import('postgres')).default;"
                    "const sql=postgres(process.env.DATABASE_URL,{ssl:'verify-full',max:1,connect_timeout:10});"
                    "const r=await sql`select session_user::text as login,current_user::text as active,"
                    "r.rolsuper as superuser,r.rolbypassrls as bypass,"
                    "coalesce((select ssl from pg_stat_ssl where pid=pg_backend_pid()),false) as tls "
                    "from pg_roles r where r.rolname=current_user`;"
                    "await sql.end();"
                    "console.log('db-probe verify_full_ok login_eq_active='+(r[0].login===r[0].active)"
                    "+' tls='+r[0].tls+' superuser='+r[0].superuser+' bypass='+r[0].bypass);}"
                    "catch(e){console.log('db-probe verify_full_fail code='+(e.code||'none')"
                    "+' name='+(e.name||'none'));}"
                )
                fd, probe_env = tempfile.mkstemp(prefix=".db-probe-env.")
                try:
                    os.write(fd, f"DATABASE_URL={db_url}\n".encode())
                    os.close(fd)
                    os.chmod(probe_env, 0o600)
                    out = subprocess.run(
                        [DOCKER, "run", "--rm", "--network",
                         "rout-single_rout-egress", "--env-file", probe_env,
                         "--entrypoint", "bun", image, "-e", probe_js],
                        capture_output=True, text=True, timeout=90)
                    for line in (out.stdout + out.stderr).splitlines()[-10:]:
                        if "db-probe" in line:
                            log("activate-diag: " + line.strip()[:200])
                    log(f"activate-diag: db-probe exit={out.returncode}")
                    # Exact verify-selfhost issue codes, one-off with
                    # the full container env (0600 temp file, deleted
                    # in finally). Output is fixed codes only.
                    out = subprocess.run(
                        [DOCKER, "inspect", "--format",
                         "{{json .Config.Env}}", "rout-single-rout-1"],
                        capture_output=True, text=True, timeout=60)
                    fd2, full_env = tempfile.mkstemp(prefix=".verify-env.")
                    try:
                        os.write(fd2, ("\n".join(
                            json.loads(out.stdout or "[]")) + "\n").encode())
                        os.close(fd2)
                        os.chmod(full_env, 0o600)
                        out = subprocess.run(
                            [DOCKER, "run", "--rm", "--network",
                             "rout-single_rout-egress", "--env-file", full_env,
                             "--entrypoint", "bun", image,
                             "scripts/verify-selfhost.ts", "--config-only"],
                            capture_output=True, text=True, timeout=90)
                        for line in (out.stdout + out.stderr).splitlines()[-10:]:
                            log("activate-diag: verify-selfhost "
                                + line.strip()[:160])
                        log("activate-diag: verify-selfhost "
                            f"exit={out.returncode}")
                    finally:
                        try:
                            os.unlink(full_env)
                        except OSError:
                            pass
                finally:
                    try:
                        os.unlink(probe_env)
                    except OSError:
                        pass
            except Exception as diag_error:
                log(f"activate-diag db-probe failed: {diag_error}")
            raise
        # Restart succeeded and runtime envs are fresh: run the
        # custody export once for this generation. Log-only on
        # failure; never fails activate or a later rollback.
        trigger_custody_export()
        trigger_storage_check()
    # App restarted: now sync the cron schedule to this node's role
    # (catch-up timers fire against a started app; the runner also
    # health-waits). A restart failure above leaves cron untouched.
    sync_cron_schedule()


def diag_v6():
    """Redacted dual-stack inbound diagnostics to console: host-network
    Caddy binds [::]:80/443 itself, backends are loopback publishes.
    Log global v6 addresses, default route, listeners (80/443/3000/
    3001), local [::1] and global-address probes, and the nft input
    chain with its per-family counters -- so an external IPv6 failure
    is proven (packets counted or not), not guessed. Never raises:
    diagnostics must not fail an otherwise good apply. No env values,
    tokens or URL queries (log() redacts)."""
    import urllib.error

    def show(label, cmd, keep=None, limit=40, timeout=30):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True,
                                 timeout=timeout)
            lines = [l for l in (out.stdout + out.stderr).splitlines() if l.strip()]
            if keep:
                lines = [l for l in lines if keep(l)]
            log(f"diag-v6 {label} rc={out.returncode} lines={len(lines)}")
            for line in lines[:limit]:
                log(f"diag-v6 {label}: {line[:240]}")
            return lines
        except Exception as e:
            log(f"diag-v6 {label} failed: {type(e).__name__}: {e}")
            return []

    show("addr6", ["ip", "-6", "-brief", "addr", "show", "scope", "global"])
    # All interfaces + link state + neighbor table: a second attached
    # port (ext-v6only1) that the guest never configured, or a gateway
    # neighbor stuck FAILED/INCOMPLETE, is invisible in the global
    # address list alone and looks exactly like a provider ND block.
    show("link", ["ip", "-brief", "link", "show"])
    show("addr-all", ["ip", "-brief", "addr", "show"])
    show("neigh6", ["ip", "-6", "neigh", "show"])
    show("route6-all", ["ip", "-6", "route", "show"], limit=20)
    # Address lifetimes: a SLAAC address whose RA stopped being
    # accepted (forwarding=1 without accept_ra=2) expires silently.
    show("addr6-lifetimes", ["ip", "-6", "addr", "show", "scope", "global"],
         keep=lambda l: ("inet6" in l or "valid_lft" in l))
    show("route6", ["ip", "-6", "route", "show", "default"])
    show("route6-get", ["ip", "-6", "route", "get", "2606:4700:4700::1111"])
    show("sysctl", ["sysctl", "net.ipv6.conf.all.disable_ipv6",
                    "net.ipv6.bindv6only",
                    "net.ipv6.conf.all.accept_ra",
                    "net.ipv6.conf.default.accept_ra",
                    "net.ipv6.conf.all.forwarding"])
    # DNS AAAA vs addresses actually on the VM: a stale AAAA (SLAAC
    # address rotated) looks exactly like a security-group block
    # from outside, and self-probes via lo cannot tell them apart.
    try:
        local = set()
        out = subprocess.run(["ip", "-6", "-brief", "addr", "show",
                              "scope", "global"],
                             capture_output=True, text=True, timeout=30)
        for tok in out.stdout.replace("/", " ").split():
            if tok.count(":") >= 2 and not tok.startswith("fe80"):
                local.add(tok)
        for host in ("rout.be", "www.rout.be", "rout.dlp.li"):
            try:
                answers = {info[4][0] for info in socket.getaddrinfo(
                    host, 443, socket.AF_INET6, socket.SOCK_STREAM)}
            except OSError as e:
                log(f"diag-v6 dns-aaaa {host} error={type(e).__name__}: {e}")
                continue
            log(f"diag-v6 dns-aaaa {host} answers={sorted(answers)} "
                f"on_vm={sorted(answers & local)} "
                f"match={bool(answers & local)}")
    except Exception as e:
        log(f"diag-v6 dns-aaaa failed: {type(e).__name__}: {e}")
    show("ss", ["ss", "-lntup"],
         keep=lambda l: (":80 " in l or ":443 " in l or ":3000 " in l
                         or ":3001 " in l or "State" in l))
    # Legacy shim must be gone/inactive; a live rout-v6 listener here
    # means the activate order regressed and Caddy shares its bind.
    # Gen11/12 images diag (force re-apply so diag agent runs): unbound listeners/state + per-app resolver
    # proof (admin proxy placeholder while rout works). Redacted:
    # resolver address is infra, no env values/secrets.
    show("ss53", ["ss", "-lntup"], keep=lambda l: ":53 " in l)
    show("unbound-state", [DOCKER, "inspect", "--format",
         "{{.State.Status}} health={{if .State.Health}}{{.State.Health.Status}}{{end}} restarts={{.RestartCount}}",
         "rout-single-unbound-1"])
    show("unbound-logs", [DOCKER, "logs", "--tail", "15",
         "rout-single-unbound-1"], limit=15)
    show("prune-timer", [SYSTEMCTL, "list-timers", "rout-prune.timer",
                         "--no-pager"], limit=6)
    show("prune-journal",
         ["journalctl", "-u", "rout-prune.service", "--no-pager",
          "-n", "40"],
         keep=lambda l: ("freed" in l or "prune" in l.lower()),
         limit=15)
    show("legacy-v6-is-active",
         [SYSTEMCTL, "is-active", *LEGACY_V6_UNITS])
    show("nft-input", ["nft", "list", "chain", "inet", "rout_single", "input"])
    # Whole-ruleset chain policies + counters: Docker/ip6tables chains
    # beside ours could drop inbound v6 while our table accepts it.
    show("nft-ruleset", ["nft", "list", "ruleset"],
         keep=lambda l: ("table " in l or "chain " in l or "policy" in l
                         or "counter packets" in l), limit=60)
    # Internal HTTPS e2e proof on this VM (standby/internal CA, hence
    # unverified TLS to loopback with SNI rout.be): health schema,
    # passkey options, login + root document status. Status/bytes and
    # the schema field only -- never bodies, cookies or challenges.
    try:
        import http.client
        import ssl as ssl_mod
        ctx = ssl_mod._create_unverified_context()
        for label, method, path, headers in (
                ("health", "GET", "/api/public/health", {}),
                ("passkey-options", "GET",
                 "/api/auth/passkey/generate-authenticate-options",
                 {"Origin": "https://rout.be"}),
                ("login", "GET", "/login", {}),
                ("root", "GET", "/", {})):
            try:
                conn = http.client.HTTPSConnection(
                    "127.0.0.1", 443, timeout=15, context=ctx)
                conn.sock = ctx.wrap_socket(
                    __import__("socket").create_connection(
                        ("127.0.0.1", 443), timeout=15),
                    server_hostname="rout.be")
                conn.request(method, path,
                             headers={"Host": "rout.be", **headers})
                resp = conn.getresponse()
                body = resp.read(65536)
                extra = ""
                if label == "health":
                    try:
                        extra = " schema=" + str(
                            json.loads(body).get("schema"))
                    except Exception:
                        extra = " schema=unparsed"
                if label == "passkey-options":
                    extra = " challenge=" + str(b'"challenge"' in body)
                log(f"diag-e2e {label} HTTP {resp.status} "
                    f"bytes={len(body)}{extra}")
                conn.close()
            except Exception as e:
                log(f"diag-e2e {label} error={type(e).__name__}: {e}")
    except Exception as e:
        log(f"diag-e2e failed: {type(e).__name__}: {e}")

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None

    opener = urllib.request.build_opener(NoRedirect())
    # Local loopback v6 (Caddy dual-stack bind) and the VM's own global
    # AAAA (full inbound path incl. nftables input + SG-equivalent).
    targets = ["[::1]"]
    try:
        out = subprocess.run(["ip", "-6", "-brief", "addr", "show",
                              "scope", "global"],
                             capture_output=True, text=True, timeout=30)
        for tok in out.stdout.replace("/", " ").split():
            if tok.count(":") >= 2 and not tok.startswith("fe80"):
                targets.append(f"[{tok}]")
                break
    except Exception as e:
        log(f"diag-v6 global-addr failed: {type(e).__name__}: {e}")
    for target in targets:
        for host in ("rout.be", "www.rout.be", "evil.example"):
            path = "/test?a=1" if host == "www.rout.be" else "/"
            req = urllib.request.Request(
                f"http://{target}{path}", headers={"Host": host})
            try:
                with opener.open(req, timeout=10) as resp:
                    log(f"diag-v6 probe {target} host={host} HTTP {resp.status}")
            except urllib.error.HTTPError as e:
                loc = e.headers.get("Location") if e.headers else None
                log(f"diag-v6 probe {target} host={host} HTTP {e.code} "
                    f"location={loc}")
            except Exception as e:
                log(f"diag-v6 probe {target} host={host} "
                    f"error={type(e).__name__}: {e}")


def verify_local():
    """Pre-DNS proof from inside the VM: Caddy answers, unknown host 421,
    app health via compose healthchecks (rout-single --wait already gated
    on them). Full health/passkey/WASM/zero-IP proof runs over HTTPS after
    DNS, and in CI e2e before merge."""
    import urllib.error

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        # Gen17: urlopen followed Caddy's 308 to https://rout.be/
        # (public DNS, Vercel 402) and reported HTTP 402. The local
        # proof is the redirect itself; never follow it off-VM.
        def redirect_request(self, *args):
            return None

    opener = urllib.request.build_opener(NoRedirect())
    for host, want in (("rout.be", (301, 302, 307, 308)),
                       ("www.rout.be", (301, 308)),
                       ("evil.example", (421,))):
        # Caddy has no healthcheck; --wait only proves it started.
        # Gen15 activate_ok then ConnectionReset on first probe:
        # retry while Caddy finishes starting, diag if it never does.
        code = None
        last_error = None
        for _ in range(15):
            path = "/test?a=1" if host == "www.rout.be" else "/"
            req = urllib.request.Request(
                "http://127.0.0.1" + path, headers={"Host": host})
            try:
                with opener.open(req, timeout=10) as resp:
                    code = resp.status
                    location = resp.headers.get("Location")
            except urllib.error.HTTPError as e:
                code = e.code
                location = e.headers.get("Location") if e.headers else None
            except Exception as e:  # reset/refused while starting
                last_error = e
                code = None
                time.sleep(2)
                continue
            break
        if code not in want:
            for cmd in ([DOCKER, "inspect", "--format",
                         "{{.Name}} state={{.State.Status}} "
                         "exit={{.State.ExitCode}} restarts={{.RestartCount}}",
                         "rout-single-caddy-1"],
                        [DOCKER, "logs", "--tail", "40", "rout-single-caddy-1"]):
                try:
                    out = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                    for line in (out.stdout + out.stderr).splitlines()[-40:]:
                        log("verify-diag: " + line[:240])
                except Exception as diag_error:
                    log(f"verify-diag failed: {diag_error}")
            raise RuntimeError(
                f"caddy host {host}: HTTP {code}, want {want}, last_error={last_error}")
        if host == "www.rout.be" and location != "https://rout.be/test?a=1":
            raise RuntimeError(
                f"www redirect Location {location!r}, "
                "want https://rout.be/test?a=1 (path+query preserved)")
        log(f"caddy host {host}: HTTP {code}")
    diag_v6()


def main():
    global CURRENT_GENERATION, CURRENT_PHASE
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    marker("start")
    lock_fd = acquire_deploy_lock()
    if lock_fd is None:
        marker("deploy_locked")
        log("deploy lock held (prune or another pull); skipping this run")
        return 0
    instance = read_instance_id()
    if instance is not None:
        log(f"instance pin: {instance}")
    raw = fetch(desired_url(instance), limit=100_000, timeout=30,
                phase="desired_fetch", cache_bust=True)
    try:
        desired = validate_desired(json.loads(raw), instance)
    except InstanceMismatchError as e:
        # Fail closed before any download: the other VM's ciphertext
        # must never reach install_secrets on this VM.
        globals()["STATUS_RESULT"] = "instance_mismatch"
        marker("instance_mismatch", error=e)
        write_json_atomic(STATE_DIR / "status.json",
                          {"checked_at": int(time.time()),
                           "result": "instance_mismatch",
                           "error_class": type(e).__name__})
        raise
    CURRENT_GENERATION = desired["generation"]
    marker("desired_validated")
    digest = hashlib.sha256(raw).hexdigest()
    state = read_state()
    status = {"checked_at": int(time.time()), "generation": desired["generation"],
              "commit": desired["commit"], "enabled": desired["enabled"]}
    if desired["generation"] < state["generation"]:
        raise RuntimeError(
            f"generation rollback refused: {desired['generation']} < {state['generation']}")
    if desired["generation"] == state["generation"] and digest != state["desired_sha256"]:
        raise RuntimeError("same generation with different desired-state refused; bump generation")
    if not desired["enabled"]:
        log(f"generation {desired['generation']} disabled; no deploy")
        write_json_atomic(STATE_DIR / "status.json", {**status, "result": "disabled"})
        return 0
    if (desired["secrets"] is None and state.get("commit") == desired["commit"]
            and state["generation"] >= 0
            # A role/caddy_mode flip at the same commit (cutover) is a
            # real apply, not a secrets-url-removal noop.
            and (instance is None
                 or (state.get("role") == desired["role"]
                     and state.get("caddy_mode") == desired["caddy_mode"]))
            # Applied state alone is not proof the rendered env
            # carries the switches (bootstrap-agent gen2 apply).
            and rendered_env_matches(desired, instance)):
        # URL-removal follow-up generation: same commit already running,
        # ciphertext persisted on disk; record and no-op (no rebuild).
        write_json_atomic(STATE_DIR / "applied.json",
                          {**state, "generation": desired["generation"],
                           "desired_sha256": digest,
                           "applied_at": int(time.time())})
        write_json_atomic(STATE_DIR / "status.json", {**status, "result": "noop"})
        log(f"generation {desired['generation']} secrets-url removal recorded; no-op")
        return 0
    if digest == state["desired_sha256"] \
            and rendered_env_matches(desired, instance):
        log(f"generation {desired['generation']} already applied; no-op")
        write_json_atomic(STATE_DIR / "status.json", {**status, "result": "noop"})
        return 0
    if circuit_open(desired, digest):
        # Breaker open for this exact desired-state: stop the retry
        # loop, keep N-1 serving, no console spam per poll.
        write_json_atomic(STATE_DIR / "status.json",
                          {**status, "result": "circuit_open"})
        log(f"generation {desired['generation']} circuit_open; "
            "not retrying identical failures")
        return 0
    if not rendered_env_matches(desired, instance):
        log("rendered env switches missing/mismatched for desired "
            "role/caddy_mode; re-applying under current agent")
    try:
        # Disk preflight before secrets: do not burn the presign window
        # on an apply that aborts for space. If pruning is needed here
        # while secrets are in the generation, the daily prune timer
        # failed -- the marker says so explicitly.
        try:
            disk_preflight("pre_secrets")
        except DiskPreflightError as e:
            globals()["STATUS_RESULT"] = "disk_abort"
            marker("disk_abort", error=e)
            write_json_atomic(STATE_DIR / "status.json",
                              {**status, "result": "disk_abort",
                               "error_class": type(e).__name__})
            raise
        # Secrets first: the presign window must not burn on clone/fetch/
        # build. Ciphertext is sha256-pinned and age-encrypted, so installing
        # it before the ancestor check exposes nothing.
        CURRENT_PHASE = "secrets"
        marker("secrets_start")
        install_secrets(desired)
        marker("secrets_ok")
        CURRENT_PHASE = "repo"
        marker("repo_start")
        ensure_repo(desired["commit"])
        marker("repo_ok")
        CURRENT_PHASE = "build"
        marker("build_start")
        tags = build_images(desired["commit"])
        marker("build_ok")
        # The build itself can fill the disk; aborting here leaves the
        # old stack running untouched.
        try:
            disk_preflight("pre_activate")
        except DiskPreflightError as e:
            globals()["STATUS_RESULT"] = "disk_abort"
            marker("disk_abort", error=e)
            write_json_atomic(STATE_DIR / "status.json",
                              {**status, "result": "disk_abort",
                               "error_class": type(e).__name__})
            raise
        CURRENT_PHASE = "bundle"
        snapshot_healthy()
        marker("bundle_start")
        install_bundle(desired, tags, instance)
        marker("bundle_ok")
        CURRENT_PHASE = "activate"
        marker("activate_start")
        activate()
        marker("activate_ok")
        if os.environ.get("ROUT_PULL_SKIP_VERIFY") != "1":
            verify_local()
        applied = {"generation": desired["generation"], "desired_sha256": digest,
                   "commit": desired["commit"],
                   "images": {k: {"tag": v[0], "id": v[1]} for k, v in tags.items()},
                   "applied_at": int(time.time())}
        if instance is not None:
            applied.update({"instance": instance, "role": desired["role"],
                            "caddy_mode": desired["caddy_mode"]})
        write_applied(applied)
    except Exception as e:
        # Diag every service, restore N-1 when the swap/activate
        # phase was reached, count toward the circuit breaker, then
        # fail this run. Earlier phases never touched the stack.
        diag_all_services()
        rolled = False
        if CURRENT_PHASE in ("bundle", "activate", "health_gate",
                             "verify"):
            try:
                rolled = rollback_to_prev()
            except Exception as rb_error:
                marker("rollback_failed", error=rb_error)
                log(f"rollback failed: {rb_error}")
                diag_all_services()
        record_failure(desired, digest, e)
        write_json_atomic(STATE_DIR / "status.json",
                          {**status, "result": "failed_rolled_back"
                           if rolled else STATUS_RESULT,
                           "error_class": type(e).__name__,
                           "phase": CURRENT_PHASE})
        raise
    clear_failures()
    write_json_atomic(STATE_DIR / "status.json", {**status, "result": "applied"})
    marker("applied")
    log(f"applied generation {desired['generation']} commit {desired['commit'][:12]}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # fail closed: keep previous applied state running
        marker("failed", error=e)
        log(f"FAILED: {e}")
        try:
            write_json_atomic(STATE_DIR / "status.json",
                              {"checked_at": int(time.time()), "result": STATUS_RESULT,
                               "error_class": type(e).__name__})
        except Exception:
            pass
        sys.exit(1)
