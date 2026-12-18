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
DESIRED_URL = os.environ.get(
    "ROUT_PULL_DESIRED_URL",
    f"https://raw.githubusercontent.com/{REPO}/main/infra/single-sovereign/gitops/desired-state.json",
)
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
# Command overrides exist for CI tests (docker/systemctl boundary only).
DOCKER = os.environ.get("ROUT_PULL_DOCKER", "docker")
SYSTEMCTL = os.environ.get("ROUT_PULL_SYSTEMCTL", "systemctl")
GIT = os.environ.get("ROUT_PULL_GIT", "git")
SKIP_SYSTEMD = os.environ.get("ROUT_PULL_SKIP_SYSTEMD") == "1"
SKIP_NFT = os.environ.get("ROUT_PULL_SKIP_NFT") == "1"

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


class ExpiredSecretUrlError(ValueError):
    """Presigned secret URL whose expiry is not in the future."""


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


def validate_desired(d):
    if not isinstance(d, dict):
        raise ValueError("desired-state must be an object")
    allowed = {"schema", "generation", "enabled", "commit", "acme_email", "secrets"}
    if set(d) != allowed:
        raise ValueError(f"desired-state keys must be exactly {sorted(allowed)}")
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
        if not isinstance(s, dict) or set(s) != {"rout", "rout_admin"}:
            raise ValueError("secrets must be null (keep installed ciphertext) or rout+rout_admin")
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


def install_secrets(desired):
    if desired["secrets"] is None:
        # Follow-up generation after the presigned URLs were removed:
        # ciphertext already persisted on disk (0600) is the source.
        for filename in ("rout.env.sops", "rout-admin.env.sops"):
            p = SECRETS_DIR / filename
            if not p.is_file() or (p.stat().st_mode & 0o777) != 0o600:
                raise RuntimeError(f"{filename}: installed ciphertext missing or not 0600")
        log("secrets null in desired-state; keeping installed ciphertext 0600")
        return
    SECRETS_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(SECRETS_DIR, 0o700)
    if not (SECRETS_DIR / "age.key").exists():
        raise RuntimeError("age identity missing on VM; refusing to deploy secrets")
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
    for mode, name in (("public", "rout"), ("admin", "rout-admin")):
        tag = f"rout-single:{name}-{short}"
        run([DOCKER, "build", "--target", "runtime",
             "--build-arg", f"VITE_APP_MODE={mode}", "-t", tag, str(REPO_DIR)],
            timeout=1500, env=env)
        image_id = subprocess.check_output(
            [DOCKER, "image", "inspect", "--format", "{{.Id}}", tag],
            text=True, timeout=60, env=env
        ).strip()
        tags[name] = (tag, image_id)
        log(f"built {tag} id={image_id}")
    return tags


def install_bundle(desired, tags):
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
    env = (
        f"ROUT_IMAGE={tags['rout'][0]}\n"
        f"ROUT_ADMIN_IMAGE={tags['rout-admin'][0]}\n"
        f"ACME_EMAIL={desired['acme_email']}\n"
    )
    write_bytes_atomic(ENV_FILE, env.encode(), 0o600)
    if not SKIP_SYSTEMD:
        for unit in sorted((BUNDLE_DIR / "systemd").glob("*")):
            if unit.suffix in (".service", ".timer", ".socket"):
                shutil.copyfile(unit, SYSTEMD_DIR / unit.name)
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


def activate():
    # Prove secret decryption into tmpfs before starting the app, exactly
    # like install.sh; rout-secrets.py refuses admin KEK/cron material.
    for d, uid in ((ROOT / "run/rout-app", 10001), (ROOT / "run/rout-admin", 10002)):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)
        if os.geteuid() == 0:
            os.chown(d, uid, uid)
    env = {**os.environ,
           "ROUT_SECRETS_DIR": str(SECRETS_DIR),
           "ROUT_SECRETS_APP_RUNTIME": str(ROOT / "run/rout-app/runtime.env"),
           "ROUT_SECRETS_ADMIN_RUNTIME": str(ROOT / "run/rout-admin/runtime.env"),
           "ROUT_SECRETS_SOPS_BIN": os.environ.get(
               "ROUT_SECRETS_SOPS_BIN", "/usr/bin/sops")}
    run([sys.executable, str(BUNDLE_DIR / "scripts/rout-secrets.py")], env=env)
    if not SKIP_SYSTEMD:
        run([SYSTEMCTL, "enable", "rout-secrets.service", "rout-single.service",
             "rout-ram-sampler.service", "rout-alert-check.timer", "rout-pull.timer",
             "rout-v6-http.socket", "rout-v6-https.socket",
             "rout-v6-https-udp.socket"])
        # IPv6 inbound proxy sockets ([::] -> 127.0.0.1 Caddy publish).
        run([SYSTEMCTL, "restart", "rout-v6-http.socket",
             "rout-v6-https.socket", "rout-v6-https-udp.socket"])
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


def diag_v6():
    """Redacted IPv6 inbound diagnostics to console (gen26): gen25 is
    live on IPv4 with certs, but external IPv6 cannot connect on any
    of the three names while SG/nftables allow it. Log the exact
    host state -- global v6 addresses, default route, listeners,
    rout-v6 socket/service state, local [::1] and global-address
    probes, nft input chain -- so the cause is proven, not guessed.
    Never raises: diagnostics must not fail an otherwise good apply.
    No env values, tokens or URL queries (log() redacts)."""
    import urllib.error

    def show(label, cmd, keep=None, limit=40):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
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
    show("route6", ["ip", "-6", "route", "show", "default"])
    show("sysctl", ["sysctl", "net.ipv6.conf.all.disable_ipv6",
                    "net.ipv6.bindv6only",
                    "net.ipv6.conf.all.accept_ra",
                    "net.ipv6.conf.default.accept_ra"])
    show("ss", ["ss", "-lntup"],
         keep=lambda l: (":80 " in l or ":443 " in l or "State" in l))
    units = ["rout-v6-http.socket", "rout-v6-https.socket",
             "rout-v6-https-udp.socket", "rout-v6-http.service",
             "rout-v6-https.service", "rout-v6-https-udp.service"]
    show("is-active", [SYSTEMCTL, "is-active", *units])
    show("is-enabled", [SYSTEMCTL, "is-enabled", *units[:3]])
    show("status", [SYSTEMCTL, "status", "--no-pager", "-l", *units],
         keep=lambda l: any(k in l for k in
                            ("Loaded:", "Active:", "Listen:", "Main PID",
                             "rout-v6", "error", "Error", "failed")),
         limit=60)
    show("nft-input", ["nft", "list", "chain", "inet", "rout_single", "input"])

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None

    opener = urllib.request.build_opener(NoRedirect())
    # Local loopback v6 (socket-proxyd path) and the VM's own global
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
    global CURRENT_GENERATION
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    marker("start")
    raw = fetch(DESIRED_URL, limit=100_000, timeout=30,
                phase="desired_fetch", cache_bust=True)
    desired = validate_desired(json.loads(raw))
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
            and state["generation"] >= 0):
        # URL-removal follow-up generation: same commit already running,
        # ciphertext persisted on disk; record and no-op (no rebuild).
        write_json_atomic(STATE_DIR / "applied.json",
                          {**state, "generation": desired["generation"],
                           "desired_sha256": digest,
                           "applied_at": int(time.time())})
        write_json_atomic(STATE_DIR / "status.json", {**status, "result": "noop"})
        log(f"generation {desired['generation']} secrets-url removal recorded; no-op")
        return 0
    if digest == state["desired_sha256"]:
        log(f"generation {desired['generation']} already applied; no-op")
        write_json_atomic(STATE_DIR / "status.json", {**status, "result": "noop"})
        return 0
    # Secrets first: the presign window must not burn on clone/fetch/
    # build. Ciphertext is sha256-pinned and age-encrypted, so installing
    # it before the ancestor check exposes nothing.
    marker("secrets_start")
    install_secrets(desired)
    marker("secrets_ok")
    marker("repo_start")
    ensure_repo(desired["commit"])
    marker("repo_ok")
    marker("build_start")
    tags = build_images(desired["commit"])
    marker("build_ok")
    marker("bundle_start")
    install_bundle(desired, tags)
    marker("bundle_ok")
    marker("activate_start")
    activate()
    marker("activate_ok")
    if os.environ.get("ROUT_PULL_SKIP_VERIFY") != "1":
        verify_local()
    applied = {"generation": desired["generation"], "desired_sha256": digest,
               "commit": desired["commit"],
               "images": {k: {"tag": v[0], "id": v[1]} for k, v in tags.items()},
               "applied_at": int(time.time())}
    write_json_atomic(STATE_DIR / "applied.json", applied)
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
                              {"checked_at": int(time.time()), "result": "failed",
                               "error_class": type(e).__name__})
        except Exception:
            pass
        sys.exit(1)
