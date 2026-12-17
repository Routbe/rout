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
valid at most 900s plus the sha256 pin, and the object is deleted after
install. Ciphertext is age-encrypted to an identity generated on the VM
whose private key never leaves it.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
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
# 15 min cap: raw.githubusercontent cache (~5 min) + 2 min timer +
# repo fetch must fit inside the presign window; generate the URL
# immediately before merging the desired-state PR.
MAX_PRESIGN_SECONDS = 900


def validate_secret_url(url):
    u = urllib.parse.urlparse(url)
    if u.scheme != "https" or not u.hostname:
        raise ValueError("secret url must be https")
    if u.username or u.password:
        raise ValueError("secret url must not embed credentials")
    if not u.hostname.endswith(SECRET_HOSTS_SUFFIX):
        raise ValueError(f"secret url host not Infomaniak Object Storage: {u.hostname}")
    q = urllib.parse.parse_qs(u.query)
    # S3 SigV4 presign or Swift TempURL; both must carry a signature.
    if "X-Amz-Signature" in q:
        exp = q.get("X-Amz-Expires", [""])[0]
        if not exp.isdigit() or not (0 < int(exp) <= MAX_PRESIGN_SECONDS):
            raise ValueError("presigned url expiry must be 1..900 seconds")
    elif "temp_url_sig" in q:
        exp = q.get("temp_url_expires", [""])[0]
        if not exp.isdigit() or int(exp) - int(time.time()) > MAX_PRESIGN_SECONDS:
            raise ValueError("tempurl expiry must be within 900 seconds")
    else:
        raise ValueError("secret url is not presigned (no signature)")
    return url
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def log(msg):
    print(f"rout-pull: {msg}", flush=True)


def run(cmd, **kw):
    log("+ " + " ".join(str(c) for c in cmd))
    return subprocess.run(cmd, check=True, text=True, **kw)


def fetch(url, limit=2_000_000):
    req = urllib.request.Request(url, headers={"User-Agent": "rout-pull/1"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = resp.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"response too large: {url}")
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
                    raise ValueError(f"secrets.{name}.url: {e}")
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
        run([GIT, "clone", "--no-checkout", REPO_URL, str(REPO_DIR)])
    run([GIT, "-C", str(REPO_DIR), "fetch", "--prune", "origin", "main"])
    # Only commits merged into main may deploy. This is the negative proof
    # against deploying an arbitrary pushed branch commit.
    run([GIT, "-C", str(REPO_DIR), "merge-base", "--is-ancestor", commit, "origin/main"])
    run([GIT, "-C", str(REPO_DIR), "checkout", "--detach", "--force", commit])
    head = subprocess.check_output(
        [GIT, "-C", str(REPO_DIR), "rev-parse", "HEAD"], text=True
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
        data = fetch(spec["url"])
        digest = hashlib.sha256(data).hexdigest()
        if digest != spec["sha256"]:
            raise RuntimeError(f"{filename}: sha256 mismatch, refusing install")
        # Binary-mode SOPS JSON: {"data":"ENC[...]","sops":{...}}; the
        # sops metadata sits after the encrypted payload, so scan all.
        if b"ENC[" not in data or b'"sops"' not in data:
            raise RuntimeError(f"{filename}: does not look like binary SOPS ciphertext")
        write_bytes_atomic(SECRETS_DIR / filename, data, 0o600)
        log(f"installed {filename} sha256={digest[:12]}")


def build_images(commit):
    short = commit[:12]
    tags = {}
    for mode, name in (("public", "rout"), ("admin", "rout-admin")):
        tag = f"rout-single:{name}-{short}"
        run([DOCKER, "build", "--target", "runtime",
             "--build-arg", f"VITE_APP_MODE={mode}", "-t", tag, str(REPO_DIR)])
        image_id = subprocess.check_output(
            [DOCKER, "image", "inspect", "--format", "{{.Id}}", tag], text=True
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
            if unit.suffix in (".service", ".timer"):
                shutil.copyfile(unit, SYSTEMD_DIR / unit.name)
        run([SYSTEMCTL, "daemon-reload"])
    if not SKIP_NFT:
        run(["nft", "-c", "-f", str(BUNDLE_DIR / "nftables-single.nft")])
        run(["nft", "-f", str(BUNDLE_DIR / "nftables-single.nft")])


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
             "rout-ram-sampler.service", "rout-alert-check.timer", "rout-pull.timer"])
        run([SYSTEMCTL, "restart", "rout-single.service"])


def verify_local():
    """Pre-DNS proof from inside the VM: Caddy answers, unknown host 421,
    app health via compose healthchecks (rout-single --wait already gated
    on them). Full health/passkey/WASM/zero-IP proof runs over HTTPS after
    DNS, and in CI e2e before merge."""
    import urllib.error
    for host, want in (("rout.be", (301, 302, 307, 308)), ("evil.example", (421,))):
        req = urllib.request.Request("http://127.0.0.1/", headers={"Host": host})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                code = resp.status
        except urllib.error.HTTPError as e:
            code = e.code
        if code not in want:
            raise RuntimeError(f"caddy host {host}: HTTP {code}, want {want}")
        log(f"caddy host {host}: HTTP {code}")


def main():
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    raw = fetch(DESIRED_URL, limit=100_000)
    desired = validate_desired(json.loads(raw))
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
    ensure_repo(desired["commit"])
    install_secrets(desired)
    tags = build_images(desired["commit"])
    install_bundle(desired, tags)
    activate()
    if os.environ.get("ROUT_PULL_SKIP_VERIFY") != "1":
        verify_local()
    applied = {"generation": desired["generation"], "desired_sha256": digest,
               "commit": desired["commit"],
               "images": {k: {"tag": v[0], "id": v[1]} for k, v in tags.items()},
               "applied_at": int(time.time())}
    write_json_atomic(STATE_DIR / "applied.json", applied)
    write_json_atomic(STATE_DIR / "status.json", {**status, "result": "applied"})
    log(f"applied generation {desired['generation']} commit {desired['commit'][:12]}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # fail closed: keep previous applied state running
        log(f"FAILED: {e}")
        try:
            write_json_atomic(STATE_DIR / "status.json",
                              {"checked_at": int(time.time()), "result": "failed",
                               "error_class": type(e).__name__})
        except Exception:
            pass
        sys.exit(1)
