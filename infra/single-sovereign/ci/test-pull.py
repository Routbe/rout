#!/usr/bin/env python3
"""Real-logic tests for rout-pull.py.

Real: local bare git repo (ancestor check), local HTTP server (desired-state
+ secret assets), sha256 verification, generation monotonicity, bundle
install + manifest verify, env/unit file installation.
Stubbed boundary, named honestly: docker build/inspect and systemctl/nft
are PATH stubs recording argv; container boot itself is proven by e2e.sh.
"""
import hashlib
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

PULL = Path(__file__).resolve().parent.parent / "scripts/rout-pull.py"
BUNDLE = Path(__file__).resolve().parent.parent


def sh(cmd, cwd=None, env=None):
    return subprocess.run(cmd, cwd=cwd, env=env, check=True, text=True,
                          capture_output=True)


def main():
    tmp = Path(tempfile.mkdtemp(prefix="rout-pull-test-"))
    try:
        # --- real git fixture: main with bundle, plus unmerged side commit
        src = tmp / "src"
        bundle = src / "infra/single-sovereign"
        (bundle / "scripts").mkdir(parents=True)
        (bundle / "systemd").mkdir()
        shutil.copyfile(PULL, bundle / "scripts/rout-pull.py")
        for unit in ("rout-pull.service", "rout-pull.timer", "rout-alert@.service"):
            shutil.copyfile(BUNDLE / "systemd" / unit, bundle / "systemd" / unit)
        (bundle / "compose.yml").write_text("name: rout-single\n")
        (bundle / "nftables-single.nft").write_text("table inet rout_single {}\n")
        # Minimal stand-ins for scripts whose real versions are proven by
        # test-secrets.sh / verify-bundle in the single-sovereign workflow.
        (bundle / "scripts/verify-bundle.py").write_text(
            "import hashlib,json,pathlib,sys\n"
            "root=pathlib.Path(sys.argv[1])\n"
            "m=json.loads((root/'bundle-manifest.json').read_text())\n"
            "for rel,d in m['files'].items():\n"
            " assert 'sha256:'+hashlib.sha256((root/rel).read_bytes()).hexdigest()==d, rel\n"
            "print('bundle_verified',len(m['files']))\n")
        (bundle / "scripts/rout-secrets.py").write_text(
            "import os,pathlib\n"
            "for k in ('ROUT_SECRETS_APP_RUNTIME','ROUT_SECRETS_ADMIN_RUNTIME'):\n"
            " p=pathlib.Path(os.environ[k]); p.parent.mkdir(parents=True,exist_ok=True)\n"
            " p.write_text('PUBLIC_ORIGIN=https://rout.be\\n'); p.chmod(0o600)\n"
            "print('rout-secrets stub ok')\n")
        files = {}
        for p in sorted(bundle.rglob("*")):
            if p.is_file():
                files[str(p.relative_to(bundle))] = \
                    "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()
        (bundle / "bundle-manifest.json").write_text(
            json.dumps({"schema": 1, "files": files}, indent=2) + "\n")
        (src / "Dockerfile").write_text("FROM scratch\n")
        env_git = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
                   "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        sh(["git", "init", "-b", "main", str(src)], env=env_git)
        sh(["git", "-C", str(src), "add", "-A"], env=env_git)
        sh(["git", "-C", str(src), "commit", "-m", "main"], env=env_git)
        main_sha = sh(["git", "-C", str(src), "rev-parse", "HEAD"]).stdout.strip()
        sh(["git", "-C", str(src), "checkout", "-b", "side"], env=env_git)
        (src / "side.txt").write_text("x")
        sh(["git", "-C", str(src), "add", "-A"], env=env_git)
        sh(["git", "-C", str(src), "commit", "-m", "side"], env=env_git)
        side_sha = sh(["git", "-C", str(src), "rev-parse", "HEAD"]).stdout.strip()
        sh(["git", "-C", str(src), "checkout", "main"], env=env_git)
        bare = tmp / "bare.git"
        sh(["git", "clone", "--bare", str(src), str(bare)], env=env_git)

        # --- HTTP fixture
        www = tmp / "www"
        www.mkdir()
        rout_sops = b'{"data": "ENC[AES256_GCM,data:rout]", "sops": {"age": []}}'
        admin_sops = b'{"data": "ENC[AES256_GCM,data:admin]", "sops": {"age": []}}'
        (www / "rout.env.sops").write_bytes(rout_sops)
        (www / "rout-admin.env.sops").write_bytes(admin_sops)
        requests_seen = []

        class Handler(http.server.SimpleHTTPRequestHandler):
            def do_GET(self):
                requests_seen.append((self.path, self.headers.get("Cache-Control")))
                # Strip cache-buster query before file lookup.
                self.path = self.path.split("?")[0]
                super().do_GET()

            def log_message(self, *a):
                pass

        handler = lambda *a, **k: Handler(*a, directory=str(www), **k)
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{httpd.server_address[1]}"

        def desired(gen, commit, rout_hash=None, enabled=True):
            d = {"schema": 1, "generation": gen, "enabled": enabled,
                 "commit": commit, "acme_email": "hallo@rout.be",
                 "secrets": {"rout": {"url": f"{base}/rout.env.sops",
                                      "sha256": rout_hash or hashlib.sha256(rout_sops).hexdigest()},
                             "rout_admin": {"url": f"{base}/rout-admin.env.sops",
                                            "sha256": hashlib.sha256(admin_sops).hexdigest()}}
                 if enabled else None}
            (www / "desired-state.json").write_text(json.dumps(d))
            return d

        # --- docker/systemctl stubs (boundary only)
        stubbin = tmp / "bin"
        stubbin.mkdir()
        calls = tmp / "calls.log"
        (stubbin / "docker").write_text(
            "#!/bin/sh\n"
            f"echo \"docker $*\" >> {calls}\n"
            f"echo \"docker-env HOME=$HOME DOCKER_CONFIG=$DOCKER_CONFIG\" >> {calls}\n"
            "if [ \"$1\" = image ]; then echo sha256:deadbeef; fi\n"
            "if [ \"$1\" = buildx ]; then echo 'github.com/docker/buildx v0.0.0-test'; fi\n")
        (stubbin / "systemctl").write_text(
            f"#!/bin/sh\necho \"systemctl $*\" >> {calls}\n")
        for f in stubbin.iterdir():
            f.chmod(0o755)

        root = tmp / "root"
        (root / "etc/rout/secrets").mkdir(parents=True)
        (root / "etc/rout/secrets/age.key").write_text("AGE-SECRET-KEY-test")
        (root / "etc/systemd/system").mkdir(parents=True)
        # rout-secrets.py would try real SOPS decrypt; stub bundle script is
        # NOT used: activate() runs it, so give the fixture bundle a no-op
        # only if real one cannot run without sops binary. We instead point
        # SOPS at a stub via env if the script honours it; otherwise skip
        # activation proof here (covered by ci/test-secrets.sh).
        env = {**os.environ,
               "ROUT_PULL_ROOT": str(root),
               "ROUT_PULL_DESIRED_URL": f"{base}/desired-state.json",
               "ROUT_PULL_REPO_URL": str(bare),
               "ROUT_PULL_DOCKER": str(stubbin / "docker"),
               "ROUT_PULL_SYSTEMCTL": str(stubbin / "systemctl"),
               "ROUT_PULL_ALLOW_LOCAL_ASSETS": "1",
               "ROUT_PULL_SKIP_NFT": "1",
               "ROUT_PULL_SKIP_VERIFY": "1",
               "ROUT_PULL_CONSOLE": str(tmp / "console.log")}

        def pull(expect=0):
            r = subprocess.run([sys.executable, str(PULL)], env=env,
                               text=True, capture_output=True)
            assert r.returncode == expect, f"rc={r.returncode} want {expect}\n{r.stdout}\n{r.stderr}"
            return r

        # disabled generation: no deploy
        desired(0, main_sha, enabled=False)
        pull(0)
        assert not (root / "opt/rout/single-sovereign").exists()

        # tampered secret hash refused before install
        desired(1, main_sha, rout_hash="0" * 64)
        pull(1)
        assert not (root / "etc/rout/secrets/rout.env.sops").exists()

        # unmerged side commit refused (ancestor check), but secrets are
        # downloaded+installed BEFORE the repo phase so the presign
        # window never burns on clone/fetch.
        desired(1, side_sha)
        pull(1)
        assert not (root / "var/lib/rout-pull/applied.json").exists()
        assert (root / "etc/rout/secrets/rout.env.sops").exists(), \
            "secrets must install before ensure_repo"

        # happy path: secrets installed 0600, bundle+env+units, applied state
        desired(1, main_sha)
        pull(0)
        for name in ("rout.env.sops", "rout-admin.env.sops"):
            p = root / "etc/rout/secrets" / name
            assert p.exists() and oct(p.stat().st_mode)[-3:] == "600", name
        assert (root / "opt/rout/single-sovereign/compose.yml").exists()
        assert (root / "opt/rout/pull/rout-pull.py").exists()
        env_text = (root / "etc/rout/single-sovereign.env").read_text()
        assert f"rout-single:rout-{main_sha[:12]}" in env_text
        assert "ACME_EMAIL=hallo@rout.be" in env_text
        applied = json.loads((root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 1 and applied["commit"] == main_sha
        assert (root / "etc/systemd/system/rout-alert@.service").exists(), \
            "OnFailure alert unit must be installed with the bundle"
        console = (tmp / "console.log").read_text()
        for phase in ("start", "desired_fetch", "desired_validated",
                      "secrets_ok", "repo_ok", "build_ok", "bundle_ok",
                      "activate_ok", "applied"):
            assert f"phase={phase}" in console, phase
        assert "vm_epoch=" in console and "generation=1" in console
        assert "http_status=200" in console
        assert any("_rout_pull=" in path and cc == "no-cache"
                   for path, cc in requests_seen
                   if "desired-state" in path), requests_seen
        log = calls.read_text()
        assert "docker build" in log and "VITE_APP_MODE=public" in log
        assert "VITE_APP_MODE=admin" in log
        assert "docker buildx version" in log
        # Build env must point HOME/DOCKER_CONFIG under the agent state
        # dir: ProtectHome=yes makes HOME=/root inaccessible and
        # buildx exits 1 instantly without writable builder state.
        state = root / "var/lib/rout-pull"
        assert f"docker-env HOME={state}/home DOCKER_CONFIG={state}/docker" in log, log
        assert (state / "home").is_dir() and (state / "docker").is_dir()
        assert "systemctl restart rout-single.service" in log
        # Bundle ruleset persisted as /etc/nftables.conf for boot load,
        # even with SKIP_NFT: the Debian default there (flush + forward
        # drop) is what blackholed gen4 container egress.
        nft_conf = root / "etc/nftables.conf"
        assert nft_conf.read_text() == "table inet rout_single {}\n", nft_conf

        # second run same desired: no-op, no rebuild
        calls.write_text("")
        pull(0)
        assert "docker build" not in calls.read_text()

        # origin/main must move on fetch (explicit refspec): advance the
        # bare main, then a generation pinning the new commit applies.
        (src / "advance.txt").write_text("y")
        sh(["git", "-C", str(src), "add", "-A"], env=env_git)
        sh(["git", "-C", str(src), "commit", "-m", "advance"], env=env_git)
        new_sha = sh(["git", "-C", str(src), "rev-parse", "HEAD"]).stdout.strip()
        sh(["git", "-C", str(src), "push", str(bare), "main"], env=env_git)
        desired(2, new_sha)
        pull(0)
        applied = json.loads((root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 2 and applied["commit"] == new_sha

        # generation rollback refused
        desired(0, main_sha)
        pull(1)
        # same generation, different content refused
        d = desired(2, new_sha)
        d["acme_email"] = "ander@rout.be"
        (www / "desired-state.json").write_text(json.dumps(d))
        pull(1)

        # secret URL policy: public release asset / unsigned / long expiry refused
        import importlib.util
        spec = importlib.util.spec_from_file_location("rout_pull", PULL)
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        for bad in (
            "https://github.com/Routbe/rout/releases/download/v1/rout.env.sops",
            "https://s3.pub2.infomaniak.cloud/bucket/rout.env.sops",
            "https://s3.pub2.infomaniak.cloud/b/k?X-Amz-Signature=x&X-Amz-Expires=86400",
            "https://s3.pub2.infomaniak.cloud/b/k?X-Amz-Signature=x&X-Amz-Expires=3601",
            "http://s3.pub2.infomaniak.cloud/b/k?X-Amz-Signature=x&X-Amz-Expires=60",
        ):
            try:
                mod.validate_secret_url(bad); raise AssertionError(bad)
            except ValueError:
                pass
        mod.validate_secret_url(
            "https://s3.pub2.infomaniak.cloud/b/k?X-Amz-Signature=x&X-Amz-Expires=3600")
        # TempURL strict window 0 < expiry-vm_epoch <= 3600, expired class
        now = 1_800_000_000
        for delta, want in ((-1, mod.ExpiredSecretUrlError),
                            (0, mod.ExpiredSecretUrlError),
                            (3601, ValueError)):
            try:
                mod.validate_secret_url(
                    "https://s3.pub2.infomaniak.cloud/b/k?temp_url_sig=x"
                    f"&temp_url_expires={now + delta}", now=now)
                raise AssertionError(delta)
            except want:
                pass
        for delta in (1, 3600):
            mod.validate_secret_url(
                "https://s3.pub2.infomaniak.cloud/b/k?temp_url_sig=x"
                f"&temp_url_expires={now + delta}", now=now)
        # Redaction: signatures/tokens/query strings never survive
        dirty = ("GET https://s3.pub2.infomaniak.cloud/b/k?temp_url_sig=SIGSECRET"
                 "&temp_url_expires=1 token=TOKSECRET X-Amz-Signature=SIG2")
        clean = mod.redact(dirty)
        for secret in ("SIGSECRET", "TOKSECRET", "SIG2"):
            assert secret not in clean, clean
        assert "s3.pub2.infomaniak.cloud/b/k" in clean
        # Container-log redaction: DB URL userinfo + Bearer never survive
        dirty2 = ("connect postgres://rout:PASSWORDSECRET@db.example/rout "
                  "Authorization: Bearer BEARERSECRET")
        clean2 = mod.redact(dirty2)
        for secret in ("PASSWORDSECRET", "BEARERSECRET"):
            assert secret not in clean2, clean2
        assert "db.example/rout" in clean2
        # VM compose 2.26 rejects env_file raw format (gen7 exit 15);
        # $ escaping lives in rout-secrets.py instead. Guard both.
        compose = (BUNDLE / "compose.yml").read_text()
        assert "\n        format: raw" not in compose, compose
        secrets_py = (BUNDLE / "scripts/rout-secrets.py").read_text()
        assert "def render_runtime" in secrets_py, secrets_py
        pull_py = (BUNDLE / "scripts/rout-pull.py").read_text()
        assert "db-probe" in pull_py and "env-shape" in pull_py, pull_py
        assert "verify_full" in pull_py and "verify-selfhost" in pull_py, pull_py
        assert "verify-diag" in pull_py, pull_py
        caddyfile = (BUNDLE / "Caddyfile").read_text()
        assert "tls { curves" not in caddyfile, caddyfile
        assert "NoRedirect" in pull_py, pull_py
        secrets_unit = (BUNDLE / "systemd/rout-secrets.service").read_text()
        assert "RuntimeDirectory=rout-app rout-admin" in secrets_unit, secrets_unit
        assert "render_runtime(app_values)" in secrets_py, secrets_py
        # Container egress must include external Neon 5432 (gen9:
        # database_verification_failed, egress was 53/80/443 only).
        nft = (BUNDLE / "nftables-single.nft").read_text()
        assert 'iifname "br-*" tcp dport {53,80,443,5432} accept' in nft, nft
        # run() failure emits a redacted stderr tail to the console
        mod.CONSOLE = str(tmp / "console-stderr.log")
        try:
            mod.run([sys.executable, "-c",
                     "import sys; print('boom https://s3.pub2.infomaniak.cloud/b/k"
                     "?temp_url_sig=SIGSECRET', file=sys.stderr); sys.exit(1)"])
            raise AssertionError("failing run did not raise")
        except subprocess.CalledProcessError:
            pass
        tail = (tmp / "console-stderr.log").read_text()
        assert "stderr: boom" in tail, tail
        assert "SIGSECRET" not in tail, tail
        # Subprocess timeout is enforced
        try:
            mod.run(["sleep", "5"], timeout=0.2)
            raise AssertionError("timeout not enforced")
        except subprocess.TimeoutExpired:
            pass
        # IPv4 fallback: first attempt URLError, retry succeeds
        import urllib.error as _ue
        calls_n = {"n": 0}
        real_urlopen = mod.urllib.request.urlopen

        def flaky(req, timeout=None):
            calls_n["n"] += 1
            if calls_n["n"] == 1:
                raise _ue.URLError("ipv6 route broken")
            return real_urlopen(req, timeout=timeout)
        mod.urllib.request.urlopen = flaky
        try:
            data = mod.fetch(f"{base}/rout.env.sops", phase="secrets_download",
                             ipv4_fallback=True)
        finally:
            mod.urllib.request.urlopen = real_urlopen
        assert data == rout_sops and calls_n["n"] == 2
        print("test-pull OK: disabled, tamper, secrets-before-repo, non-ancestor, "
              "apply, alert-unit, console markers, cache-buster, noop, "
              "origin-main-advance, rollback, secret-url 3600/expired, "
              "redaction, stderr-tail, docker-env, subprocess-timeout, ipv4-fallback, nft-conf-persist")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
