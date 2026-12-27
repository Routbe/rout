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
        shutil.copyfile(BUNDLE / "scripts/rout-prune.py",
                        bundle / "scripts/rout-prune.py")
        # activate() triggers the custody export only when the bundle
        # carries its script (stale-unit guard), like the prod bundle.
        shutil.copyfile(BUNDLE / "scripts/rout-custody-export.py",
                        bundle / "scripts/rout-custody-export.py")
        (bundle / "scripts/rout-storage-check.py").write_text(
            "import pathlib,sys\n"
            "# --pair-test-overlay-patch boundary stub: real age decrypt\n"
            "# + SigV4 PUT/GET/DELETE proof lives in\n"
            "# ci/test-storage-check.py; here only the pull agent's\n"
            "# install/refuse wiring is under test.\n"
            "if sys.argv[1:2] == ['--pair-test-overlay-patch']:\n"
            " data = pathlib.Path(sys.argv[2]).read_bytes()\n"
            " bad = b'BADPAIR' in data\n"
            " print('ROUT_STORAGE_CHECK pair=patch verdict=' +\n"
            "       ('FAIL failures=3' if bad else 'PASS failures=0'))\n"
            " sys.exit(1 if bad else 0)\n"
            "print('rout-storage-check stub ok')\n")
        for unit in ("rout-pull.service", "rout-pull.timer", "rout-alert@.service",
                     "rout-prune.service", "rout-prune.timer",
                     "rout-custody-export.service",
                     "rout-custody-export.timer",
                     "rout-storage-check.service",
                     "rout-storage-check.timer"):
            shutil.copyfile(BUNDLE / "systemd" / unit, bundle / "systemd" / unit)
        # Cron schedule: all 16 generated timers + service + heartbeat.
        for unit in sorted((BUNDLE / "systemd").glob("rout-cron*")):
            shutil.copyfile(unit, bundle / "systemd" / unit.name)
        shutil.copyfile(BUNDLE / "cron-schedule.json", bundle / "cron-schedule.json")
        for script in ("rout-cron.py", "rout-cron-heartbeat.py"):
            shutil.copyfile(BUNDLE / "scripts" / script, bundle / "scripts" / script)
        (bundle / "docker").mkdir()
        shutil.copyfile(BUNDLE / "docker/daemon.json",
                        bundle / "docker/daemon.json")
        (bundle / "systemd/journald.conf.d").mkdir()
        shutil.copyfile(BUNDLE / "systemd/journald.conf.d/rout.conf",
                        bundle / "systemd/journald.conf.d/rout.conf")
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
            "import os,pathlib,sys\n"
            # --check-overlay boundary stub: real decrypt/allowlist "
            # proof lives in ci/test-secrets.sh; here only the pull "
            # agent's install/refuse wiring is under test.
            "if sys.argv[1:2] in (['--check-overlay'],\n"
            "                     ['--check-overlay-patch'],\n"
            "                     ['--check-overlay-internal'],\n"
            "                     ['--check-overlay-audit']):\n"
            " data = pathlib.Path(sys.argv[2]).read_bytes()\n"
            " print('rout-secrets check stub', sys.argv[1])\n"
            " sys.exit(1 if b'BADCHECK' in data else 0)\n"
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
        (src / "Dockerfile").write_text("FROM scratch AS runtime\nFROM scratch AS unbound\n")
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
            "if [ \"$1\" = buildx ]; then echo 'github.com/docker/buildx v0.0.0-test'; fi\n"
            "if [ \"$1\" = inspect ]; then echo 'running healthy'; fi\n"
            "if [ \"$1\" = ps ]; then printf '%s\\n' rout-single-rout-1 rout-single-rout-admin-1 rout-single-caddy-1 rout-single-unbound-1; fi\n")
        (stubbin / "systemctl").write_text(
            f"#!/bin/sh\necho \"systemctl $*\" >> {calls}\n"
            # Custody-export failure injection: activate() must log
            # it and continue, never fail the generation.
            "if [ \"$CUSTODY_STUB_FAIL\" = 1 ] && "
            "[ \"$1 $2\" = \"start rout-custody-export.service\" ]; then\n"
            " echo 'custody stub boom' >&2; exit 1; fi\n"
            "if [ \"$STORAGE_STUB_FAIL\" = 1 ] && "
            "[ \"$1 $2\" = \"start rout-storage-check.service\" ]; then\n"
            " echo 'storage stub boom' >&2; exit 1; fi\n")
        (stubbin / "dockerd").write_text(
            f"#!/bin/sh\necho \"dockerd $*\" >> {calls}\n")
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
               "ROUT_PULL_DOCKERD": str(stubbin / "dockerd"),
               "ROUT_PULL_SYSTEMCTL": str(stubbin / "systemctl"),
               "ROUT_PULL_ALLOW_LOCAL_ASSETS": "1",
               # Deterministic on any runner disk size; the 15/8GiB
               # defaults are asserted at unit level below and the
               # disk cases override these explicitly.
               "ROUT_PULL_DISK_PRUNE_GIB": "0.001",
               "ROUT_PULL_DISK_ABORT_GIB": "0.0005",
               "ROUT_PULL_SKIP_NFT": "1",
               "ROUT_PULL_SKIP_VERIFY": "1",
               "ROUT_PULL_CONSOLE": str(tmp / "console.log")}

        def pull(expect=0, extra_env=None):
            r = subprocess.run([sys.executable, str(PULL)],
                               env={**env, **(extra_env or {})},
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
        # Legacy (no instance-id): env is exactly the image lines, no instance/role/caddy keys leak in.
        assert env_text == (f"ROUT_IMAGE=rout-single:rout-{main_sha[:12]}\n"
                            f"ROUT_ADMIN_IMAGE=rout-single:rout-admin-{main_sha[:12]}\n"
                            f"ROUT_UNBOUND_IMAGE=rout-single:unbound-{main_sha[:12]}\n"
                            "ACME_EMAIL=hallo@rout.be\n"), env_text
        # Bundle-managed daemon.json (BuildKit GC + log caps) and
        # journald cap installed; prune units installed with bundle.
        daemon = json.loads((root / "etc/docker/daemon.json").read_text())
        assert daemon["builder"]["gc"]["defaultKeepStorage"] == "15GB", daemon
        assert daemon["log-opts"] == {"max-size": "10m", "max-file": "3"}, daemon
        assert daemon["icc"] is False and daemon["live-restore"] is True, daemon
        # DNAT loopback publish (compose ROUT_TRUSTED_PEERS gateway
        # rule) requires userland-proxy off in the BUNDLE daemon.json,
        # not only in cloud-init: first apply installs the bundle file
        # over the bootstrap one and must not drop the key.
        assert daemon["userland-proxy"] is False, daemon
        journald = (root / "etc/systemd/journald.conf.d/rout.conf").read_text()
        assert "SystemMaxUse=1G" in journald, journald
        assert (root / "etc/systemd/system/rout-prune.timer").exists()
        assert (root / "etc/systemd/system/rout-prune.service").exists()
        assert (root / "etc/systemd/system/rout-custody-export.timer").exists()
        assert (root / "etc/systemd/system/rout-custody-export.service").exists()
        assert (root / "etc/systemd/system/rout-storage-check.service").exists()
        assert (root / "etc/systemd/system/rout-storage-check.timer").exists()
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
        assert "--target unbound" in log
        assert "docker buildx version" in log
        # Build env must point HOME/DOCKER_CONFIG under the agent state
        # dir: ProtectHome=yes makes HOME=/root inaccessible and
        # buildx exits 1 instantly without writable builder state.
        state = root / "var/lib/rout-pull"
        assert f"docker-env HOME={state}/home DOCKER_CONFIG={state}/docker" in log, log
        assert (state / "home").is_dir() and (state / "docker").is_dir()
        assert "systemctl restart rout-single.service" in log
        assert "dockerd --validate" in log, log
        assert "systemctl restart docker" in log, log
        assert "systemctl restart systemd-journald" in log, log
        assert "systemctl enable rout-prune.timer" in log, log
        assert "systemctl enable rout-custody-export.timer" in log, log
        assert "systemctl start rout-custody-export.timer" in log, log
        assert "systemctl enable rout-storage-check.timer" in log, log
        assert "systemctl start rout-storage-check.timer" in log, log
        # Timer alone never fires on deploy (gen37: OnBootSec already
        # past, weekly not missed): activate() starts the service
        # itself exactly once for the generation, after the restart.
        assert log.count("systemctl start rout-custody-export.service") == 1, log
        assert log.index("systemctl restart rout-single.service") < \
            log.index("systemctl start rout-custody-export.service"), log
        custody_state = json.loads(
            (root / "var/lib/rout-pull/custody-export.json").read_text())
        assert custody_state["generation"] == 1, custody_state
        # Storage proof likewise: started once by activate(), after
        # the restart, marker recorded for the generation.
        assert log.count("systemctl start rout-storage-check.service") == 1, log
        assert log.index("systemctl restart rout-single.service") < \
            log.index("systemctl start rout-storage-check.service"), log
        storage_state = json.loads(
            (root / "var/lib/rout-pull/storage-check.json").read_text())
        assert storage_state["generation"] == 1, storage_state
        # Legacy node is active: all 16 cron timers + heartbeat enabled
        # and started, baseline written, no standby marker.
        cron_timers = sorted(p.name for p in
                             (root / "etc/systemd/system").glob("rout-cron-*.timer")
                             if p.name != "rout-cron-heartbeat.timer")
        assert len(cron_timers) == 16, cron_timers
        assert "rout-cron-deliver-webhooks.timer" in log, log
        assert "rout-cron-audit-checkpoint.timer" in log, log
        assert "rout-cron-heartbeat.timer" in log, log
        assert (root / "var/lib/rout-cron/enabled-at").exists()
        assert not (root / "etc/rout/cron-standby").exists()
        # Bundle ruleset persisted as /etc/nftables.conf for boot load,
        # even with SKIP_NFT: the Debian default there (flush + forward
        # drop) is what blackholed gen4 container egress.
        nft_conf = root / "etc/nftables.conf"
        assert nft_conf.read_text() == "table inet rout_single {}\n", nft_conf

        # second run same desired: no-op, no rebuild, and no second
        # custody export for the same generation
        calls.write_text("")
        pull(0)
        assert "docker build" not in calls.read_text()
        assert "rout-custody-export.service" not in calls.read_text()
        assert "rout-storage-check.service" not in calls.read_text()

        # origin/main must move on fetch (explicit refspec): advance the
        # bare main, then a generation pinning the new commit applies.
        (src / "advance.txt").write_text("y")
        sh(["git", "-C", str(src), "add", "-A"], env=env_git)
        sh(["git", "-C", str(src), "commit", "-m", "advance"], env=env_git)
        new_sha = sh(["git", "-C", str(src), "rev-parse", "HEAD"]).stdout.strip()
        sh(["git", "-C", str(src), "push", str(bare), "main"], env=env_git)
        desired(2, new_sha)
        calls.write_text("")
        # Custody start fails this generation: log-only, the apply
        # still lands and records generation 2.
        r = pull(0, {"CUSTODY_STUB_FAIL": "1", "STORAGE_STUB_FAIL": "1"})
        assert "custody-export: start failed rc=1 generation=2" in \
            r.stdout, r.stdout
        assert "log only, activate continues" in r.stdout, r.stdout
        assert calls.read_text().count(
            "systemctl start rout-custody-export.service") == 1
        # Storage-check start failure is log-only too, marker unmoved.
        assert "storage-check: start failed rc=1 generation=2" in \
            r.stdout, r.stdout
        assert calls.read_text().count(
            "systemctl start rout-storage-check.service") == 1
        storage_state = json.loads(
            (root / "var/lib/rout-pull/storage-check.json").read_text())
        assert storage_state["generation"] == 1, storage_state
        applied = json.loads((root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 2 and applied["commit"] == new_sha
        # Failed start does not advance the once-per-generation
        # marker (a later activate attempt may retry the export).
        custody_state = json.loads(
            (root / "var/lib/rout-pull/custody-export.json").read_text())
        assert custody_state["generation"] == 1, custody_state
        # applied-prev holds generation 1 (N-1 rollback images for the
        # prune keep-set); unchanged daemon.json/journald must not
        # restart docker/journald again.
        prev = json.loads((root / "var/lib/rout-pull/applied-prev.json").read_text())
        assert prev["generation"] == 1 and prev["commit"] == main_sha, prev
        assert prev["images"]["rout"]["tag"] == f"rout-single:rout-{main_sha[:12]}"
        log = calls.read_text()
        assert "systemctl restart docker" not in log, log
        assert "systemctl restart systemd-journald" not in log, log
        # Secrets-url-removal noop (same commit, secrets null) records
        # the generation without evicting N-1 from applied-prev.
        d = desired(3, new_sha)
        d["secrets"] = None
        (www / "desired-state.json").write_text(json.dumps(d))
        calls.write_text("")
        pull(0)
        # Secrets-url-removal noop never activates, so it never
        # triggers a custody export either.
        assert "rout-custody-export.service" not in calls.read_text()
        assert "rout-storage-check.service" not in calls.read_text()
        applied = json.loads((root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 3, applied
        prev = json.loads((root / "var/lib/rout-pull/applied-prev.json").read_text())
        assert prev["generation"] == 1, prev

        # generation rollback refused
        desired(0, main_sha)
        pull(1)
        # same generation, different content refused
        d = desired(3, new_sha)
        d["acme_email"] = "ander@rout.be"
        (www / "desired-state.json").write_text(json.dumps(d))
        pull(1)

        # --- rout-only overlay generations (fase-5 batch 1).
        # The agent executing these already self-updated in the
        # previous generation; a pre-overlay agent refuses the
        # rout_overlay shape in validate_desired (fail closed).
        overlay_good = (b"age-encryption.org/v1\n-> X25519 ci-node\n"
                        b"-> ssh-ed25519 ci-operator\n--- ci-mac\n"
                        b"ci-overlay-ciphertext")
        overlay_single = (b"age-encryption.org/v1\n-> X25519 ci-node\n"
                          b"--- ci-mac\nci-overlay-ciphertext")
        overlay_badcheck = overlay_good + b"BADCHECK"
        (www / "rout-overlay.env.age").write_bytes(overlay_good)
        overlay_path = root / "etc/rout/secrets/rout-overlay.env.age"
        candidate_path = root / "etc/rout/secrets/.rout-overlay.candidate.age"
        bundles_before = {
            name: hashlib.sha256(
                (root / "etc/rout/secrets" / name).read_bytes()).hexdigest()
            for name in ("rout.env.sops", "rout-admin.env.sops")}

        def desired_overlay(gen, commit, data=None, sha=None):
            if data is not None:
                (www / "rout-overlay.env.age").write_bytes(data)
            d = {"schema": 1, "generation": gen, "enabled": True,
                 "commit": commit, "acme_email": "hallo@rout.be",
                 "secrets": {"rout_overlay": {
                     "url": f"{base}/rout-overlay.env.age",
                     "sha256": sha or hashlib.sha256(
                         (www / "rout-overlay.env.age").read_bytes()
                     ).hexdigest()}}}
            (www / "desired-state.json").write_text(json.dumps(d))
            return d

        # Install: dual-recipient header + sha + pre-check, then the
        # overlay lands 0600 and both bundles stay byte-identical.
        desired_overlay(4, new_sha, overlay_good)
        r = pull(0)
        assert "installed rout-overlay.env.age" in r.stdout, r.stdout
        assert overlay_path.read_bytes() == overlay_good
        assert oct(overlay_path.stat().st_mode)[-3:] == "600"
        assert not candidate_path.exists()
        assert bundles_before == {
            name: hashlib.sha256(
                (root / "etc/rout/secrets" / name).read_bytes()).hexdigest()
            for name in ("rout.env.sops", "rout-admin.env.sops")}
        applied = json.loads((root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 4, applied

        # URL-removal generation (secrets null, same commit): noop,
        # installed overlay persists as the source.
        d = desired(5, new_sha); d["secrets"] = None
        (www / "desired-state.json").write_text(json.dumps(d))
        calls.write_text("")
        pull(0)
        assert "docker build" not in calls.read_text()
        assert overlay_path.read_bytes() == overlay_good

        # Single-recipient overlay refused before install; the good
        # overlay and applied generation stay untouched.
        desired_overlay(6, new_sha, overlay_single)
        pull(1)
        assert overlay_path.read_bytes() == overlay_good
        assert not candidate_path.exists()
        applied = json.loads((root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 5, applied

        # Tampered sha refused, same invariant.
        desired_overlay(7, new_sha, overlay_good, sha="0" * 64)
        pull(1)
        assert overlay_path.read_bytes() == overlay_good

        # Pre-install check refusal (allowlist/decrypt in the real
        # decryptor): candidate never replaces the installed overlay.
        desired_overlay(8, new_sha, overlay_badcheck)
        pull(1)
        assert overlay_path.read_bytes() == overlay_good
        assert not candidate_path.exists()
        applied = json.loads((root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 5, applied

        # Rollback generation: rout_overlay null removes only the
        # overlay; bundles untouched, generation applies for real.
        d = desired(9, new_sha); d["secrets"] = {"rout_overlay": None}
        (www / "desired-state.json").write_text(json.dumps(d))
        r = pull(0)
        assert "removed rout-overlay.env.age" in r.stdout, r.stdout
        assert not overlay_path.exists()
        applied = json.loads((root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 9, applied

        # Fresh full bundles evict a stale overlay: new bundles are
        # the source of truth, never silently overridden.
        overlay_path.write_bytes(overlay_good)
        overlay_path.chmod(0o600)
        desired(10, new_sha)
        r = pull(0)
        assert "removed stale rout-overlay.env.age" in r.stdout, r.stdout
        assert not overlay_path.exists()
        applied = json.loads((root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 10, applied
        print("overlay_generations_ok install/noop/single-recipient/"
              "sha/check-refusal/removal/full-bundle-evicts")

        # --- overlay patch generations (Scaleway pair stacked on the
        # overlay): pair-test gate runs before install, a refused
        # patch leaves overlay+patch byte-identical.
        patch_good = (b"age-encryption.org/v1\n-> X25519 ci-node\n"
                      b"-> ssh-ed25519 ci-operator\n--- ci-mac\n"
                      b"ci-patch-ciphertext")
        patch_single = (b"age-encryption.org/v1\n-> X25519 ci-node\n"
                        b"--- ci-mac\nci-patch-ciphertext")
        patch_badpair = patch_good + b"BADPAIR"
        patch_badcheck = patch_good + b"BADCHECK"
        patch_path = root / "etc/rout/secrets/rout-overlay-patch.env.age"
        patch_candidate = (root / "etc/rout/secrets"
                           / ".rout-overlay-patch.candidate.age")

        def desired_patch(gen, commit, data=None, sha=None):
            if data is not None:
                (www / "rout-overlay-patch.env.age").write_bytes(data)
            d = {"schema": 1, "generation": gen, "enabled": True,
                 "commit": commit, "acme_email": "hallo@rout.be",
                 "secrets": {"rout_overlay_patch": {
                     "url": f"{base}/rout-overlay-patch.env.age",
                     "sha256": sha or hashlib.sha256(
                         (www / "rout-overlay-patch.env.age").read_bytes()
                     ).hexdigest()}}}
            (www / "desired-state.json").write_text(json.dumps(d))
            return d

        # Patch without an installed overlay refused before download
        # gates: stacking alone would revert Brevo/SMTP.
        assert not overlay_path.exists()
        desired_patch(11, new_sha, patch_good)
        pull(1)
        assert not patch_path.exists()
        assert not patch_candidate.exists()

        # Overlay back, then patch installs stacked; overlay and both
        # bundles stay byte-identical, patch lands 0600.
        desired_overlay(12, new_sha, overlay_good)
        pull(0)
        desired_patch(13, new_sha, patch_good)
        r = pull(0)
        assert "installed rout-overlay-patch.env.age" in r.stdout, r.stdout
        assert "pair=patch verdict=PASS" in r.stdout, r.stdout
        assert patch_path.read_bytes() == patch_good
        assert oct(patch_path.stat().st_mode)[-3:] == "600"
        assert overlay_path.read_bytes() == overlay_good
        assert not patch_candidate.exists()
        assert bundles_before == {
            name: hashlib.sha256(
                (root / "etc/rout/secrets" / name).read_bytes()).hexdigest()
            for name in ("rout.env.sops", "rout-admin.env.sops")}

        # URL-removal noop: overlay+patch persist as the source.
        d = desired(14, new_sha); d["secrets"] = None
        (www / "desired-state.json").write_text(json.dumps(d))
        pull(0)
        assert patch_path.read_bytes() == patch_good
        assert overlay_path.read_bytes() == overlay_good

        # Single-recipient, pair-test refusal and check refusal all
        # leave the installed patch and applied generation untouched:
        # a bad pair never reaches the live env.
        for gen, data in ((15, patch_single), (16, patch_badpair),
                          (17, patch_badcheck)):
            desired_patch(gen, new_sha, data)
            pull(1)
            assert patch_path.read_bytes() == patch_good
            assert overlay_path.read_bytes() == overlay_good
            assert not patch_candidate.exists()
            applied = json.loads(
                (root / "var/lib/rout-pull/applied.json").read_text())
            assert applied["generation"] == 14, applied

        # Patch rollback: only the patch goes, overlay stays.
        d = desired(18, new_sha)
        d["secrets"] = {"rout_overlay_patch": None}
        (www / "desired-state.json").write_text(json.dumps(d))
        r = pull(0)
        assert "removed rout-overlay-patch.env.age" in r.stdout, r.stdout
        assert not patch_path.exists()
        assert overlay_path.read_bytes() == overlay_good

        # Fresh full overlay evicts a stacked patch; fresh full
        # bundles evict overlay+patch.
        desired_patch(19, new_sha, patch_good)
        pull(0)
        assert patch_path.exists()
        desired_overlay(20, new_sha, overlay_good)
        r = pull(0)
        assert "removed stale rout-overlay-patch.env.age" in r.stdout
        assert not patch_path.exists()
        desired_patch(21, new_sha, patch_good)
        pull(0)
        desired(22, new_sha)
        r = pull(0)
        assert "removed stale rout-overlay.env.age" in r.stdout, r.stdout
        assert "removed stale rout-overlay-patch.env.age" in r.stdout
        assert not overlay_path.exists() and not patch_path.exists()
        applied = json.loads(
            (root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 22, applied
        print("overlay_patch_generations_ok no-overlay-refusal/install/"
              "noop/single-recipient/pair-test-refusal/check-refusal/"
              "removal/full-overlay-evicts/full-bundle-evicts")
        # --- audit overlay generations (#286 Ed25519 signer stacked
        # last): disjoint from overlay/patch, preserved across their
        # install/removal, blocks full-bundle install until removed
        # in its own generation (no silent signing downgrade).
        audit_good = (b"age-encryption.org/v1\n-> X25519 ci-node\n"
                      b"-> ssh-ed25519 ci-operator\n--- ci-mac\n"
                      b"ci-audit-ciphertext")
        audit_single = (b"age-encryption.org/v1\n-> X25519 ci-node\n"
                        b"--- ci-mac\nci-audit-ciphertext")
        audit_badcheck = audit_good + b"BADCHECK"
        audit_path = root / "etc/rout/secrets/rout-overlay-audit.env.age"
        audit_candidate = (root / "etc/rout/secrets"
                           / ".rout-overlay-audit.candidate.age")

        def desired_audit(gen, commit, data=None, sha=None):
            if data is not None:
                (www / "rout-overlay-audit.env.age").write_bytes(data)
            d = {"schema": 1, "generation": gen, "enabled": True,
                 "commit": commit, "acme_email": "hallo@rout.be",
                 "secrets": {"rout_overlay_audit": {
                     "url": f"{base}/rout-overlay-audit.env.age",
                     "sha256": sha or hashlib.sha256(
                         (www / "rout-overlay-audit.env.age").read_bytes()
                     ).hexdigest()}}}
            (www / "desired-state.json").write_text(json.dumps(d))
            return d

        # Install with no overlay/patch present (disjoint stacking):
        # lands 0600, bundles byte-identical.
        assert not overlay_path.exists() and not patch_path.exists()
        desired_audit(23, new_sha, audit_good)
        r = pull(0)
        assert "installed rout-overlay-audit.env.age" in r.stdout, r.stdout
        assert audit_path.read_bytes() == audit_good
        assert oct(audit_path.stat().st_mode)[-3:] == "600"
        assert not audit_candidate.exists()
        assert bundles_before == {
            name: hashlib.sha256(
                (root / "etc/rout/secrets" / name).read_bytes()).hexdigest()
            for name in ("rout.env.sops", "rout-admin.env.sops")}

        # URL-removal noop: audit overlay persists as the source.
        d = desired(24, new_sha); d["secrets"] = None
        (www / "desired-state.json").write_text(json.dumps(d))
        pull(0)
        assert audit_path.read_bytes() == audit_good

        # Single-recipient, tampered sha and check refusal all leave
        # the installed audit overlay and generation untouched.
        desired_audit(25, new_sha, audit_single)
        pull(1)
        assert audit_path.read_bytes() == audit_good
        desired_audit(26, new_sha, audit_good, sha="0" * 64)
        pull(1)
        assert audit_path.read_bytes() == audit_good
        desired_audit(27, new_sha, audit_badcheck)
        pull(1)
        assert audit_path.read_bytes() == audit_good
        assert not audit_candidate.exists()
        applied = json.loads(
            (root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 24, applied

        # Overlay + patch install/removal preserve the audit overlay.
        desired_overlay(28, new_sha, overlay_good)
        pull(0)
        assert audit_path.read_bytes() == audit_good
        desired_patch(29, new_sha, patch_good)
        pull(0)
        assert audit_path.read_bytes() == audit_good
        d = desired(30, new_sha)
        d["secrets"] = {"rout_overlay": None}
        (www / "desired-state.json").write_text(json.dumps(d))
        pull(0)
        assert not overlay_path.exists() and not patch_path.exists()
        assert audit_path.read_bytes() == audit_good

        # Full-bundle install refused while audit overlay installed:
        # bundles and audit overlay stay byte-identical.
        desired(31, new_sha)
        r = pull(1)
        assert audit_path.read_bytes() == audit_good
        assert bundles_before == {
            name: hashlib.sha256(
                (root / "etc/rout/secrets" / name).read_bytes()).hexdigest()
            for name in ("rout.env.sops", "rout-admin.env.sops")}
        applied = json.loads(
            (root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 30, applied

        # Audit rollback: only the audit overlay goes; then full
        # bundles install cleanly again.
        d = desired(32, new_sha)
        d["secrets"] = {"rout_overlay_audit": None}
        (www / "desired-state.json").write_text(json.dumps(d))
        r = pull(0)
        assert "removed rout-overlay-audit.env.age" in r.stdout, r.stdout
        assert not audit_path.exists()
        desired(33, new_sha)
        pull(0)
        applied = json.loads(
            (root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 33, applied
        print("overlay_audit_generations_ok install/noop/single-"
              "recipient/sha/check-refusal/preserved-across-overlay-"
              "patch/full-bundle-blocked/removal")


        # --- internal overlay generations (blind batch stacked
        # after overlay/patch, before audit): disjoint keys,
        # preserved across overlay/patch/audit install/removal,
        # blocks full-bundle install until removed in its own
        # generation (no silent bootstrap/tainted-value restore).
        internal_good = (b"age-encryption.org/v1\n-> X25519 ci-node\n"
                         b"-> ssh-ed25519 ci-operator\n--- ci-mac\n"
                         b"ci-internal-ciphertext")
        internal_single = (b"age-encryption.org/v1\n-> X25519 ci-node\n"
                           b"--- ci-mac\nci-internal-ciphertext")
        internal_badcheck = internal_good + b"BADCHECK"
        internal_path = (root / "etc/rout/secrets"
                         / "rout-overlay-internal.env.age")
        internal_candidate = (root / "etc/rout/secrets"
                              / ".rout-overlay-internal.candidate.age")

        def desired_internal(gen, commit, data=None, sha=None):
            if data is not None:
                (www / "rout-overlay-internal.env.age").write_bytes(data)
            d = {"schema": 1, "generation": gen, "enabled": True,
                 "commit": commit, "acme_email": "hallo@rout.be",
                 "secrets": {"rout_overlay_internal": {
                     "url": f"{base}/rout-overlay-internal.env.age",
                     "sha256": sha or hashlib.sha256(
                         (www / "rout-overlay-internal.env.age")
                         .read_bytes()).hexdigest()}}}
            (www / "desired-state.json").write_text(json.dumps(d))
            return d

        # Install with no overlay/patch/audit present (disjoint
        # stacking): pre-install check gate runs, lands 0600,
        # bundles byte-identical, candidate gone.
        assert not overlay_path.exists() and not patch_path.exists()
        assert not audit_path.exists()
        desired_internal(34, new_sha, internal_good)
        r = pull(0)
        assert ("overlay-internal-check: rout-secrets check stub "
                "--check-overlay-internal") in r.stdout, r.stdout
        assert "installed rout-overlay-internal.env.age" in r.stdout, \
            r.stdout
        assert internal_path.read_bytes() == internal_good
        assert oct(internal_path.stat().st_mode)[-3:] == "600"
        assert not internal_candidate.exists()
        assert bundles_before == {
            name: hashlib.sha256(
                (root / "etc/rout/secrets" / name).read_bytes()).hexdigest()
            for name in ("rout.env.sops", "rout-admin.env.sops")}
        applied = json.loads(
            (root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 34, applied

        # URL-removal noop: internal overlay persists as the source.
        d = desired(35, new_sha); d["secrets"] = None
        (www / "desired-state.json").write_text(json.dumps(d))
        pull(0)
        assert internal_path.read_bytes() == internal_good

        # Single-recipient, tampered sha and check refusal (the
        # candidate never installs without --check-overlay-internal
        # passing) all leave the installed internal overlay and the
        # applied generation untouched.
        desired_internal(36, new_sha, internal_single)
        pull(1)
        assert internal_path.read_bytes() == internal_good
        desired_internal(37, new_sha, internal_good, sha="0" * 64)
        pull(1)
        assert internal_path.read_bytes() == internal_good
        desired_internal(38, new_sha, internal_badcheck)
        pull(1)
        assert internal_path.read_bytes() == internal_good
        assert not internal_candidate.exists()
        applied = json.loads(
            (root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 35, applied

        # Overlay + patch install/removal preserve the internal
        # overlay; audit install/removal preserves it too.
        desired_overlay(39, new_sha, overlay_good)
        pull(0)
        assert internal_path.read_bytes() == internal_good
        desired_patch(40, new_sha, patch_good)
        pull(0)
        assert internal_path.read_bytes() == internal_good
        d = desired(41, new_sha)
        d["secrets"] = {"rout_overlay": None}
        (www / "desired-state.json").write_text(json.dumps(d))
        pull(0)
        assert not overlay_path.exists() and not patch_path.exists()
        assert internal_path.read_bytes() == internal_good
        desired_audit(42, new_sha, audit_good)
        pull(0)
        assert internal_path.read_bytes() == internal_good
        assert audit_path.read_bytes() == audit_good

        # Full-bundle install refused while internal+audit are
        # installed: bundles and both overlays stay byte-identical.
        desired(43, new_sha)
        pull(1)
        assert internal_path.read_bytes() == internal_good
        assert audit_path.read_bytes() == audit_good
        assert bundles_before == {
            name: hashlib.sha256(
                (root / "etc/rout/secrets" / name).read_bytes()).hexdigest()
            for name in ("rout.env.sops", "rout-admin.env.sops")}
        applied = json.loads(
            (root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 42, applied

        # Audit rollback preserves internal; full bundles still
        # refused on internal alone.
        d = desired(44, new_sha)
        d["secrets"] = {"rout_overlay_audit": None}
        (www / "desired-state.json").write_text(json.dumps(d))
        pull(0)
        assert not audit_path.exists()
        assert internal_path.read_bytes() == internal_good
        desired(45, new_sha)
        pull(1)
        assert internal_path.read_bytes() == internal_good
        applied = json.loads(
            (root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 44, applied

        # Internal rollback: only the internal overlay goes; then
        # full bundles install cleanly again.
        d = desired(46, new_sha)
        d["secrets"] = {"rout_overlay_internal": None}
        (www / "desired-state.json").write_text(json.dumps(d))
        r = pull(0)
        assert "removed rout-overlay-internal.env.age" in r.stdout, \
            r.stdout
        assert not internal_path.exists()
        desired(47, new_sha)
        pull(0)
        applied = json.loads(
            (root / "var/lib/rout-pull/applied.json").read_text())
        assert applied["generation"] == 47, applied
        print("overlay_internal_generations_ok install/noop/single-"
              "recipient/sha/check-refusal/preserved-across-overlay-"
              "patch-audit/full-bundle-blocked/removal")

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
        # Gen8: caddy must not depends_on service_healthy (one sick
        # app kept the whole edge in `created`); agent health-gates.
        assert "condition: service_healthy" not in compose, compose
        pull_src_early = PULL.read_text()
        assert "def health_gate" in pull_src_early and "def rollback_to_prev" in pull_src_early
        assert "circuit_open" in pull_src_early and "snapshot_healthy" in pull_src_early
        # Standby/internal wiring: compose must consume the agent-
        # rendered CADDYFILE/ROUT_STANDBY, with legacy defaults that
        # reproduce the pre-blue/green node (ACME Caddyfile, cron on).
        # A hardcoded ./Caddyfile volume would run ACME on the standby
        # beside live v8; a missing ROUT_STANDBY render leaves cron on.
        assert "- ${CADDYFILE:-./Caddyfile}:/etc/caddy/Caddyfile:ro" in compose, compose
        assert "- ./Caddyfile:/etc/caddy/Caddyfile:ro" not in compose, compose
        assert 'ROUT_STANDBY: "${ROUT_STANDBY:-false}"' in compose, compose
        internal = (BUNDLE / "Caddyfile.internal").read_text()
        assert internal.count("tls internal") == 4, internal  # www, rout, admin, u/r edge
        assert "email" not in internal and "acme" not in internal.lower().replace(
            "no acme account, no public issuance", ""), internal
        secrets_py = (BUNDLE / "scripts/rout-secrets.py").read_text()
        assert "def render_runtime" in secrets_py, secrets_py
        pull_py = (BUNDLE / "scripts/rout-pull.py").read_text()
        assert "db-probe" in pull_py and "env-shape" in pull_py, pull_py
        assert "verify_full" in pull_py and "verify-selfhost" in pull_py, pull_py
        assert "verify-diag" in pull_py, pull_py
        # Gen31/32 diag-cron proof channel removed for clean gen33:
        # the old agent proves the apply, no diag code ships onwards.
        assert "diag_cron" not in pull_py and "diag-cron" not in pull_py, pull_py
        # Gen32 diag proof: timers enabled/active, every job failed
        # after ~124s (health-wait), no heartbeat ever. The loopback
        # publish is DNAT to the rout-egress bridge container, so the
        # cgroup BPF IP filter sees the bridge destination/source,
        # not localhost: the pinned bridge subnet must be allowed.
        cron_unit = (BUNDLE / "systemd/rout-cron@.service").read_text()
        assert "IPAddressDeny=any" in cron_unit, cron_unit
        assert "IPAddressAllow=localhost 172.31.240.0/24" in cron_unit, cron_unit
        assert cron_unit.count("IPAddressAllow=") == 1, cron_unit
        runner_py = (BUNDLE / "scripts/rout-cron.py").read_text()
        assert 'REASON = "health_timeout"' in runner_py, runner_py
        assert "ensure_runtime_dir" in secrets_py, secrets_py
        caddyfile = (BUNDLE / "Caddyfile").read_text()
        assert "tls { curves" not in caddyfile, caddyfile
        assert "NoRedirect" in pull_py, pull_py
        secrets_unit = (BUNDLE / "systemd/rout-secrets.service").read_text()
        assert "RuntimeDirectory=rout-app rout-admin" in secrets_unit, secrets_unit
        assert "render_runtime(app_values)" in secrets_py, secrets_py
        # Container egress must include external Neon 5432 (gen9:
        # database_verification_failed, egress was 53/80/443 only).
        nft = (BUNDLE / "nftables-single.nft").read_text()
        assert 'iifname "br-*" tcp dport {80,443,5432} accept' in nft, nft
        assert 'iifname "br-*" udp dport {443} accept' in nft, nft
        assert 'br-*" tcp dport {53' not in nft and 'br-*" udp dport {53' not in nft, nft
        assert '5053' not in nft, nft
        # Rollback compat: a pinned Dockerfile without an unbound
        # stage builds only rout/rout-admin (previous-bundle agent
        # executing a rollback generation), and install_bundle
        # renders no ROUT_UNBOUND_IMAGE line for absent tags.
        pull_src = (BUNDLE / "scripts/rout-pull.py").read_text()
        assert '"unbound" in stages' in pull_src, pull_src
        assert '"unbound" in tags' in pull_src, pull_src
        unit = (BUNDLE / "systemd/rout-single.service").read_text()
        assert "--remove-orphans unbound rout rout-admin caddy" in unit, unit
        assert "--wait" not in [l for l in unit.splitlines() if l.startswith("ExecStart=")][0], unit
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
        # --- blue/green instance pin + disk (PR-A)
        # Unit: default thresholds are the design values.
        assert mod.DISK_PRUNE_BYTES == 15 * 1024**3, mod.DISK_PRUNE_BYTES
        assert mod.DISK_ABORT_BYTES == 8 * 1024**3, mod.DISK_ABORT_BYTES
        # Unit: preflight prunes below 15GiB and proceeds once space
        # is back; still below 8GiB after prune aborts.
        gib = 1024**3
        for frees, want_raise in (((14 * gib, 20 * gib), False),
                                  ((14 * gib, 7 * gib), True),
                                  ((20 * gib,), False)):
            seq = iter(frees)
            pruned = []
            mod.disk_free_bytes = lambda: next(seq)
            mod.prune_docker = lambda keep: pruned.append(keep)
            try:
                mod.disk_preflight("unit")
                assert not want_raise, frees
            except mod.DiskPreflightError:
                assert want_raise, frees
            assert bool(pruned) == (frees[0] < 15 * gib), frees
        # Unit: instance validation is strict both ways.
        base_desired = {"schema": 1, "generation": 1, "enabled": True,
                        "commit": main_sha, "acme_email": "hallo@rout.be",
                        "secrets": None}
        mod.validate_desired(dict(base_desired))  # legacy exact
        for bad in (dict(base_desired, instance="v9", role="standby",
                         caddy_mode="internal"),  # v9 file on legacy VM
                    ):
            try:
                mod.validate_desired(bad); raise AssertionError(bad)
            except ValueError:
                pass
        v9_desired = dict(base_desired, instance="v9", role="standby",
                          caddy_mode="internal")
        mod.validate_desired(v9_desired, "v9")
        try:
            mod.validate_desired(dict(v9_desired, instance="v8"), "v9")
            raise AssertionError("mismatch accepted")
        except mod.InstanceMismatchError:
            pass
        for bad in (dict(v9_desired, role="primary"),
                    dict(v9_desired, caddy_mode="letsencrypt"),
                    dict(base_desired)):  # legacy file on pinned VM
            try:
                mod.validate_desired(bad, "v9"); raise AssertionError(bad)
            except ValueError:
                pass

        # Unit: overlay desired-state shapes are exact; mixed or
        # partial secret shapes fail closed in validate_desired.
        os.environ["ROUT_PULL_ALLOW_LOCAL_ASSETS"] = "1"
        try:
            spec = {"url": f"{base}/rout-overlay.env.age",
                    "sha256": "a" * 64}
            mod.validate_desired(dict(
                base_desired, secrets={"rout_overlay": spec}))
            mod.validate_desired(dict(
                base_desired, secrets={"rout_overlay": None}))
            mod.validate_desired(dict(
                base_desired, secrets={"rout_overlay_patch": spec}))
            mod.validate_desired(dict(
                base_desired, secrets={"rout_overlay_patch": None}))
            mod.validate_desired(dict(
                base_desired, secrets={"rout_overlay_audit": spec}))
            mod.validate_desired(dict(
                base_desired, secrets={"rout_overlay_audit": None}))
            mod.validate_desired(dict(
                base_desired, secrets={"rout_overlay_internal": spec}))
            mod.validate_desired(dict(
                base_desired, secrets={"rout_overlay_internal": None}))
            for bad_secrets in (
                    {"rout_overlay": spec, "rout": spec},
                    {"rout_overlay": spec, "rout_overlay_patch": spec},
                    {"rout_overlay_audit": spec, "rout_overlay": spec},
                    {"rout_overlay_internal": spec,
                     "rout_overlay_audit": spec},
                    {"rout_overlay_internal": {"url": spec["url"]}},
                    {"rout_overlay_audit": {"url": spec["url"]}},
                    {"rout_overlay_patch": {"url": spec["url"]}},
                    {"overlay": spec},
                    {"rout_admin": spec},
                    {"rout_overlay": {"url": spec["url"]}},
                    {"rout_overlay": {"url": spec["url"],
                                      "sha256": "xyz"}},
                    {"rout_overlay": "yes"}):
                try:
                    mod.validate_desired(dict(
                        base_desired, secrets=bad_secrets))
                    raise AssertionError(bad_secrets)
                except ValueError:
                    pass
        finally:
            del os.environ["ROUT_PULL_ALLOW_LOCAL_ASSETS"]

        # Subprocess: pinned v9 VM reads only desired-state-v9.json,
        # renders role/caddy_mode into the env file.
        root2 = tmp / "root2"
        (root2 / "etc/rout/secrets").mkdir(parents=True)
        (root2 / "etc/rout/secrets/age.key").write_text("AGE-SECRET-KEY-test")
        (root2 / "etc/rout/instance-id").write_text("v9\n")
        (root2 / "etc/systemd/system").mkdir(parents=True)
        env2 = {k: v for k, v in env.items() if k != "ROUT_PULL_DESIRED_URL"}
        env2.update({"ROUT_PULL_ROOT": str(root2),
                     "ROUT_PULL_DESIRED_BASE_URL": base,
                     "ROUT_PULL_CONSOLE": str(tmp / "console2.log")})

        def desired_v9(gen, commit, instance="v9", role="standby",
                       caddy_mode="internal", secrets=True):
            d = {"schema": 1, "generation": gen, "enabled": True,
                 "commit": commit, "acme_email": "hallo@rout.be",
                 "instance": instance, "role": role,
                 "caddy_mode": caddy_mode,
                 "secrets": {"rout": {"url": f"{base}/rout.env.sops",
                                      "sha256": hashlib.sha256(rout_sops).hexdigest()},
                             "rout_admin": {"url": f"{base}/rout-admin.env.sops",
                                            "sha256": hashlib.sha256(admin_sops).hexdigest()}}
                 if secrets else None}
            (www / "desired-state-v9.json").write_text(json.dumps(d))
            return d

        def pull2(expect=0, extra_env=None):
            r = subprocess.run([sys.executable, str(PULL)],
                               env={**env2, **(extra_env or {})},
                               text=True, capture_output=True)
            assert r.returncode == expect, \
                f"rc={r.returncode} want {expect}\n{r.stdout}\n{r.stderr}"
            return r

        def secret_requests():
            return sum(1 for path, _ in requests_seen if path.endswith(".sops"))

        requests_seen.clear()
        desired_v9(1, main_sha)
        pull2(0)
        paths = [p.split("?")[0] for p, _ in requests_seen]
        assert "/desired-state-v9.json" in paths, paths
        assert "/desired-state.json" not in paths, paths
        env2_text = (root2 / "etc/rout/single-sovereign.env").read_text()
        assert "ROUT_INSTANCE=v9\n" in env2_text, env2_text
        assert "ROUT_INSTANCE_ROLE=standby\n" in env2_text, env2_text
        assert "ROUT_STANDBY=true\n" in env2_text, env2_text
        assert "CADDYFILE=./Caddyfile.internal\n" in env2_text, env2_text
        applied2 = json.loads((root2 / "var/lib/rout-pull/applied.json").read_text())
        assert applied2["instance"] == "v9" and applied2["role"] == "standby"
        # Standby: cron timers disabled, marker present (unit-level
        # skip), heartbeat never enabled beside live.
        assert (root2 / "etc/rout/cron-standby").exists()
        log2 = calls.read_text()
        assert "systemctl disable --now rout-cron-" in log2, log2

        # Self-heal: the bootstrap agent that first applies gen2 on
        # v9 predates ROUT_STANDBY rendering, so its env lacks the key
        # and compose defaults cron ON beside live. Simulate that env:
        # same generation/digest must re-apply under the self-updated
        # agent (not noop on applied.json), restoring ROUT_STANDBY.
        env_path = root2 / "etc/rout/single-sovereign.env"
        env_path.write_text(env2_text.replace("ROUT_STANDBY=true\n", ""))
        calls.write_text("")
        pull2(0)
        assert "docker build" in calls.read_text(), calls.read_text()
        assert "ROUT_STANDBY=true\n" in env_path.read_text(), env_path.read_text()
        # And with env correct again, same generation is a true noop.
        calls.write_text("")
        pull2(0)
        assert "docker build" not in calls.read_text(), calls.read_text()

        # Mismatch: desired-state for v8 on the v9 VM fails closed,
        # zero secret downloads, applied state untouched.
        before_secrets = secret_requests()
        desired_v9(2, new_sha, instance="v8")
        pull2(1)
        assert secret_requests() == before_secrets, requests_seen
        assert "phase=instance_mismatch" in (tmp / "console2.log").read_text()
        status2 = json.loads((root2 / "var/lib/rout-pull/status.json").read_text())
        assert status2["result"] == "instance_mismatch", status2
        applied2 = json.loads((root2 / "var/lib/rout-pull/applied.json").read_text())
        assert applied2["generation"] == 1, applied2

        # Role/caddy flip at same commit with secrets null is a real
        # apply (cutover), not swallowed by the noop path.
        desired_v9(2, main_sha, role="active", caddy_mode="acme",
                   secrets=False)
        calls.write_text("")
        pull2(0)
        # Promotion: marker removed, baseline (re)written, timers on.
        assert not (root2 / "etc/rout/cron-standby").exists()
        assert (root2 / "var/lib/rout-cron/enabled-at").exists()
        assert "rout-cron-deliver-webhooks.timer" in calls.read_text(), \
            calls.read_text()
        env2_text = (root2 / "etc/rout/single-sovereign.env").read_text()
        assert "ROUT_INSTANCE_ROLE=active\n" in env2_text, env2_text
        assert "ROUT_STANDBY=false\n" in env2_text, env2_text
        assert "CADDYFILE=./Caddyfile\n" in env2_text, env2_text

        # Disk abort: thresholds above any real free space abort
        # before secret download, status=disk_abort.
        before_secrets = secret_requests()
        desired_v9(3, new_sha, role="active", caddy_mode="acme")
        pull2(1, {"ROUT_PULL_DISK_PRUNE_GIB": "999999",
                  "ROUT_PULL_DISK_ABORT_GIB": "999999"})
        assert secret_requests() == before_secrets, requests_seen
        status2 = json.loads((root2 / "var/lib/rout-pull/status.json").read_text())
        assert status2["result"] == "disk_abort", status2
        assert "phase=disk_abort" in (tmp / "console2.log").read_text()
        # Prune-then-proceed: prune threshold huge, abort tiny; the
        # prune runs (builder prune in stub log) and the apply lands.
        calls.write_text("")
        pull2(0, {"ROUT_PULL_DISK_PRUNE_GIB": "999999",
                  "ROUT_PULL_DISK_ABORT_GIB": "0.0005"})
        assert "docker builder prune -f --keep-storage 15GB" in calls.read_text()
        applied2 = json.loads((root2 / "var/lib/rout-pull/applied.json").read_text())
        assert applied2["generation"] == 3 and applied2["commit"] == new_sha
        prev2 = json.loads((root2 / "var/lib/rout-pull/applied-prev.json").read_text())
        assert prev2["commit"] == main_sha, prev2

        # Deploy lock held: pull no-ops cleanly, no desired fetch.
        import fcntl as _fcntl
        lock_path = root2 / "run/rout-deploy.lock"
        lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR)
        _fcntl.flock(lock_fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
        try:
            requests_seen.clear()
            pull2(0)
            assert requests_seen == [], requests_seen
            assert "phase=deploy_locked" in (tmp / "console2.log").read_text()
        finally:
            os.close(lock_fd)

        # Prune script fixture: keep active+N-1, remove only older
        # rout-single tags, never caddy/postgres/volumes/system.
        prune_root = tmp / "prune-root"
        (prune_root / "var/lib/rout-pull").mkdir(parents=True)
        for name, tag in (("applied.json", "rout-single:rout-aaaaaaaaaaaa"),
                          ("applied-prev.json", "rout-single:rout-bbbbbbbbbbbb")):
            (prune_root / "var/lib/rout-pull" / name).write_text(json.dumps(
                {"images": {"rout": {"tag": tag},
                            "rout-admin": {"tag": tag.replace(":rout-", ":rout-admin-")}}}))
        prune_calls = tmp / "prune-calls.log"
        prune_stub = tmp / "prune-docker"
        prune_stub.write_text(
            "#!/bin/sh\n"
            f"echo \"docker $*\" >> {prune_calls}\n"
            "if [ \"$1\" = images ] && [ \"$2\" = --format ]; then\n"
            " printf '%s\\n' rout-single:rout-aaaaaaaaaaaa"
            " rout-single:rout-admin-aaaaaaaaaaaa"
            " rout-single:rout-bbbbbbbbbbbb rout-single:rout-admin-bbbbbbbbbbbb"
            " rout-single:rout-cccccccccccc rout-single:rout-admin-cccccccccccc"
            " caddy:2.10.2-alpine postgres:17-alpine; fi\n"
            "if [ \"$1\" = images ] && [ \"$2\" = -f ]; then echo dangling123; fi\n")
        prune_stub.chmod(0o755)
        r = subprocess.run([sys.executable, str(BUNDLE / "scripts/rout-prune.py"),
                            "--root", str(prune_root),
                            "--docker", str(prune_stub)],
                           text=True, capture_output=True)
        assert r.returncode == 0, r.stdout + r.stderr
        plog = prune_calls.read_text()
        assert "docker rmi rout-single:rout-cccccccccccc" in plog, plog
        assert "docker rmi rout-single:rout-admin-cccccccccccc" in plog, plog
        assert "rmi rout-single:rout-aaaaaaaaaaaa" not in plog, plog
        assert "rmi rout-single:rout-bbbbbbbbbbbb" not in plog, plog
        assert "caddy" not in plog.split("rmi")[-1] or "rmi caddy" not in plog, plog
        assert "rmi caddy" not in plog and "rmi postgres" not in plog, plog
        assert "volume" not in plog and "system prune" not in plog, plog
        assert "docker builder prune -f --keep-storage 15GB" in plog, plog
        assert "docker rmi dangling123" in plog, plog
        # Locked prune skips instead of racing a deploy.
        lock_fd = os.open(prune_root / "run/rout-deploy.lock",
                          os.O_CREAT | os.O_RDWR)
        _fcntl.flock(lock_fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
        try:
            prune_calls.write_text("")
            r = subprocess.run([sys.executable,
                                str(BUNDLE / "scripts/rout-prune.py"),
                                "--root", str(prune_root),
                                "--docker", str(prune_stub)],
                               text=True, capture_output=True)
            assert r.returncode == 0 and "skipping" in r.stdout, r.stdout
            assert prune_calls.read_text() == ""
        finally:
            os.close(lock_fd)

        # Ram-sampler self-rotation + check-alerts disk thresholds.
        sampler_out = tmp / "ram.jsonl"
        sampler_out.write_text("x" * 200 + "\n")
        r = subprocess.run([sys.executable, str(BUNDLE / "scripts/ram-sampler.py"),
                            "--once", "--output", str(sampler_out),
                            "--max-bytes", "100", "--keep", "2"],
                           text=True, capture_output=True)
        assert r.returncode == 0, r.stdout + r.stderr
        assert (tmp / "ram.jsonl.1").read_text().startswith("xxx")
        assert json.loads(sampler_out.read_text().splitlines()[-1])["ts"]
        for extra, want_rc, want_text in (
                (["--warn-disk-free-gib", "999999",
                  "--crit-disk-free-gib", "0.0001"], 1, "disk_warn"),
                (["--crit-disk-free-gib", "999999"], 1, "disk_crit"),
                (["--min-disk-free-gib", "0.1", "--min-available-mib", "1"],
                 0, "alerts_ok")):
            r = subprocess.run([sys.executable,
                                str(BUNDLE / "scripts/check-alerts.py"),
                                "--sampler", str(sampler_out), *extra],
                               text=True, capture_output=True)
            assert r.returncode == want_rc, (extra, r.stdout, r.stderr)
            assert want_text in r.stdout, (extra, r.stdout)

        # check-alerts bounded tail-read: the sampler JSONL grows to
        # 50MB before rotation; reading it whole OOM-killed the check
        # inside its 64M cgroup. Only the last row may be read, with
        # sampler_missing preserved for missing/empty/invalid last row.
        def run_alerts(path):
            return subprocess.run(
                [sys.executable, str(BUNDLE / "scripts/check-alerts.py"),
                 "--sampler", str(path), "--min-disk-free-gib", "0.1",
                 "--min-available-mib", "700"],
                text=True, capture_output=True)
        good_row = json.dumps(
            {"meminfo_kib": {"MemAvailable": 4_000_000}, "cgroups": {}})
        low_row = json.dumps(
            {"meminfo_kib": {"MemAvailable": 1024}, "cgroups": {}})
        edge = tmp / "alert-edge.jsonl"
        for label, content, want_rc, want_text in (
                ("missing", None, 1, "sampler_missing"),
                ("empty", "", 1, "sampler_missing"),
                ("only-newline", "\n", 1, "sampler_missing"),
                ("invalid-last", good_row + "\nnot-json\n",
                 1, "sampler_missing"),
                ("trailing-blank", good_row + "\n\n",
                 1, "sampler_missing"),
                ("non-object-last", "[1,2]\n", 1, "sampler_missing"),
                ("no-trailing-newline", low_row + "\n" + good_row,
                 0, "alerts_ok"),
                ("crlf", low_row + "\r\n" + good_row + "\r\n",
                 0, "alerts_ok"),
                ("last-row-decides", good_row + "\n" + low_row + "\n",
                 1, "mem_available_1mib"),
                ("garbage-before-last", "garbage\n" * 100 + good_row + "\n",
                 0, "alerts_ok")):
            if content is None:
                edge.unlink(missing_ok=True)
            else:
                edge.write_text(content)
            r = run_alerts(edge)
            assert r.returncode == want_rc, (label, r.stdout, r.stderr)
            assert want_text in r.stdout, (label, r.stdout)
        # Last row larger than the 64KiB first window: expand x4 finds it.
        big_row = json.dumps(
            {"meminfo_kib": {"MemAvailable": 4_000_000}, "cgroups": {},
             "pad": "x" * 200_000})
        edge.write_text(low_row + "\n" + big_row + "\n")
        r = run_alerts(edge)
        assert r.returncode == 0 and "alerts_ok" in r.stdout, r.stdout
        # Last row over the 1MiB cap: fail closed, never read unbounded.
        huge_row = json.dumps(
            {"meminfo_kib": {"MemAvailable": 4_000_000}, "cgroups": {},
             "pad": "x" * 1_100_000})
        edge.write_text(low_row + "\n" + huge_row + "\n")
        r = run_alerts(edge)
        assert r.returncode == 1 and "sampler_missing" in r.stdout, r.stdout
        # 50MB fixture (rotation size): peak RSS of the check itself
        # must stay far under the unit's 64M MemoryMax. A fresh launcher
        # reports RUSAGE_CHILDREN so only check-alerts is measured.
        big_sampler = tmp / "ram-50mb.jsonl"
        filler = (low_row + "\n").encode()
        with open(big_sampler, "wb") as fh:
            written = 0
            while written < 50_000_000:
                fh.write(filler)
                written += len(filler)
            fh.write((good_row + "\n").encode())
        assert big_sampler.stat().st_size >= 50_000_000
        launcher = tmp / "alert-rss-launcher.py"
        launcher.write_text(
            "import resource, subprocess, sys\n"
            "r = subprocess.run([sys.executable, sys.argv[1], '--sampler',"
            " sys.argv[2], '--min-disk-free-gib', '0.1',"
            " '--min-available-mib', '700'], text=True,"
            " capture_output=True)\n"
            "print(r.stdout.strip())\n"
            "print('peak_rss_kib',"
            " resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)\n"
            "sys.exit(r.returncode)\n")
        r = subprocess.run(
            [sys.executable, str(launcher),
             str(BUNDLE / "scripts/check-alerts.py"), str(big_sampler)],
            text=True, capture_output=True)
        assert r.returncode == 0 and "alerts_ok" in r.stdout, \
            (r.stdout, r.stderr)
        peak_kib = int(r.stdout.split("peak_rss_kib")[1].split()[0])
        assert peak_kib < 32 * 1024, peak_kib
        print(f"check_alerts_tail_ok peak_rss_kib={peak_kib} "
              f"fixture_bytes={big_sampler.stat().st_size}")

        # --- negative: unhealthy generation auto-rolls-back to N-1,
        # circuit breaker stops after 3 identical failures (gen8).
        def regen_manifest():
            files = {}
            for fp in sorted(bundle.rglob("*")):
                if fp.is_file() and fp.name != "bundle-manifest.json":
                    files[str(fp.relative_to(bundle))] = \
                        "sha256:" + hashlib.sha256(fp.read_bytes()).hexdigest()
            (bundle / "bundle-manifest.json").write_text(
                json.dumps({"schema": 1, "files": files}, indent=2) + "\n")
        good_secrets = (bundle / "scripts/rout-secrets.py").read_text()
        (bundle / "scripts/rout-secrets.py").write_text(
            "import sys; print('unhealthy generation'); sys.exit(1)\n")
        regen_manifest()
        sh(["git", "-C", str(src), "add", "-A"], env=env_git)
        sh(["git", "-C", str(src), "commit", "-m", "bad gen"], env=env_git)
        bad_sha = sh(["git", "-C", str(src), "rev-parse", "HEAD"]).stdout.strip()
        sh(["git", "-C", str(src), "push", str(bare), "main"], env=env_git)
        d = desired(48, bad_sha); d["secrets"] = None
        (www / "desired-state.json").write_text(json.dumps(d))
        env_bad = {**env, "ROUT_PULL_HEALTH_TIMEOUT": "5",
                   "ROUT_PULL_HEALTH_POLL": "0.1"}
        for attempt in (1, 2, 3):
            r = subprocess.run([sys.executable, str(PULL)], env=env_bad,
                               text=True, capture_output=True)
            assert r.returncode == 1, (attempt, r.stdout, r.stderr)
            # N-1 restored: bundle secrets script is the good one,
            # env tags back to the healthy commit, applied untouched.
            assert (root / "opt/rout/single-sovereign/scripts/"
                    "rout-secrets.py").read_text() == good_secrets
            assert f"rout-single:rout-{new_sha[:12]}" in \
                (root / "etc/rout/single-sovereign.env").read_text()
            applied = json.loads(
                (root / "var/lib/rout-pull/applied.json").read_text())
            assert applied["generation"] == 47, applied
        console = (tmp / "console.log").read_text()
        assert "phase=rollback_ok" in console, console[-2000:]
        assert "phase=circuit_open" in console, console[-2000:]
        assert "rout-single-unbound-1" in console, "diag must cover sidecars"
        # 4th poll: breaker open, clean no-op, no rebuild/retry loop.
        calls.write_text("")
        r = subprocess.run([sys.executable, str(PULL)], env=env_bad,
                           text=True, capture_output=True)
        assert r.returncode == 0, (r.stdout, r.stderr)
        assert "docker build" not in calls.read_text(), calls.read_text()
        status = json.loads((root / "var/lib/rout-pull/status.json").read_text())
        assert status["result"] == "circuit_open", status
        # Restore good bundle commit for matrix section.
        (bundle / "scripts/rout-secrets.py").write_text(good_secrets)
        regen_manifest()
        sh(["git", "-C", str(src), "add", "-A"], env=env_git)
        sh(["git", "-C", str(src), "commit", "-m", "good again"], env=env_git)
        good2_sha = sh(["git", "-C", str(src), "rev-parse", "HEAD"]).stdout.strip()
        sh(["git", "-C", str(src), "push", str(bare), "main"], env=env_git)

        # --- upgrade matrix: previous agent x new bundle and new
        # agent x previous bundle (gen8 ROUT_UNBOUND_IMAGE class).
        prev_agent = os.environ.get("ROUT_PULL_PREV_AGENT")
        if prev_agent and Path(prev_agent).is_file():
            prev_bytes = Path(prev_agent).read_bytes()
            if prev_bytes == PULL.read_bytes():
                # Desired-state PR after the agent PR merged: prev ==
                # current. Mark the fixture copy so the prev-bundle
                # commit exists; behaviour is identical by construction.
                prev_bytes += b"\n# prev-bundle fixture marker\n"
            (bundle / "scripts/rout-pull.py").write_bytes(prev_bytes)
            regen_manifest()
            sh(["git", "-C", str(src), "add", "-A"], env=env_git)
            sh(["git", "-C", str(src), "commit", "-m", "prev bundle"],
               env=env_git)
            prev_bundle_sha = sh(["git", "-C", str(src), "rev-parse",
                                  "HEAD"]).stdout.strip()
            sh(["git", "-C", str(src), "push", str(bare), "main"],
               env=env_git)
            for label, agent, commit in (
                    ("prev-agent-x-new-bundle", prev_agent, good2_sha),
                    ("new-agent-x-prev-bundle", str(PULL), prev_bundle_sha)):
                mroot = tmp / f"matrix-{label}"
                (mroot / "etc/rout/secrets").mkdir(parents=True)
                (mroot / "etc/rout/secrets/age.key").write_text("AGE-test")
                (mroot / "etc/systemd/system").mkdir(parents=True)
                desired(1, commit)
                menv = {**env, "ROUT_PULL_ROOT": str(mroot),
                        "ROUT_PULL_CONSOLE": str(tmp / f"{label}.log"),
                        "ROUT_PULL_HEALTH_TIMEOUT": "5",
                        "ROUT_PULL_HEALTH_POLL": "0.1"}
                r = subprocess.run([sys.executable, agent], env=menv,
                                   text=True, capture_output=True)
                assert r.returncode == 0, (label, r.stdout, r.stderr)
                mapp = json.loads((mroot / "var/lib/rout-pull/"
                                   "applied.json").read_text())
                assert mapp["commit"] == commit, (label, mapp)
            print("upgrade_matrix_ok prev-agent-x-new-bundle "
                  "new-agent-x-prev-bundle")
        else:
            print("upgrade_matrix_skipped no ROUT_PULL_PREV_AGENT")
        print("test-pull OK: disabled, tamper, secrets-before-repo, non-ancestor, "
              "apply, alert-unit, console markers, cache-buster, noop, "
              "origin-main-advance, rollback, secret-url 3600/expired, "
              "redaction, stderr-tail, docker-env, subprocess-timeout, ipv4-fallback, nft-conf-persist, "
              "legacy-env-exact, daemon-journald-install, applied-prev, "
              "instance-pin/mismatch/role-caddy-env, disk-preflight/abort, "
              "deploy-lock, prune-keep-active-n-1, sampler-rotation, alert-thresholds, check-alerts-bounded-tail-50mb, cron-active-standby-promotion, "
              "auto-rollback-n-1, circuit-breaker-3, diag-sidecars, "
              "custody-export+storage-check-once-per-generation-log-only-failure, "
              "overlay-generations, overlay-patch-generations, "
              "overlay-internal-generations, overlay-audit-generations")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
