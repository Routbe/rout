#!/usr/bin/env python3
"""Disk prune for the single-sovereign VM (rout-prune.timer, daily).

Gen27 filled the 50GB ephemeral disk with per-generation images and
BuildKit cache: every generation builds two new rout-single tags and
nothing ever removed the old ones, until builds failed with "No space
left on device" and the pull agent could no longer self-update a fix.

Keep-set = image tags in applied.json (active) plus applied-prev.json
(N-1, rotated by rout-pull before it overwrites applied.json), so the
rollback generation always survives. Only rout-single:rout-* /
rout-single:rout-admin-* tags outside the keep-set are removed, plus
dangling images and BuildKit cache above 15GB. Never `docker system
prune -a` (it would delete N-1 and the digest-pinned caddy/postgres
images whenever their containers are down) and never volume prune
(caddy-data holds the TLS certificates). `docker rmi` refusing an
in-use image is the safety line, so rmi failures are logged, not fatal.

Takes the same deploy lock as rout-pull (flock, non-blocking): if a
deploy is running, this run skips instead of racing it. rout-pull's
disk preflight runs the same logic inline before secrets/activate;
keep the two in sync (ci/test-pull.py fixtures cover both).
"""
import argparse
import fcntl
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

BUILDER_KEEP_STORAGE = "15GB"
IMAGE_PREFIXES = ("rout-single:rout-", "rout-single:rout-admin-",
                  "rout-single:unbound-")


def keep_tags(state_dir):
    tags = set()
    for name in ("applied.json", "applied-prev.json"):
        try:
            state = json.loads((Path(state_dir) / name).read_text())
        except (OSError, ValueError):
            continue
        for image in (state.get("images") or {}).values():
            if isinstance(image, dict) and image.get("tag"):
                tags.add(image["tag"])
    # N-1 snapshot env (auto-rollback target) tags are keep-set too.
    try:
        for line in (Path(state_dir) /
                     "prev-single-sovereign.env").read_text().splitlines():
            key, _, value = line.partition("=")
            if key in ("ROUT_IMAGE", "ROUT_ADMIN_IMAGE",
                       "ROUT_UNBOUND_IMAGE") and value:
                tags.add(value)
    except OSError:
        pass
    return tags


def _run(cmd, timeout=600):
    print("+ " + " ".join(str(c) for c in cmd), flush=True)
    try:
        return subprocess.run(cmd, text=True, timeout=timeout,
                              capture_output=True)
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"rout-prune: {cmd[0]} failed: {e}", flush=True)
        return None


def prune(docker, keep, repo_dir=None, dry_run=False):
    removed = []
    out = _run([docker, "images", "--format", "{{.Repository}}:{{.Tag}}"],
               timeout=120)
    if out is not None and out.returncode == 0:
        for tag in sorted(set(out.stdout.split())):
            if not tag.startswith(IMAGE_PREFIXES) or tag in keep:
                continue
            if dry_run:
                print(f"rout-prune: would rmi {tag}", flush=True)
                removed.append(tag)
                continue
            r = _run([docker, "rmi", tag], timeout=300)
            if r is not None and r.returncode == 0:
                removed.append(tag)
            else:
                # In use by a container: exactly the safety line.
                print(f"rout-prune: rmi {tag} refused (in use?)", flush=True)
    out = _run([docker, "images", "-f", "dangling=true", "-q"], timeout=120)
    if out is not None and out.returncode == 0:
        for image_id in sorted(set(out.stdout.split())):
            if dry_run:
                print(f"rout-prune: would rmi dangling {image_id}", flush=True)
                continue
            _run([docker, "rmi", image_id], timeout=300)
    if dry_run:
        print(f"rout-prune: would builder prune --keep-storage "
              f"{BUILDER_KEEP_STORAGE}", flush=True)
    else:
        _run([docker, "builder", "prune", "-f",
              "--keep-storage", BUILDER_KEEP_STORAGE], timeout=600)
    if repo_dir and (Path(repo_dir) / ".git").exists() and not dry_run:
        _run(["git", "-C", str(repo_dir), "gc", "--auto"], timeout=300)
    print(f"rout-prune: done removed={len(removed)} keep={sorted(keep)}",
          flush=True)
    return removed


def main():
    root = Path(os.environ.get("ROUT_PRUNE_ROOT", "/"))
    p = argparse.ArgumentParser()
    p.add_argument("--root", default=str(root))
    p.add_argument("--docker", default=os.environ.get("ROUT_PULL_DOCKER", "docker"))
    p.add_argument("--state-dir", default=None)
    p.add_argument("--repo-dir", default=None)
    p.add_argument("--lock", default=None)
    p.add_argument("--dry-run", action="store_true")
    a = p.parse_args()
    root = Path(a.root)
    state_dir = Path(a.state_dir) if a.state_dir else root / "var/lib/rout-pull"
    repo_dir = Path(a.repo_dir) if a.repo_dir else root / "opt/rout/repo"
    lock_path = Path(a.lock) if a.lock else root / "run/rout-deploy.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("rout-prune: deploy lock held, skipping", flush=True)
        return 0
    def free_gib():
        try:
            return shutil.disk_usage(root).free / 1024**3
        except OSError:
            return -1.0
    before = free_gib()
    removed = prune(a.docker, keep_tags(state_dir), repo_dir=repo_dir,
                    dry_run=a.dry_run)
    after = free_gib()
    print(f"rout-prune: disk_free_gib before={before:.1f} "
          f"after={after:.1f} freed_gib={after - before:.1f} "
          f"removed={len(removed)}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
