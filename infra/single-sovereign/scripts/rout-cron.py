#!/usr/bin/env python3
"""Single-sovereign cron runner: ONE scheduled job by name.

Invoked by systemd/rout-cron@.service (one generated timer per job,
schedule in scripts/cron-schedule.ts -> cron-schedule.json in this
bundle). Deliberately host-side python3, not `docker compose exec`:
the unit then needs no docker socket and no full app env — its
EnvironmentFile (/run/rout-cron/runtime.env, root-owned 0600) carries
exactly CRON_SECRET + CLEANUP_ORIGIN, and IPAddressAllow=localhost in
the unit pins egress to the loopback app publish (127.0.0.1:3000).

Contract:
- origin must be http loopback (127.0.0.1/localhost/::1), no userinfo,
  query, fragment or path — anything else fails closed before any call;
- waits up to ROUT_CRON_HEALTH_WAIT_SEC (default 120) for
  /api/healthz so a Persistent catch-up timer firing during boot or a
  deploy restart does not burn its one catch-up run on a dead socket;
  the job POST itself is never retried (no double-run ambiguity);
- overlap lock per job (flock, non-blocking): a concurrent run exits 2
  without calling the route;
- success is HTTP 200 with no ok=false / success=false in the JSON
  body; only then is the heartbeat file touched (atomically), which
  rout-cron-heartbeat.py alarms on at >2x cadence;
- exit codes: 0 ok, 1 failed/unconfigured, 2 already running,
  3 unknown job. Output is one fixed code line with a fixed reason
  code (secret_short/origin_invalid/health_timeout/http_<status>/
  ok_false/locked/unknown_job); the secret travels in the
  Authorization header only, never the URL or logs.
"""
import fcntl
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BUNDLE = Path(__file__).resolve().parent.parent
SCHEDULE = Path(os.environ.get("ROUT_CRON_SCHEDULE", BUNDLE / "cron-schedule.json"))
STATE_DIR = Path(os.environ.get("ROUT_CRON_STATE_DIR", "/var/lib/rout-cron"))
HEALTH_WAIT = float(os.environ.get("ROUT_CRON_HEALTH_WAIT_SEC", "120"))


def load_job(name):
    try:
        jobs = json.loads(SCHEDULE.read_text())["jobs"]
    except Exception:
        return None
    return next((j for j in jobs if j.get("name") == name), None)


def parse_origin(raw):
    try:
        origin = urllib.parse.urlparse(raw)
        port = origin.port
    except ValueError:
        return None
    if origin.scheme != "http" or origin.hostname not in ("127.0.0.1", "localhost", "::1"):
        return None
    if origin.username or origin.password or origin.query or origin.fragment:
        return None
    if origin.path not in ("", "/") or port is None:
        return None
    return f"http://{origin.netloc}"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def wait_healthy(opener, base):
    deadline = time.monotonic() + HEALTH_WAIT
    while True:
        try:
            with opener.open(base + "/api/healthz", timeout=5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(2)


REASON = "unknown"


def run(name, env):
    global REASON
    job = load_job(name)
    if job is None:
        REASON = "unknown_job"
        return 3
    secret = env.get("CRON_SECRET", "")
    if len(secret) < 32:
        REASON = "secret_short"
        return 1
    base = parse_origin(env.get("CLEANUP_ORIGIN", ""))
    if base is None:
        REASON = "origin_invalid"
        return 1
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    lock_fd = os.open(STATE_DIR / f"{name}.lock", os.O_CREAT | os.O_RDWR, 0o640)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            REASON = "locked"
            return 2
        opener = urllib.request.build_opener(NoRedirect())
        if not wait_healthy(opener, base):
            REASON = "health_timeout"
            return 1
        req = urllib.request.Request(
            f"{base}/api/public/cron/{name}",
            method="POST",
            headers={"authorization": f"Bearer {secret}"},
        )
        try:
            with opener.open(req, timeout=float(job["timeoutSec"])) as resp:
                status = resp.status
                body = resp.read(65536)
        except urllib.error.HTTPError as e:
            status, body = e.code, b""
        except Exception:
            REASON = "http_error"
            return 1
        if status != 200:
            REASON = f"http_{status}"
            return 1
        try:
            parsed = json.loads(body) if body else None
        except ValueError:
            parsed = None
        if isinstance(parsed, dict) and (parsed.get("ok") is False
                                         or parsed.get("success") is False):
            REASON = "ok_false"
            return 1
        # Heartbeat only on proven success, atomically: the checker
        # reads mtime, a torn write must never look fresh.
        tmp = STATE_DIR / f".{name}.heartbeat.tmp"
        tmp.write_text(f"{int(time.time())}\n")
        os.replace(tmp, STATE_DIR / f"{name}.heartbeat")
        return 0
    finally:
        os.close(lock_fd)


if __name__ == "__main__":
    job_name = sys.argv[1] if len(sys.argv) > 1 else ""
    code = run(job_name, os.environ)
    print(f"cron_ok {job_name}" if code == 0
          else f"cron_failed {job_name} exit={code} reason={REASON}")
    sys.exit(code)
