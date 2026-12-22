#!/usr/bin/env python3
"""Real-logic tests for rout-cron.py + rout-cron-heartbeat.py.

Real: local HTTP server standing in for the loopback app publish,
flock overlap, heartbeat files on disk. The app routes themselves are
proven by the vitest suite; here the runner/heartbeat contract is:
heartbeat only on proven success, fail-closed origin/secret, stale
alarm at >2x cadence, standby and boot-grace never alarm.
"""
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

BUNDLE = Path(__file__).resolve().parent.parent
RUNNER = BUNDLE / "scripts/rout-cron.py"
HEARTBEAT = BUNDLE / "scripts/rout-cron-heartbeat.py"
SECRET = "x" * 40


def main():
    tmp = Path(tempfile.mkdtemp(prefix="rout-cron-test-"))
    state = tmp / "state"
    state.mkdir()
    schedule = tmp / "cron-schedule.json"
    schedule.write_text(json.dumps({"schema": 1, "jobs": [
        {"name": "deliver-webhooks", "onCalendar": "*:0/5",
         "timeoutSec": 10, "cadenceSec": 300},
        {"name": "cleanup-assets", "onCalendar": "*-*-* 03:00:00",
         "timeoutSec": 10, "cadenceSec": 86400},
    ]}))
    seen = []
    mode = {"status": 200, "body": b'{"ok": true}'}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self._reply(200, b'{"ok": true}')

        def do_POST(self):
            seen.append((self.path, self.headers.get("Authorization")))
            self._reply(mode["status"], mode["body"])

        def _reply(self, status, body):
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{httpd.server_address[1]}"
    env = {**os.environ,
           "CRON_SECRET": SECRET, "CLEANUP_ORIGIN": origin,
           "ROUT_CRON_SCHEDULE": str(schedule),
           "ROUT_CRON_STATE_DIR": str(state),
           "ROUT_CRON_HEALTH_WAIT_SEC": "5",
           "ROUT_CRON_STANDBY_MARKER": str(tmp / "cron-standby"),
           "ROUT_CRON_BOOT_GRACE_SEC": "0"}

    def run(script, *args, extra_env=None):
        return subprocess.run([sys.executable, str(script), *args],
                              env={**env, **(extra_env or {})},
                              text=True, capture_output=True)

    # Success: bearer header only, heartbeat written.
    r = run(RUNNER, "deliver-webhooks")
    assert r.returncode == 0, r.stdout + r.stderr
    assert seen == [("/api/public/cron/deliver-webhooks", f"Bearer {SECRET}")], seen
    assert SECRET not in r.stdout + r.stderr
    heartbeat = state / "deliver-webhooks.heartbeat"
    assert heartbeat.exists()
    fresh = heartbeat.stat().st_mtime

    # Failures never refresh the heartbeat: HTTP 500, ok=false and
    # success=false on a 200 are all failures.
    for status, body in ((500, b'{"ok": false}'), (200, b'{"ok": false}'),
                         (200, b'{"success": false}')):
        mode.update(status=status, body=body)
        time.sleep(0.02)
        r = run(RUNNER, "deliver-webhooks")
        assert r.returncode == 1, (status, body, r.stdout)
        assert heartbeat.stat().st_mtime == fresh
    mode.update(status=200, body=b'{"success": true}')

    # Fail closed: unknown job, short secret, non-loopback origin,
    # origin with a path — none of them may call the route.
    calls = len(seen)
    assert run(RUNNER, "nope").returncode == 3
    assert run(RUNNER, "deliver-webhooks",
               extra_env={"CRON_SECRET": "short"}).returncode == 1
    r = run(RUNNER, "deliver-webhooks", extra_env={"CRON_SECRET": "short"})
    assert "reason=secret_short" in r.stdout, r.stdout
    r = run(RUNNER, "deliver-webhooks",
            extra_env={"CLEANUP_ORIGIN": "https://rout.be"})
    assert "reason=origin_invalid" in r.stdout, r.stdout
    assert run(RUNNER, "deliver-webhooks",
               extra_env={"CLEANUP_ORIGIN": "https://rout.be"}).returncode == 1
    assert run(RUNNER, "deliver-webhooks",
               extra_env={"CLEANUP_ORIGIN": origin + "/x"}).returncode == 1
    assert len(seen) == calls, seen

    # Overlap lock: a held flock refuses a second run with exit 2.
    import fcntl
    lock_fd = os.open(state / "cleanup-assets.lock", os.O_CREAT | os.O_RDWR)
    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        assert run(RUNNER, "cleanup-assets").returncode == 2
    finally:
        os.close(lock_fd)
    assert run(RUNNER, "cleanup-assets").returncode == 0

    # Heartbeat checker: fresh heartbeats pass; ageing one job past
    # 2x cadence alarms and names exactly that job.
    assert run(HEARTBEAT).returncode == 0
    old = time.time() - 601
    os.utime(heartbeat, (old, old))
    r = run(HEARTBEAT)
    assert r.returncode == 1 and "deliver-webhooks" in r.stdout, r.stdout
    assert "cleanup-assets" not in r.stdout, r.stdout
    # One missed cadence (age < 2x) is tolerated.
    recent = time.time() - 400
    os.utime(heartbeat, (recent, recent))
    assert run(HEARTBEAT).returncode == 0
    # Missing heartbeat + fresh enabled-at baseline: no false alarm on
    # first enable; ageing the baseline past 2x daily cadence alarms.
    (state / "cleanup-assets.heartbeat").unlink()
    baseline = state / "enabled-at"
    baseline.write_text("0\n")
    assert run(HEARTBEAT).returncode == 0
    ancient = time.time() - 2 * 86400 - 60
    os.utime(baseline, (ancient, ancient))
    os.utime(heartbeat, (ancient, ancient))
    r = run(HEARTBEAT)
    assert r.returncode == 1 and "cleanup-assets" in r.stdout, r.stdout
    # Standby never alarms; boot grace never alarms.
    (tmp / "cron-standby").write_text("standby\n")
    assert run(HEARTBEAT).returncode == 0
    (tmp / "cron-standby").unlink()
    assert run(HEARTBEAT,
               extra_env={"ROUT_CRON_BOOT_GRACE_SEC": "999999999"}).returncode == 0

    print("cron_ci_ok runner/heartbeat/lock/fail-closed/stale/standby/boot-grace")


if __name__ == "__main__":
    main()
