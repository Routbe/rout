#!/usr/bin/env python3
"""Cron heartbeat checker: alarm when a job stops succeeding.

Runs every minute (rout-cron-heartbeat.timer); a non-zero exit fires
rout-alert@ via OnFailure. A job is stale when its last proven success
(heartbeat mtime, written only by rout-cron.py after a real 200) is
older than twice its cadence from cron-schedule.json — one missed run
is tolerated, two are an alarm. This catches the failures OnFailure
cannot: timer disabled/never enabled, unit masked, scheduler dead.

Baselines, so first enable and reboot do not false-alarm:
- `enabled-at` in the state dir (written by rout-pull/install when the
  schedule is first enabled or a standby is promoted) counts as the
  last-success floor until real heartbeats exist;
- the first 15 minutes after boot are grace for Persistent catch-up
  timers to fire.
Standby nodes never alarm here (marker file; the unit also has an
ExecCondition on it). Output names stale jobs only, never secrets.
"""
import json
import os
import sys
import time
from pathlib import Path

BUNDLE = Path(__file__).resolve().parent.parent
SCHEDULE = Path(os.environ.get("ROUT_CRON_SCHEDULE", BUNDLE / "cron-schedule.json"))
STATE_DIR = Path(os.environ.get("ROUT_CRON_STATE_DIR", "/var/lib/rout-cron"))
STANDBY_MARKER = Path(os.environ.get("ROUT_CRON_STANDBY_MARKER", "/etc/rout/cron-standby"))
BOOT_GRACE_SEC = float(os.environ.get("ROUT_CRON_BOOT_GRACE_SEC", "900"))


def uptime_sec():
    try:
        return float(Path("/proc/uptime").read_text().split()[0])
    except Exception:
        return float("inf")


def mtime(path):
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


def stale_jobs(now=None, uptime=None):
    if STANDBY_MARKER.exists():
        return []
    if (uptime_sec() if uptime is None else uptime) < BOOT_GRACE_SEC:
        return []
    now = time.time() if now is None else now
    jobs = json.loads(SCHEDULE.read_text())["jobs"]
    baseline = mtime(STATE_DIR / "enabled-at")
    stale = []
    for job in jobs:
        last = max(mtime(STATE_DIR / f"{job['name']}.heartbeat"), baseline)
        if now - last > 2 * float(job["cadenceSec"]):
            stale.append(job["name"])
    return stale


if __name__ == "__main__":
    try:
        stale = stale_jobs()
    except Exception as e:  # unreadable schedule/state is itself an alarm
        print(f"cron_heartbeat_failed {type(e).__name__}")
        sys.exit(1)
    if stale:
        print("cron_heartbeat_stale " + ",".join(stale))
        sys.exit(1)
    print("cron_heartbeat_ok")
