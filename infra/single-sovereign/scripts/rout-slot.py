#!/usr/bin/env python3
"""ADR-13 slot-drain agent mechanism (single-sovereign node).

Owns the degradation state machine and the Caddy upstream switch:

  ONLINE -> DRAINING -> ONLINE        (slot switch / planned stop)
  ONLINE -> DEGRADED_READONLY -> ONLINE
  ONLINE -> MAINTENANCE -> ONLINE
  DRAINING/DEGRADED_READONLY -> MAINTENANCE -> ONLINE

The state file written here is the single source of truth the app reads
(ROUT_DEGRADATION_STATE_FILE, src/lib/auth-degradation.server.ts); the
rendered Caddyfile is the single switch mechanism (admin API stays
off). Reload is an injected command: with the admin API off there is no
graceful `caddy reload`, so the default is a compose recreate of the
caddy service only -- a brief edge blip that this ADR names honestly
instead of pretending zero-downtime at the edge process itself. The
app slots themselves never drop in-flight work: the old slot drains
within its 35s stop grace after the switch.

Fail-closed gates before any switch: state must be ONLINE, one switch
at a time (flock), disk/RAM headroom, target slot READY for sustained
probes. Any failure before the switch leaves the previous upstream
rendered; failure inside the observation window re-renders it
(fallback is a config flip, not a redeploy).

This script is NOT wired into rout-pull.py or any systemd unit yet:
that wiring, and the first production switch, need their own akkoord
after F0. CI proves the mechanism (ci/test-slot.py,
ci/fault-injection.py); it does not prove a production switch.
"""
import argparse
import fcntl
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone

STATES = ("ONLINE", "DRAINING", "DEGRADED_READONLY", "MAINTENANCE")
TRANSITIONS = {
    "ONLINE": {"DRAINING", "DEGRADED_READONLY", "MAINTENANCE"},
    "DRAINING": {"ONLINE", "MAINTENANCE"},
    "DEGRADED_READONLY": {"ONLINE", "MAINTENANCE", "DRAINING"},
    "MAINTENANCE": {"ONLINE"},
}
# Slot loopback publishes. A is today's single upstream; B is the
# profile-gated second slot in compose.yml (rout-b / rout-admin-b).
SLOT_PORTS = {
    "rout": {"a": 3000, "b": 3010},
    "admin": {"a": 3001, "b": 3011},
}
DRAIN_GRACE_SECONDS = 35  # existing compose stop_grace_period
OBSERVATION_SECONDS = 120


class SlotError(RuntimeError):
    pass


def utcnow():
    return datetime.now(timezone.utc)


def rfc3339(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_state(path):
    """Missing state file = ONLINE only before first use; the app side
    fails closed once configured, the agent side is the writer."""
    try:
        raw = json.loads(pathlib.Path(path).read_text())
    except FileNotFoundError:
        return {"state": "ONLINE", "drain_deadline": None, "reason": None}
    except (OSError, ValueError) as exc:
        raise SlotError(f"state file unreadable: {exc}") from exc
    if raw.get("state") not in STATES:
        raise SlotError(f"state file has unknown state {raw.get('state')!r}")
    return raw


def write_state(path, state, reason=None, deadline=None, now=None):
    """Atomic (tmp + rename), world-readable: no secrets, app must read."""
    if state not in STATES:
        raise SlotError(f"unknown state {state!r}")
    previous = read_state(path)
    current = previous["state"]
    if state != current and state not in TRANSITIONS[current]:
        raise SlotError(f"illegal transition {current} -> {state}")
    payload = {
        "state": state,
        "drain_deadline": rfc3339(deadline) if deadline else None,
        "reason": reason,
        "updated_at": rfc3339(now or utcnow()),
        # Which slot each app currently serves; preserved across state
        # writes so a rout switch never renders admin back to slot a.
        "slots": previous.get("slots") or {"rout": "a", "admin": "a"},
    }
    _write_payload(path, payload)
    return payload


def _write_payload(path, payload):
    target = pathlib.Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text(json.dumps(payload) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, target)


def render_caddyfile(template_text, rout_slot="a", admin_slot="a"):
    """Render upstream ports into the real Caddyfile text. Fails if the
    expected import lines are absent (zero-drift: never guess)."""
    if rout_slot not in SLOT_PORTS["rout"] or admin_slot not in SLOT_PORTS["admin"]:
        raise SlotError(f"unknown slot rout={rout_slot} admin={admin_slot}")
    out = template_text
    for app, slot in (("rout", rout_slot), ("admin", admin_slot)):
        ports = SLOT_PORTS[app]
        found = [p for p in ports.values() if f"import rout_proxy 127.0.0.1:{p}" in out]
        if len(found) != 1:
            raise SlotError(f"{app}: expected exactly one rout_proxy import, found {found}")
        out = out.replace(
            f"import rout_proxy 127.0.0.1:{found[0]}",
            f"import rout_proxy 127.0.0.1:{ports[slot]}",
        )
    return out


def probe_once(port, host, timeout=5.0, opener=None):
    """One readiness probe: healthz through the slot's loopback publish.
    Schema/enclave/mail readiness stays the app's /api/readyz contract;
    the agent additionally requires sustained success (below)."""
    url = f"http://127.0.0.1:{port}/api/healthz"
    req = urllib.request.Request(url, headers={"host": host})
    try:
        with (opener or urllib.request.urlopen)(req, timeout=timeout) as resp:
            return resp.status == 200
    except Exception:
        return False


def wait_ready(port, host, probes=3, interval=5.0, deadline_seconds=180,
               probe=probe_once, sleep=time.sleep, clock=time.monotonic):
    """READY = sustained probes, never a single port-open success."""
    start = clock()
    consecutive = 0
    while clock() - start <= deadline_seconds:
        consecutive = consecutive + 1 if probe(port, host) else 0
        if consecutive >= probes:
            return True
        sleep(interval)
    return False


def check_gates(min_disk_free_gib=4.0, min_mem_available_mib=1024,
                disk_path="/", meminfo_path="/proc/meminfo"):
    """Fail-closed resource gates; returns list of refusal reasons."""
    refusals = []
    free_gib = shutil.disk_usage(disk_path).free / 2**30
    if free_gib < min_disk_free_gib:
        refusals.append(f"disk free {free_gib:.1f}GiB < {min_disk_free_gib}GiB")
    try:
        for line in pathlib.Path(meminfo_path).read_text().splitlines():
            if line.startswith("MemAvailable:"):
                mib = int(line.split()[1]) / 1024
                if mib < min_mem_available_mib:
                    refusals.append(f"MemAvailable {mib:.0f}MiB < {min_mem_available_mib}MiB")
                break
    except OSError:
        refusals.append("MemAvailable unreadable")
    return refusals


class SwitchLock:
    """One switch at a time, across processes (flock, non-blocking)."""

    def __init__(self, path):
        self.path = pathlib.Path(path)
        self.fd = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o644)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(self.fd)
            self.fd = None
            raise SlotError("another slot switch is in progress") from exc
        return self

    def __exit__(self, *exc):
        if self.fd is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            self.fd = None


def default_reload():
    """Edge reload with admin API off = recreate caddy only. Named
    honestly in ADR-13: brief edge blip, app slots keep draining."""
    subprocess.run(
        ["docker", "compose", "up", "-d", "--no-deps", "--force-recreate", "caddy"],
        check=True, timeout=120,
    )


def switch(*, app, to_slot, state_path, caddyfile_path, template_text,
           host, reload_fn=default_reload, probe=probe_once,
           sleep=time.sleep, gates=check_gates, now=None,
           observation_probe=None, ready_deadline_seconds=180):
    """Switch one app to the other slot. Returns the slot now serving.

    Order: gates -> target READY (sustained) -> DRAINING state with a
    published deadline -> render + reload -> observation window ->
    ONLINE. Any failure re-renders the previous upstream and restores
    ONLINE before raising; the previous slot is never stopped here.
    """
    if app not in SLOT_PORTS:
        raise SlotError(f"unknown app {app!r}")
    ports = SLOT_PORTS[app]
    from_slot = "b" if to_slot == "a" else "a"
    with SwitchLock(str(state_path) + ".lock"):
        if read_state(state_path)["state"] != "ONLINE":
            raise SlotError("refusing switch: state is not ONLINE")
        refusals = gates()
        if refusals:
            raise SlotError("refusing switch: " + "; ".join(refusals))
        if not wait_ready(ports[to_slot], host, probe=probe, sleep=sleep,
                          deadline_seconds=ready_deadline_seconds):
            raise SlotError(f"target slot {app}-{to_slot} never became READY")
        deadline = (now or utcnow()) + timedelta(seconds=DRAIN_GRACE_SECONDS)
        write_state(state_path, "DRAINING", reason=f"slot_switch:{app}:{from_slot}->{to_slot}",
                    deadline=deadline, now=now)
        slots = dict(read_state(state_path).get("slots") or {"rout": "a", "admin": "a"})
        previous_slots = dict(slots)
        slots[app] = to_slot
        try:
            rendered = render_caddyfile(template_text, rout_slot=slots["rout"],
                                        admin_slot=slots["admin"])
            pathlib.Path(caddyfile_path).write_text(rendered)
            reload_fn()
            check = observation_probe or (lambda: probe(ports[to_slot], host))
            if not check():
                raise SlotError("post-switch observation probe failed")
        except Exception:
            # Fallback: previous upstream, config flip only.
            pathlib.Path(caddyfile_path).write_text(render_caddyfile(
                template_text, rout_slot=previous_slots["rout"],
                admin_slot=previous_slots["admin"]))
            try:
                reload_fn()
            finally:
                write_state(state_path, "ONLINE", reason=f"slot_switch_fallback:{app}", now=now)
            raise
        done = write_state(state_path, "ONLINE",
                           reason=f"slot_switch_done:{app}:{to_slot}", now=now)
        done["slots"] = slots
        _write_payload(state_path, done)
        return to_slot


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", default="/run/rout-slot/state.json")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    p_state = sub.add_parser("set-state")
    p_state.add_argument("state", choices=STATES)
    p_state.add_argument("--reason")
    p_state.add_argument("--deadline-seconds", type=int)
    p_render = sub.add_parser("render")
    p_render.add_argument("--template", required=True)
    p_render.add_argument("--rout-slot", choices=("a", "b"), default="a")
    p_render.add_argument("--admin-slot", choices=("a", "b"), default="a")
    p_render.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    try:
        if args.cmd == "status":
            print(json.dumps(read_state(args.state)))
        elif args.cmd == "set-state":
            deadline = (utcnow() + timedelta(seconds=args.deadline_seconds)
                        if args.deadline_seconds else None)
            print(json.dumps(write_state(args.state, args.state,
                                         reason=args.reason, deadline=deadline)))
        elif args.cmd == "render":
            template = pathlib.Path(args.template).read_text()
            pathlib.Path(args.out).write_text(
                render_caddyfile(template, args.rout_slot, args.admin_slot))
            print(f"rendered rout={args.rout_slot} admin={args.admin_slot} -> {args.out}")
    except SlotError as exc:
        print(f"rout-slot: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
