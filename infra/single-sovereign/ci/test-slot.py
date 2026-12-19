#!/usr/bin/env python3
"""ADR-13 slot-agent unit proof: state machine, rendering, gates, lock,
readiness and switch/fallback orchestration against the real
scripts/rout-slot.py and the real Caddyfile. Reload/probe are injected
at the process boundary (docker/HTTP); everything else runs for real.
Production switch + edge recreate remain staging/akkoord gates."""
import importlib.util
import json
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("rout_slot", ROOT / "scripts/rout-slot.py")
slot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(slot)

FAILURES = []


def check(name, fn):
    try:
        fn()
        print(f"ok {name}")
    except Exception as exc:  # noqa: BLE001 - report every failure
        FAILURES.append(name)
        print(f"FAIL {name}: {exc}")


def expect_error(fn, needle):
    try:
        fn()
    except slot.SlotError as exc:
        assert needle in str(exc), f"{needle!r} not in {exc}"
        return
    raise AssertionError(f"expected SlotError containing {needle!r}")


TEMPLATE = (ROOT / "Caddyfile").read_text()


def test_state_machine(tmp):
    path = tmp / "state.json"
    assert slot.read_state(path)["state"] == "ONLINE"
    slot.write_state(path, "DRAINING", reason="t")
    assert json.loads(path.read_text())["state"] == "DRAINING"
    expect_error(lambda: slot.write_state(path, "DEGRADED_READONLY"), "illegal transition")
    slot.write_state(path, "MAINTENANCE")
    expect_error(lambda: slot.write_state(path, "DRAINING"), "illegal transition")
    slot.write_state(path, "ONLINE")
    slot.write_state(path, "DEGRADED_READONLY")
    slot.write_state(path, "ONLINE")
    # Atomic write leaves no tmp behind; file is app-readable.
    assert not list(tmp.glob("*.tmp"))
    assert oct(path.stat().st_mode)[-3:] == "644"


def test_render():
    out = slot.render_caddyfile(TEMPLATE, rout_slot="b", admin_slot="a")
    assert "import rout_proxy 127.0.0.1:3010" in out
    assert "import rout_proxy 127.0.0.1:3001" in out
    out = slot.render_caddyfile(out, rout_slot="a", admin_slot="b")
    assert "import rout_proxy 127.0.0.1:3000" in out
    assert "import rout_proxy 127.0.0.1:3011" in out
    expect_error(lambda: slot.render_caddyfile("# drifted"), "exactly one")
    expect_error(lambda: slot.render_caddyfile(TEMPLATE, rout_slot="c"), "unknown slot")


def test_readiness_sustained():
    calls = {"n": 0}

    def flaky(port, host):
        calls["n"] += 1
        return calls["n"] % 3 != 0  # never 3 consecutive

    assert not slot.wait_ready(3010, "rout.be", probes=3, interval=0,
                               deadline_seconds=0.2, probe=flaky,
                               sleep=lambda s: None,
                               clock=iter([0, 0.05, 0.1, 0.15, 0.25]).__next__)
    assert slot.wait_ready(3010, "rout.be", probes=3, interval=0,
                           probe=lambda p, h: True, sleep=lambda s: None)


def test_gates(tmp):
    meminfo = tmp / "meminfo"
    meminfo.write_text("MemTotal: 8000000 kB\nMemAvailable: 262144 kB\n")
    refusals = slot.check_gates(min_disk_free_gib=10**9, meminfo_path=str(meminfo))
    assert any("disk" in r for r in refusals), refusals
    assert any("MemAvailable" in r for r in refusals), refusals
    meminfo.write_text("MemAvailable: 4194304 kB\n")
    assert slot.check_gates(min_disk_free_gib=0, meminfo_path=str(meminfo)) == []


def test_lock(tmp):
    with slot.SwitchLock(str(tmp / "state.json.lock")):
        expect_error(
            lambda: slot.SwitchLock(str(tmp / "state.json.lock")).__enter__(),
            "another slot switch",
        )


def _switch_kwargs(tmp, **over):
    kw = dict(
        app="rout", to_slot="b", state_path=tmp / "state.json",
        caddyfile_path=tmp / "Caddyfile.rendered", template_text=TEMPLATE,
        host="rout.be", reload_fn=lambda: None,
        probe=lambda p, h: True, sleep=lambda s: None, gates=lambda: [],
        ready_deadline_seconds=0.2,
    )
    kw.update(over)
    return kw


def test_switch_success(tmp):
    assert slot.switch(**_switch_kwargs(tmp)) == "b"
    rendered = (tmp / "Caddyfile.rendered").read_text()
    assert "import rout_proxy 127.0.0.1:3010" in rendered
    state = slot.read_state(tmp / "state.json")
    assert state["state"] == "ONLINE" and state["slots"] == {"rout": "b", "admin": "a"}
    # Switching admin next must not render rout back to slot a.
    slot.switch(**_switch_kwargs(tmp, app="admin", host="rout.dlp.li"))
    rendered = (tmp / "Caddyfile.rendered").read_text()
    assert "import rout_proxy 127.0.0.1:3010" in rendered
    assert "import rout_proxy 127.0.0.1:3011" in rendered


def test_switch_refusals(tmp):
    expect_error(lambda: slot.switch(**_switch_kwargs(tmp, gates=lambda: ["disk full"])),
                 "refusing switch")
    expect_error(lambda: slot.switch(**_switch_kwargs(tmp, probe=lambda p, h: False)),
                 "never became READY")
    slot.write_state(tmp / "state.json", "MAINTENANCE")
    expect_error(lambda: slot.switch(**_switch_kwargs(tmp)), "not ONLINE")


def test_switch_fallback(tmp):
    # Observation probe fails after reload: previous upstream re-rendered,
    # state back ONLINE, error surfaces. Fallback is a config flip.
    reloads = {"n": 0}

    def reload_fn():
        reloads["n"] += 1

    expect_error(
        lambda: slot.switch(**_switch_kwargs(
            tmp, reload_fn=reload_fn, observation_probe=lambda: False)),
        "observation probe failed",
    )
    rendered = (tmp / "Caddyfile.rendered").read_text()
    assert "import rout_proxy 127.0.0.1:3000" in rendered
    assert slot.read_state(tmp / "state.json")["state"] == "ONLINE"
    assert reloads["n"] == 2  # switch + fallback


def main():
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        for name, fn in [
            ("state_machine", lambda: test_state_machine(tmp / "a")),
            ("render", test_render),
            ("readiness_sustained", test_readiness_sustained),
            ("gates", lambda: test_gates(tmp / "b")),
            ("lock", lambda: test_lock(tmp / "c")),
            ("switch_success", lambda: test_switch_success(tmp / "d")),
            ("switch_refusals", lambda: test_switch_refusals(tmp / "e")),
            ("switch_fallback", lambda: test_switch_fallback(tmp / "f")),
        ]:
            for d in "abcdef":
                (tmp / d).mkdir(exist_ok=True)
            check(name, fn)
    if FAILURES:
        print(f"slot_test_failed {FAILURES}")
        return 1
    print("slot_test_ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
