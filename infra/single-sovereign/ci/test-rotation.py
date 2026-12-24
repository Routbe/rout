#!/usr/bin/env python3
"""CI proof for rout-rotation.py + rout-environ-drift.py.

Real subprocesses on real temp files. Dummy values only; every run's
stdout/stderr is asserted free of every dummy value (names-only output
is part of the contract, not a nicety). Negative cases are the point:
gen41 installed a mismatched pair because nothing gated the install on
a fresh provider canary — promote without one must change nothing.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROTATION = ROOT / "scripts" / "rout-rotation.py"
DRIFT = ROOT / "scripts" / "rout-environ-drift.py"

OLD = "dummy-old-value-1111"
NEW = "dummy-new-value-2222"
OTHER = "dummy-other-value-3333"
SECRETS = (OLD, NEW, OTHER)

failures: list[str] = []


def check(label: str, condition: bool, detail: str = "") -> None:
    print(f"{'ok' if condition else 'FAIL'} {label} {detail}".rstrip())
    if not condition:
        failures.append(label)


def run(script: Path, *argv: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [sys.executable, str(script), *argv],
        capture_output=True, text=True, timeout=60,
    )
    leaked = [s for s in SECRETS if s in proc.stdout or s in proc.stderr]
    check(f"no values in output ({script.name} {argv[0] if argv else ''})", not leaked)
    return proc


def write0600(path: Path, text: str) -> None:
    path.write_text(text)
    os.chmod(path, 0o600)


def canary(path: Path, slot: str = "BREVO_API_KEY", result: str = "pass",
           age_sec: float = 0) -> None:
    write0600(path, json.dumps({
        "slot": slot, "result": result, "probe": "ci-fake-provider",
        "checked_at": time.time() - age_sec,
    }))


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        env = d / "runtime.env"
        candidate = d / "candidate.env"
        canary_file = d / "canary.json"
        write0600(env, f"BREVO_API_KEY='{OLD}'\nPUBLIC_ORIGIN='https://rout.be'\n")
        write0600(candidate, f"BREVO_API_KEY_NEXT='{NEW}'\n")

        # --- happy path: stage -> canary -> promote -> verify ---
        p = run(ROTATION, "status", "--env-file", str(env), "--slot", "BREVO_API_KEY")
        check("status resting", p.returncode == 0 and "state=resting" in p.stdout, p.stdout)
        p = run(ROTATION, "stage", "--env-file", str(env), "--slot", "BREVO_API_KEY",
                "--candidate-file", str(candidate))
        check("stage", p.returncode == 0 and "state=staged" in p.stdout, p.stderr)
        check("staged file keeps old active + _NEXT",
              f"BREVO_API_KEY='{OLD}'" in env.read_text()
              and f"BREVO_API_KEY_NEXT='{NEW}'" in env.read_text())
        check("env file mode 0600", oct(env.stat().st_mode & 0o777) == "0o600")

        # promote gates: no canary, failing canary, stale canary, wrong slot
        before = env.read_bytes()
        p = run(ROTATION, "promote", "--env-file", str(env), "--slot", "BREVO_API_KEY",
                "--canary-file", str(d / "absent.json"))
        check("promote without canary refused", p.returncode == 1 and env.read_bytes() == before)
        canary(canary_file, result="fail")
        p = run(ROTATION, "promote", "--env-file", str(env), "--slot", "BREVO_API_KEY",
                "--canary-file", str(canary_file))
        check("promote with failing canary refused", p.returncode == 1 and env.read_bytes() == before)
        canary(canary_file, age_sec=3600)
        p = run(ROTATION, "promote", "--env-file", str(env), "--slot", "BREVO_API_KEY",
                "--canary-file", str(canary_file))
        check("promote with stale canary refused", p.returncode == 1 and env.read_bytes() == before)
        canary(canary_file, slot="SCALEWAY_SECRET_KEY")
        p = run(ROTATION, "promote", "--env-file", str(env), "--slot", "BREVO_API_KEY",
                "--canary-file", str(canary_file))
        check("promote with wrong-slot canary refused", p.returncode == 1 and env.read_bytes() == before)

        canary(canary_file)
        p = run(ROTATION, "promote", "--env-file", str(env), "--slot", "BREVO_API_KEY",
                "--canary-file", str(canary_file))
        text = env.read_text()
        check("promote", p.returncode == 0 and "state=promoted" in p.stdout, p.stderr)
        check("promoted: new active, old in _PREV, _NEXT gone",
              f"BREVO_API_KEY='{NEW}'" in text
              and f"BREVO_API_KEY_PREV='{OLD}'" in text
              and "_NEXT" not in text)

        # rollback from promoted restores the old value exactly
        p = run(ROTATION, "rollback", "--env-file", str(env), "--slot", "BREVO_API_KEY")
        text = env.read_text()
        check("rollback restores old, slots gone",
              p.returncode == 0 and f"BREVO_API_KEY='{OLD}'" in text
              and "_PREV" not in text and "_NEXT" not in text, p.stderr)
        p = run(ROTATION, "rollback", "--env-file", str(env), "--slot", "BREVO_API_KEY")
        check("rollback at rest refused", p.returncode == 1)

        # full cycle again, ending in verify (old value dropped)
        run(ROTATION, "stage", "--env-file", str(env), "--slot", "BREVO_API_KEY",
            "--candidate-file", str(candidate))
        canary(canary_file)
        run(ROTATION, "promote", "--env-file", str(env), "--slot", "BREVO_API_KEY",
            "--canary-file", str(canary_file))
        canary(canary_file)
        p = run(ROTATION, "verify", "--env-file", str(env), "--slot", "BREVO_API_KEY",
                "--canary-file", str(canary_file))
        text = env.read_text()
        check("verify drops _PREV, new stays active",
              p.returncode == 0 and "state=verified" in p.stdout
              and f"BREVO_API_KEY='{NEW}'" in text and "_PREV" not in text, p.stderr)

        # --- stage negatives ---
        write0600(candidate, f"BREVO_API_KEY_NEXT='{NEW}'\n")  # equals active now
        p = run(ROTATION, "stage", "--env-file", str(env), "--slot", "BREVO_API_KEY",
                "--candidate-file", str(candidate))
        check("stage no-op candidate refused", p.returncode == 1)
        write0600(candidate, f"BREVO_API_KEY_NEXT='{OTHER}'\nEXTRA_KEY='{OTHER}'\n")
        p = run(ROTATION, "stage", "--env-file", str(env), "--slot", "BREVO_API_KEY",
                "--candidate-file", str(candidate))
        check("stage multi-key candidate refused", p.returncode == 1)
        write0600(candidate, "BREVO_API_KEY_NEXT=''\n")
        p = run(ROTATION, "stage", "--env-file", str(env), "--slot", "BREVO_API_KEY",
                "--candidate-file", str(candidate))
        check("stage empty candidate refused", p.returncode == 1)

        # strict parsing: CR, duplicates, both slots, wide mode
        write0600(env, f"BREVO_API_KEY='{OLD}'\r\n")
        p = run(ROTATION, "status", "--env-file", str(env), "--slot", "BREVO_API_KEY")
        check("CR env refused", p.returncode == 1)
        write0600(env, f"BREVO_API_KEY='{OLD}'\nBREVO_API_KEY='{NEW}'\n")
        p = run(ROTATION, "status", "--env-file", str(env), "--slot", "BREVO_API_KEY")
        check("duplicate key refused", p.returncode == 1)
        write0600(env, f"BREVO_API_KEY='{OLD}'\nBREVO_API_KEY_NEXT='{NEW}'\nBREVO_API_KEY_PREV='{OTHER}'\n")
        p = run(ROTATION, "status", "--env-file", str(env), "--slot", "BREVO_API_KEY")
        check("both slots refused as ambiguous", p.returncode == 1)
        write0600(env, f"BREVO_API_KEY='{OLD}'\n")
        os.chmod(env, 0o644)
        p = run(ROTATION, "status", "--env-file", str(env), "--slot", "BREVO_API_KEY")
        check("wide-mode env refused", p.returncode == 1)
        os.chmod(env, 0o600)

        # --- environ drift ---
        write0600(env, f"BREVO_API_KEY='{NEW}'\nPUBLIC_ORIGIN='https://rout.be'\n")
        environ = d / "environ"
        environ.write_bytes(
            f"BREVO_API_KEY={NEW}\x00PUBLIC_ORIGIN=https://rout.be\x00PATH=/usr/bin\x00".encode())
        p = run(DRIFT, "--env-file", str(env), "--environ-file", str(environ),
                "--ignore", "PATH")
        check("drift OK with ignored extra", p.returncode == 0 and "verdict=OK" in p.stdout, p.stdout)
        p = run(DRIFT, "--env-file", str(env), "--environ-file", str(environ))
        check("drift extra without ignore", p.returncode == 1 and "extra=PATH" in p.stdout)
        environ.write_bytes(f"BREVO_API_KEY={OLD}\x00".encode())
        p = run(DRIFT, "--env-file", str(env), "--environ-file", str(environ))
        check("drift changed+missing names only",
              p.returncode == 1 and "changed=BREVO_API_KEY" in p.stdout
              and "missing=PUBLIC_ORIGIN" in p.stdout, p.stdout)
        environ.write_bytes(
            f"BREVO_API_KEY={NEW}\x00BREVO_API_KEY={NEW}\x00PUBLIC_ORIGIN=https://rout.be\x00".encode())
        p = run(DRIFT, "--env-file", str(env), "--environ-file", str(environ))
        check("drift duplicate environ key", p.returncode == 1 and "duplicates=BREVO_API_KEY" in p.stdout)
        # ignore cannot hide a changed secret that is in the env file
        environ.write_bytes(f"BREVO_API_KEY={OLD}\x00PUBLIC_ORIGIN=https://rout.be\x00".encode())
        p = run(DRIFT, "--env-file", str(env), "--environ-file", str(environ),
                "--ignore", "BREVO_API_KEY")
        check("ignore cannot hide changed secret",
              p.returncode == 1 and "changed=BREVO_API_KEY" in p.stdout)

    if failures:
        print(f"rotation_ci FAIL {len(failures)}: {','.join(failures)}")
        return 1
    print("rotation_ci_ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
