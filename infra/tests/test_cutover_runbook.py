"""Consistency guard: runbook <-> checklist script <-> repo reality.

The exit/cutover runbook is only trustworthy if every gate it names
exists in the checklist, every path it references exists in the repo,
and the checklist stays dry-run-only and fail-closed. These tests
make drift a CI failure instead of a cutover-day surprise.
"""
import importlib.util
import json
import re
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "infra" / "scripts" / "cutover-checklist.py"
RUNBOOK = ROOT / "docs" / "EXIT-CUTOVER-RUNBOOK.md"

spec = importlib.util.spec_from_file_location("cutover_checklist", SCRIPT)
checklist = importlib.util.module_from_spec(spec)
sys.modules["cutover_checklist"] = checklist
spec.loader.exec_module(checklist)

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def full_state(at=NOW):
    return {gid: {"ok": True, "evidence": f"bewijs voor {gid}",
                  "at": at.isoformat()}
            for gid, _p, _h, _d in checklist.GATES}


def run_check(state, now=NOW):
    with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False) as fh:
        json.dump(state, fh)
        path = Path(fh.name)
    try:
        return checklist.check(path, now)
    finally:
        path.unlink()


class RunbookConsistencyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runbook = RUNBOOK.read_text()

    def test_every_gate_id_appears_in_runbook(self):
        for gid, _p, _h, _d in checklist.GATES:
            self.assertIn(f"`{gid}`", self.runbook, gid)

    def test_gate_ids_unique_and_phases_ordered(self):
        ids = [g for g, _p, _h, _d in checklist.GATES]
        self.assertEqual(len(ids), len(set(ids)))
        phases = [checklist.PHASE_ORDER.index(p)
                  for _g, p, _h, _d in checklist.GATES]
        self.assertEqual(phases, sorted(phases))

    def test_every_referenced_path_exists(self):
        self.assertEqual(checklist.verify_refs(ROOT), 0)

    def test_runbook_markdown_links_resolve(self):
        for target in re.findall(r"\]\(([^)]+)\)", self.runbook):
            if target.startswith(("http://", "https://", "#")):
                continue
            resolved = (RUNBOOK.parent / target).resolve()
            self.assertTrue(resolved.is_file(), target)

    def test_runbook_states_hard_thresholds(self):
        for needle in ("replay_lag < 1s", "60s", "3600s", "15 min",
                       "10 min", "> 1%", "99%", "INK-WZY-83648-794",
                       "zonder Octavia", "remote_apply",
                       "--profile pinnacle", "--profile admin",
                       "rout-verify"):
            self.assertIn(needle, self.runbook, needle)

    def test_checklist_is_dry_run_only_by_construction(self):
        source = SCRIPT.read_text()
        for forbidden in ("import socket", "urllib", "requests",
                          "subprocess", "os.system", "--execute"):
            self.assertNotIn(forbidden, source, forbidden)


class GoNoGoTest(unittest.TestCase):
    def test_full_fresh_evidence_is_go(self):
        self.assertEqual(run_check(full_state()), 0)

    def test_missing_gate_is_no_go(self):
        state = full_state()
        del state["ticket-ink"]
        self.assertEqual(run_check(state), 1)

    def test_false_gate_is_no_go(self):
        state = full_state()
        state["credential-delivered"]["ok"] = False
        self.assertEqual(run_check(state), 1)

    def test_stale_lag_evidence_is_no_go(self):
        state = full_state()
        state["logical-replication-lag"]["at"] = (
            NOW - timedelta(hours=2)).isoformat()
        self.assertEqual(run_check(state), 1)

    def test_thin_or_missing_evidence_is_no_go(self):
        state = full_state()
        state["freeze-window-akkoord"]["evidence"] = "ok"
        self.assertEqual(run_check(state), 1)

    def test_unknown_gate_id_is_no_go(self):
        state = full_state()
        state["ticket-inkk"] = state["ticket-ink"]
        self.assertEqual(run_check(state), 1)

    def test_future_evidence_is_no_go(self):
        state = full_state(at=NOW + timedelta(hours=1))
        self.assertEqual(run_check(state), 1)

    def test_naive_timestamp_is_no_go(self):
        state = full_state()
        state["ttl-lowered-60"]["at"] = "2026-12-20T11:00:00"
        self.assertEqual(run_check(state), 1)


if __name__ == "__main__":
    unittest.main()
