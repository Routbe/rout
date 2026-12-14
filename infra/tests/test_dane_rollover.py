import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "dane_rollover", ROOT / "infra" / "scripts" / "dane_rollover.py")
dane = importlib.util.module_from_spec(spec)
sys.modules["dane_rollover"] = dane
spec.loader.exec_module(dane)

OLD = "a" * 64
NEW = "b" * 64


def state(**kw):
    base = dict(published={OLD}, propagated={OLD},
                serving={"mx1": OLD, "mx2": OLD}, ttl=3600)
    base.update(kw)
    return dane.RolloverState(**base)


class DaneRolloverTest(unittest.TestCase):
    def test_happy_path_publish_propagate_switch_remove(self):
        s = state()
        s.publish_new(NEW, now=1000.0)
        # Switching before propagation is the EarlySwitch mutant: refused.
        with self.assertRaises(dane.RolloverRefused):
            s.switch_node("mx1", NEW)
        self.assertFalse(s.propagation_ready(1000.0 + 3600, [{OLD, NEW}, {OLD, NEW}]))
        self.assertTrue(s.propagation_ready(1000.0 + 3600 + 300, [{OLD, NEW}, {OLD, NEW}]))
        self.assertFalse(s.propagation_ready(1000.0 + 3900, [{OLD, NEW}, {OLD}]))
        s.observe_propagation({OLD, NEW})
        s.switch_node("mx1", NEW)
        # Removing old while mx2 still serves it is EarlyRemove: refused.
        with self.assertRaises(dane.RolloverRefused):
            s.remove_tlsa(OLD)
        s.switch_node("mx2", NEW)
        s.remove_tlsa(OLD)
        s.observe_propagation({NEW})
        self.assertEqual(s.published, {NEW})
        s.check_invariants()

    def test_rollback_only_while_old_published_and_propagated(self):
        s = state(published={OLD, NEW}, propagated={OLD, NEW},
                  serving={"mx1": NEW, "mx2": OLD}, published_at=0.0)
        s.switch_node("mx1", OLD)  # rollback allowed: old still dual-published
        s.switch_node("mx1", NEW)
        s.switch_node("mx2", NEW)
        s.remove_tlsa(OLD)
        s.observe_propagation({NEW})
        with self.assertRaises(dane.RolloverRefused):
            s.switch_node("mx1", OLD)

    def test_aborted_rollover_cannot_strand_node(self):
        # TLC finding: after abort removes NEW from published, a stale
        # cache may still propagate it; switching must still refuse
        # because the published conjunct fails.
        s = state(published={OLD, NEW}, propagated={OLD, NEW},
                  serving={"mx1": OLD, "mx2": OLD}, published_at=0.0)
        s.remove_tlsa(NEW)
        with self.assertRaises(dane.RolloverRefused):
            s.switch_node("mx1", NEW)

    def test_never_empty_and_only_3_1_1(self):
        s = state()
        with self.assertRaises(dane.RolloverRefused):
            s.remove_tlsa(OLD)
        with self.assertRaises(dane.RolloverRefused):
            dane.TlsaRecord(3, 0, 1, OLD)
        with self.assertRaises(dane.RolloverRefused):
            dane.TlsaRecord(3, 1, 1, "not-hex")
        with self.assertRaises(dane.RolloverRefused):
            s.publish_new("xyz", now=0.0)

    def test_probe_cannot_invent_records(self):
        s = state()
        with self.assertRaises(dane.RolloverRefused):
            s.observe_propagation({OLD, "c" * 64})

    def test_plan_steps_follow_model_order(self):
        s = state()
        plan = dane.plan_rollover(s, NEW, now=0.0, probe_sets=[])
        self.assertEqual([p["step"] for p in plan], ["publish-new", "wait-propagation"])
        s.publish_new(NEW, now=0.0)
        plan = dane.plan_rollover(s, NEW, now=100.0, probe_sets=[{OLD, NEW}] * 2)
        self.assertEqual(plan[0]["step"], "wait-propagation")
        self.assertGreater(plan[0]["wait_seconds"], 0)
        s.observe_propagation({OLD, NEW})
        plan = dane.plan_rollover(s, NEW, now=10000.0, probe_sets=[{OLD, NEW}] * 2)
        self.assertEqual([p["step"] for p in plan], ["switch-node", "switch-node"])
        s.switch_node("mx1", NEW); s.switch_node("mx2", NEW)
        plan = dane.plan_rollover(s, NEW, now=10000.0, probe_sets=[{OLD, NEW}] * 2)
        self.assertEqual([p["step"] for p in plan], ["remove-tlsa"])
        s.remove_tlsa(OLD)
        plan = dane.plan_rollover(s, NEW, now=10000.0, probe_sets=[{NEW}] * 2)
        self.assertEqual(plan[0]["step"], "complete")

    def test_zone_placeholders_refused(self):
        with self.assertRaises(dane.RolloverRefused):
            dane.load_zone(ROOT / "infra" / "dns" / "zone.rout.be.json")
        zone = {"zone": "rout.be", "mx_hosts": [
            {"name": "mx1.rout.be", "tlsa": [
                {"usage": 3, "selector": 1, "matching": 1, "cert_sha256": OLD}]}]}
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "zone.json"
            p.write_text(json.dumps(zone))
            self.assertEqual(dane.load_zone(p)["zone"], "rout.be")


if __name__ == "__main__":
    unittest.main()
