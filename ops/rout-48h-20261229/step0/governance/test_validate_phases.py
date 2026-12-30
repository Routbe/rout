#!/usr/bin/env python3
"""Negative + positive tests for validate_phases. Stdlib unittest."""
import copy
import json
import unittest
from pathlib import Path

from validate_phases import validate

HERE = Path(__file__).parent
A = json.loads((HERE / "phase-a-solo-sovereign.json").read_text())
B = json.loads((HERE / "phase-b-multi-maintainer.json").read_text())


def pr(p):
    return p["defaults"]["rulesets"]["main"]["rules"]["pull_request"]


class TestPhases(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(validate(copy.deepcopy(A), copy.deepcopy(B)), [])

    def test_phase_a_review_count_1_is_deadlock_rejected(self):
        a = copy.deepcopy(A)
        pr(a)["required_approving_review_count"] = 1
        self.assertTrue(any("phase-a" in e for e in validate(a, copy.deepcopy(B))))

    def test_phase_b_without_codeowner_rejected(self):
        b = copy.deepcopy(B)
        pr(b)["require_code_owner_review"] = False
        self.assertTrue(any("phase-b" in e for e in validate(copy.deepcopy(A), b)))

    def test_bypass_actor_rejected(self):
        a = copy.deepcopy(A)
        a["defaults"]["rulesets"]["main"]["bypass_actors"] = [{"actor_id": 1}]
        self.assertTrue(validate(a, copy.deepcopy(B)))

    def test_unsigned_rejected(self):
        b = copy.deepcopy(B)
        b["defaults"]["rulesets"]["main"]["rules"]["required_signatures"] = False
        self.assertTrue(validate(copy.deepcopy(A), b))

    def test_extra_diff_outside_review_fields_rejected(self):
        b = copy.deepcopy(B)
        b["defaults"]["merge"]["allow_merge_commit"] = True
        self.assertTrue(any("differ outside" in e
                            for e in validate(copy.deepcopy(A), b)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
