#!/usr/bin/env python3
"""Validator + drift-audit tests, incl. negative mutations. Stdlib unittest.

Run: python3 -m unittest discover -s tests -v   (from bundle root)
"""
import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from drift_audit import audit_snapshot, expected_snapshot, load_policy, summarize  # noqa: E402
from validate_policy import validate  # noqa: E402

POLICY = load_policy(ROOT / "policy" / "repos.json")


def mutated(fn):
    p = copy.deepcopy(POLICY)
    fn(p)
    return validate(p)


class TestPolicyValid(unittest.TestCase):
    def test_policy_valid(self):
        self.assertEqual(validate(POLICY), [])

    def test_exactly_13_repos(self):
        self.assertEqual(len(POLICY["repos"]), 13)


class TestNegativeMutations(unittest.TestCase):
    """Each mutation must make the validator fail (negative proof)."""

    def assert_invalid(self, fn):
        self.assertTrue(mutated(fn), "mutation was not caught")

    def test_bypass_actor(self):
        self.assert_invalid(lambda p: p["defaults"]["rulesets"]["main"].update(
            bypass_actors=[{"actor_id": 1}]))

    def test_tag_bypass_actor(self):
        self.assert_invalid(lambda p: p["defaults"]["rulesets"]["release_tags"].update(
            bypass_actors=[{"actor_id": 1}]))

    def test_signed_commits_off(self):
        self.assert_invalid(lambda p: p["defaults"]["rulesets"]["main"]["rules"].update(
            required_signatures=False))

    def test_force_push_allowed(self):
        self.assert_invalid(lambda p: p["defaults"]["rulesets"]["main"]["rules"].update(
            non_fast_forward=False))

    def test_zero_reviews(self):
        self.assert_invalid(lambda p: p["defaults"]["rulesets"]["main"]["rules"]
                            ["pull_request"].update(required_approving_review_count=0))

    def test_codeowner_review_off(self):
        self.assert_invalid(lambda p: p["defaults"]["rulesets"]["main"]["rules"]
                            ["pull_request"].update(require_code_owner_review=False))

    def test_last_push_approval_off(self):
        self.assert_invalid(lambda p: p["defaults"]["rulesets"]["main"]["rules"]
                            ["pull_request"].update(require_last_push_approval=False))

    def test_stale_review_dismiss_off(self):
        self.assert_invalid(lambda p: p["defaults"]["rulesets"]["main"]["rules"]
                            ["pull_request"].update(dismiss_stale_reviews_on_push=False))

    def test_non_strict_checks(self):
        self.assert_invalid(lambda p: p["defaults"]["rulesets"]["main"]["rules"]
                            ["required_status_checks"].update(
                                strict_required_status_checks_policy=False))

    def test_actions_write_default(self):
        self.assert_invalid(lambda p: p["defaults"]["actions"].update(
            default_workflow_permissions="write"))

    def test_actions_can_approve(self):
        self.assert_invalid(lambda p: p["defaults"]["actions"].update(
            can_approve_pull_request_reviews=True))

    def test_unpinned_actions(self):
        self.assert_invalid(lambda p: p["defaults"]["actions"]["workflow_requirements"].update(
            pin_actions_to_full_commit_sha=False))

    def test_persist_credentials(self):
        self.assert_invalid(lambda p: p["defaults"]["actions"]["workflow_requirements"].update(
            persist_credentials=True))

    def test_push_protection_off(self):
        self.assert_invalid(lambda p: p["defaults"]["security"].update(
            secret_scanning_push_protection="disabled"))

    def test_validity_checks_off(self):
        self.assert_invalid(lambda p: p["defaults"]["security"].update(
            secret_scanning_validity_checks="disabled"))

    def test_cooldown_zero(self):
        self.assert_invalid(lambda p: p["defaults"]["security"].update(
            dependabot_cooldown_days=0))

    def test_wiki_on(self):
        self.assert_invalid(lambda p: p["defaults"]["features"].update(has_wiki=True))

    def test_create_repos_now(self):
        self.assert_invalid(lambda p: p["github_mirror"].update(create_repos_now=True))

    def test_extra_repo(self):
        self.assert_invalid(lambda p: p["repos"].append(dict(p["repos"][0], name="rout-extra")))

    def test_missing_repo(self):
        self.assert_invalid(lambda p: p["repos"].pop())

    def test_renamed_repo(self):
        self.assert_invalid(lambda p: p["repos"][0].update(name="rout-specs"))

    def test_bad_licence(self):
        self.assert_invalid(lambda p: p["repos"][2].update(licence_spdx="MIT"))

    def test_core_licence_changed(self):
        self.assert_invalid(lambda p: p["repos"][2].update(licence_spdx="AGPL-3.0-only"))

    def test_admin_public(self):
        def fn(p):
            for r in p["repos"]:
                if r["name"] == "rout-admin":
                    r["visibility_recommendation"] = "public"
        self.assert_invalid(fn)

    def test_rust_without_cargo_vet(self):
        def fn(p):
            for r in p["repos"]:
                if r["name"] == "rout-core":
                    r["required_status_checks"].remove("cargo-vet")
        self.assert_invalid(fn)

    def test_without_gitleaks_check(self):
        self.assert_invalid(lambda p: p["repos"][0]["required_status_checks"].remove("gitleaks"))


class TestDriftAudit(unittest.TestCase):
    def test_compliant_fixture_zero_drift(self):
        snap = json.loads((ROOT / "tests/fixtures/compliant.json").read_text())
        self.assertEqual(audit_snapshot(POLICY, snap), [])

    def test_drifted_fixture_known_drift(self):
        snap = json.loads((ROOT / "tests/fixtures/drifted.json").read_text())
        findings = audit_snapshot(POLICY, snap)
        controls = {(f["repo"], f["control"]) for f in findings}
        self.assertEqual(len(findings), 9)
        self.assertIn(("rout-core", "rulesets.main.bypass_actors"), controls)
        self.assertIn(("rout-admin", "visibility"), controls)
        self.assertIn(("rout-mail", "actions.can_approve_pull_request_reviews"), controls)

    def test_missing_repos_are_not_created_not_drift(self):
        findings = audit_snapshot(POLICY, {"repos": []})
        self.assertEqual(summarize(findings), {"NOT_CREATED": 13})

    def test_missing_field_is_unverified_never_pass(self):
        snap = {"repos": [expected_snapshot(POLICY, r) for r in POLICY["repos"]]}
        del snap["repos"][0]["security"]["secret_scanning"]
        findings = audit_snapshot(POLICY, snap)
        self.assertEqual([(f["repo"], f["status"]) for f in findings],
                         [("rout-spec", "UNVERIFIED")])

    def test_live_rout_snapshot_has_known_gaps(self):
        """Real Routbe/rout state 2026-12-29 audited against rout-core policy shape."""
        snap = json.loads((ROOT / "tests/fixtures/rout-live-20261229.json").read_text())
        core = [r for r in POLICY["repos"] if r["name"] == "rout-core"][0]
        from drift_audit import audit_repo
        findings = audit_repo(POLICY, core, snap["repos"][0])
        controls = {f["control"] for f in findings}
        # Known live gaps (probe 2026-12-29): no code-owner/last-push review,
        # 0 approving reviews, unsigned release tags, projects on,
        # merge/rebase allowed, no auto-delete, validity checks off.
        for expected in (
                "rulesets.main.rules.pull_request.require_code_owner_review",
                "rulesets.main.rules.pull_request.require_last_push_approval",
                "rulesets.main.rules.pull_request.required_approving_review_count",
                "rulesets.release_tags.rules.required_signatures",
                "features.has_projects", "merge.allow_merge_commit",
                "merge.delete_branch_on_merge",
                "security.secret_scanning_validity_checks"):
            self.assertIn(expected, controls)
        # Known live strengths must NOT be flagged:
        for strong in ("rulesets.main.bypass_actors",
                       "rulesets.main.rules.required_signatures",
                       "rulesets.main.rules.required_linear_history",
                       "security.secret_scanning_push_protection"):
            self.assertNotIn(strong, controls)


if __name__ == "__main__":
    unittest.main()
