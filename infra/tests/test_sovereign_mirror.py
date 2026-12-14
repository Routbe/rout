import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "sovereign-mirror.yml"
SCRIPT = ROOT / "infra" / "scripts" / "sovereign-mirror.sh"


class SovereignMirrorTest(unittest.TestCase):
    def test_workflow_guards(self):
        text = WORKFLOW.read_text()
        self.assertIn("permissions:\n  contents: read", text)
        self.assertIn("environment: sovereign-mirror", text)
        self.assertIn("persist-credentials: false", text)
        self.assertIn("fetch-depth: 0", text)
        self.assertNotIn("pull_request_target", text)
        self.assertNotIn("--force", text)
        # Checkout pinned to a full SHA with a version comment.
        self.assertRegex(text, r"actions/checkout@[0-9a-f]{40} # v\d+\.\d+\.\d+")
        # Execute is opt-in, never the default.
        self.assertIn("default: false", text)
        self.assertIn("SOVEREIGN_MIRROR_ENABLED", text)

    def test_script_guards(self):
        text = SCRIPT.read_text()
        self.assertIn("set -euo pipefail", text)
        self.assertNotIn("push --force", text)
        self.assertNotIn("push -f", text)
        self.assertIn("MIRROR_ALLOWED_HOSTS", text)
        self.assertIn("ssh-keygen -Y sign", text)
        self.assertIn("ls-remote", text)

    def run_script(self, repo: Path, env: dict) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["bash", str(SCRIPT)], cwd=repo, env={**os.environ, **env},
            capture_output=True, text=True, timeout=60)

    def make_repo(self, d: str) -> Path:
        repo = Path(d) / "repo"
        repo.mkdir()
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example"}
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, env=env, check=True)
        (repo / "f.txt").write_text("x")
        subprocess.run(["git", "add", "."], cwd=repo, env=env, check=True)
        subprocess.run(["git", "commit", "-qm", "init"], cwd=repo, env=env, check=True)
        return repo

    def test_dry_run_contacts_no_remote(self):
        with tempfile.TemporaryDirectory() as d:
            repo = self.make_repo(d)
            result = self.run_script(repo, {"MIRROR_WORKDIR": d + "/work"})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("dry-run: no remote contacted", result.stdout)
            self.assertTrue(list((Path(d) / "work").glob("*.bundle")))

    def test_execute_refuses_without_allowlist_or_key(self):
        with tempfile.TemporaryDirectory() as d:
            repo = self.make_repo(d)
            result = self.run_script(repo, {
                "MIRROR_WORKDIR": d + "/work", "MIRROR_EXECUTE": "1",
                "MIRROR_REMOTE_URL": "https://forgejo.example/rout/rout.git",
            })
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("allowlist", result.stderr)


if __name__ == "__main__":
    unittest.main()
