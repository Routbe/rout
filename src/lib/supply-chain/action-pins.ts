/**
 * GitHub Actions pinning policy (supply-chain hardening, SLSA-aligned):
 * every external action in .github/workflows must be pinned to a full
 * 40-character commit SHA, never a floating tag or branch. A tag can be
 * moved by the action's owner (or an attacker who compromises the repo)
 * and would silently change the code that runs with CI credentials.
 *
 * The trailing `# vX.Y.Z` comment is required, not decoration: it records
 * which release the SHA belongs to and lets Dependabot's github-actions
 * ecosystem propose SHA+comment updates together.
 *
 * Allowed exceptions, both still immutable or first-party:
 *  - local actions (`uses: ./...`) — code in this repository;
 *  - docker actions pinned by digest (`uses: docker://image@sha256:...`).
 *
 * Pure so the policy is unit-testable; scripts/check-action-pins.ts is
 * the CI entry point that feeds it the workflow files.
 */
export type ActionPinFinding = { file: string; line: number; uses: string; problem: string };

const SHA_PIN = /^[^\s@]+@[0-9a-f]{40}$/;
const VERSION_COMMENT = /#\s*v\d+\.\d+\.\d+/;
const DOCKER_DIGEST = /^docker:\/\/[^\s@]+@sha256:[0-9a-f]{64}$/;

export function checkWorkflowPins(file: string, text: string): ActionPinFinding[] {
  const findings: ActionPinFinding[] = [];
  const lines = text.split("\n");
  lines.forEach((raw, i) => {
    const m = raw.match(/^\s*-?\s*uses:\s*(\S+)\s*(.*)$/);
    if (!m) return;
    const uses = m[1]!;
    const rest = m[2] ?? "";
    if (uses.startsWith("./")) return; // local action, reviewed with this repo
    if (DOCKER_DIGEST.test(uses)) return;
    if (uses.startsWith("docker://")) {
      findings.push({ file, line: i + 1, uses, problem: "docker-action zonder sha256-digest" });
      return;
    }
    if (!SHA_PIN.test(uses)) {
      findings.push({
        file,
        line: i + 1,
        uses,
        problem: "niet gepind op volledige 40-char commit-SHA (zwevende tag/branch)",
      });
      return;
    }
    if (!VERSION_COMMENT.test(rest)) {
      findings.push({
        file,
        line: i + 1,
        uses,
        problem: "SHA-pin zonder `# vX.Y.Z`-commentaar (Dependabot kan dan niet bijwerken)",
      });
    }
  });
  return findings;
}

export function countUses(text: string): number {
  return text.split("\n").filter((l) => /^\s*-?\s*uses:\s*\S+/.test(l)).length;
}
