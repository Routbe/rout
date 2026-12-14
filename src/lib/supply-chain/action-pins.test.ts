import { describe, expect, it } from "vitest";
import { checkWorkflowPins, countUses } from "./action-pins";

const SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1";

describe("action pin policy", () => {
  it("accepts a full SHA pin with version comment", () => {
    const y = `steps:\n  - uses: actions/checkout@${SHA} # v7.0.1\n`;
    expect(checkWorkflowPins("ci.yml", y)).toEqual([]);
    expect(countUses(y)).toBe(1);
  });

  it("rejects floating tags, branches and short SHAs", () => {
    for (const ref of ["v7", "main", "3d3c42e", "v7.0.1"]) {
      const y = `  - uses: actions/checkout@${ref}\n`;
      const f = checkWorkflowPins("ci.yml", y);
      expect(f).toHaveLength(1);
      expect(f[0]!.problem).toContain("40-char");
    }
  });

  it("requires the version comment so Dependabot can update the pin", () => {
    const y = `  - uses: actions/checkout@${SHA}\n`;
    const f = checkWorkflowPins("ci.yml", y);
    expect(f).toHaveLength(1);
    expect(f[0]!.problem).toContain("Dependabot");
  });

  it("allows local actions and digest-pinned docker actions only", () => {
    const ok = `  - uses: ./.github/actions/local\n  - uses: docker://alpine@sha256:${"a".repeat(64)}\n`;
    expect(checkWorkflowPins("ci.yml", ok)).toEqual([]);
    const bad = `  - uses: docker://alpine:3.20\n`;
    expect(checkWorkflowPins("ci.yml", bad)).toHaveLength(1);
  });

  it("reports file and line for every violation", () => {
    const y = `name: x\njobs:\n  a:\n    steps:\n      - uses: oven-sh/setup-bun@v2\n`;
    const f = checkWorkflowPins("ci.yml", y);
    expect(f[0]).toMatchObject({ file: "ci.yml", line: 5, uses: "oven-sh/setup-bun@v2" });
  });
});
