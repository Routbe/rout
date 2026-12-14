import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { summarizeMatrix, validateMatrix, type ConformanceMatrix } from "./conformance-matrix";

const matrix = JSON.parse(
  readFileSync("docs/security/conformance/fapi2-matrix.json", "utf8"),
) as ConformanceMatrix;

describe("fapi2 conformance matrix", () => {
  it("is truthful against the repository: areas present, evidence exists", () => {
    expect(validateMatrix(matrix, (p) => existsSync(p))).toEqual([]);
  });

  it("covers PAR/JAR/DPoP/PKCE/client-auth/anti-downgrade and keeps gaps visible", () => {
    const areas = matrix.rows.map((r) => r.area);
    for (const area of ["par", "jar", "dpop", "pkce", "client-auth", "anti-downgrade"])
      expect(areas).toContain(area);
    const summary = summarizeMatrix(matrix);
    // The external suite run has not happened; the matrix must not
    // pretend otherwise.
    expect(summary["gap"]).toBeGreaterThan(0);
    expect(matrix.rows.find((r) => r.area === "suite-run")?.status).toBe("gap");
  });

  it("rejects an implemented claim without evidence and any certification claim", () => {
    const broken: ConformanceMatrix = {
      ...matrix,
      certification: "certified",
      rows: matrix.rows.map((r) =>
        r.area === "par" ? { ...r, evidence: [] } : r,
      ),
    };
    const problems = validateMatrix(broken, () => true);
    expect(problems.some((p) => p.includes("certification"))).toBe(true);
    expect(problems.some((p) => p.includes("zonder bewijsbestanden"))).toBe(true);
  });
});
