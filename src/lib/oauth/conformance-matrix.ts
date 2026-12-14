/**
 * Machine-checkable FAPI 2.0 conformance matrix validation.
 *
 * The matrix (docs/security/conformance/fapi2-matrix.json) maps every
 * requirement area of the OIDF fapi2-security-profile plan to what is
 * proven locally (unit/integration/formal evidence in this repo), what
 * only the external OIDF suite can prove, and what is still a gap.
 * This validator keeps the matrix honest in CI:
 *  - every required area is present exactly once;
 *  - an "implemented" or "partial" row must cite evidence files;
 *  - a "gap"/"partial" row must explain itself in notes;
 *  - nothing may claim certification (only the OIDF grants that);
 *  - evidence/test paths must exist (checked by the caller, which owns
 *    the filesystem; the pure part stays unit-testable).
 */
export type MatrixRow = {
  id: string;
  area: string;
  requirement: string;
  coverage: "local" | "local+external" | "external-only";
  status: "implemented" | "partial" | "gap" | "not-applicable";
  evidence: string[];
  tests: string[];
  notes: string;
};

export type ConformanceMatrix = {
  plan: string;
  variant: string;
  certification: string;
  rows: MatrixRow[];
};

export const REQUIRED_AREAS = [
  "discovery",
  "par",
  "jar",
  "dpop",
  "pkce",
  "client-auth",
  "anti-downgrade",
  "suite-run",
] as const;

const COVERAGES = new Set(["local", "local+external", "external-only"]);
const STATUSES = new Set(["implemented", "partial", "gap", "not-applicable"]);

export function validateMatrix(
  matrix: ConformanceMatrix,
  fileExists: (path: string) => boolean,
): string[] {
  const problems: string[] = [];
  if (!matrix.plan?.includes("fapi2")) problems.push("plan ontbreekt of is geen fapi2-plan");
  if (!/none|geen/i.test(matrix.certification ?? ""))
    problems.push("certification moet expliciet 'none' zijn tot de OIDF certificeert");
  const ids = new Set<string>();
  const areas = new Set<string>();
  for (const row of matrix.rows ?? []) {
    if (ids.has(row.id)) problems.push(`dubbele rij-id: ${row.id}`);
    ids.add(row.id);
    areas.add(row.area);
    if (!COVERAGES.has(row.coverage)) problems.push(`${row.id}: onbekende coverage ${row.coverage}`);
    if (!STATUSES.has(row.status)) problems.push(`${row.id}: onbekende status ${row.status}`);
    if (!row.requirement?.trim()) problems.push(`${row.id}: requirement leeg`);
    if ((row.status === "implemented" || row.status === "partial") && row.evidence.length === 0)
      problems.push(`${row.id}: status ${row.status} zonder bewijsbestanden`);
    if ((row.status === "gap" || row.status === "partial") && !row.notes?.trim())
      problems.push(`${row.id}: status ${row.status} zonder eerlijke notes`);
    if (row.coverage === "external-only" && row.status === "implemented")
      problems.push(`${row.id}: external-only kan lokaal niet 'implemented' claimen`);
    for (const path of [...row.evidence, ...row.tests]) {
      if (!fileExists(path)) problems.push(`${row.id}: bewijsbestand bestaat niet: ${path}`);
    }
    for (const path of row.tests) {
      if (!path.endsWith(".test.ts")) problems.push(`${row.id}: tests-entry is geen testbestand: ${path}`);
    }
  }
  for (const area of REQUIRED_AREAS) {
    if (!areas.has(area)) problems.push(`vereist gebied ontbreekt in matrix: ${area}`);
  }
  return problems;
}

export function summarizeMatrix(matrix: ConformanceMatrix): Record<string, number> {
  const out: Record<string, number> = {};
  for (const row of matrix.rows) out[row.status] = (out[row.status] ?? 0) + 1;
  return out;
}
