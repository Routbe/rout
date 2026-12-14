#!/usr/bin/env bun
/**
 * CI guard for the FAPI 2.0 conformance matrix: validates
 * docs/security/conformance/fapi2-matrix.json against the repository
 * (required areas, evidence files exist, gaps explained, no
 * certification claim). This proves the local rows stay truthful; the
 * OIDF suite itself only runs externally against staging.
 */
import { existsSync, readFileSync } from "node:fs";
import {
  summarizeMatrix,
  validateMatrix,
  type ConformanceMatrix,
} from "../../src/lib/oauth/conformance-matrix";

const path = "docs/security/conformance/fapi2-matrix.json";
const matrix = JSON.parse(readFileSync(path, "utf8")) as ConformanceMatrix;
const problems = validateMatrix(matrix, (p) => existsSync(p));
for (const row of matrix.rows) {
  console.log(
    `${row.status.padEnd(14)} ${row.coverage.padEnd(15)} ${row.area.padEnd(16)} ${row.id}`,
  );
}
console.log(`\n${matrix.plan} (${matrix.variant})`);
console.log(`status: ${JSON.stringify(summarizeMatrix(matrix))} — certificering: ${matrix.certification}`);
if (problems.length > 0) {
  for (const p of problems) console.error(`FAIL ${p}`);
  process.exit(1);
}
console.log("OK matrix is consistent met de repository; externe OIDF-run blijft een aparte, handmatige stap.");
