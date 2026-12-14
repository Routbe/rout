#!/usr/bin/env bun
/**
 * CI guard: every external GitHub Action must be pinned to a full
 * 40-char commit SHA with a `# vX.Y.Z` comment (see
 * src/lib/supply-chain/action-pins.ts). No dependencies, runs before
 * install. Exit 1 on any floating tag/branch.
 */
import { readdirSync, readFileSync } from "node:fs";
import { checkWorkflowPins, countUses } from "../src/lib/supply-chain/action-pins";

const dir = ".github/workflows";
let total = 0;
const findings = [];
for (const name of readdirSync(dir).filter((f) => /\.ya?ml$/.test(f)).sort()) {
  const text = readFileSync(`${dir}/${name}`, "utf8");
  total += countUses(text);
  findings.push(...checkWorkflowPins(`${dir}/${name}`, text));
}
if (findings.length > 0) {
  for (const f of findings) console.error(`FAIL ${f.file}:${f.line} ${f.uses} — ${f.problem}`);
  console.error(`\n${findings.length} ongepinde action(s) van ${total} uses. Pin op de volledige commit-SHA van de release, met # vX.Y.Z-commentaar.`);
  process.exit(1);
}
console.log(`OK ${total} action-uses, allemaal gepind op volledige commit-SHA met versiecommentaar.`);
