#!/usr/bin/env bun
/**
 * Conformance harness, step 0: evaluate a discovery document against
 * FAPI 2.0 / OIDC expectations before opening the OIDF suite.
 * Usage: bun scripts/conformance/check-discovery.ts [issuer]
 * Default issuer: https://eu-staging.rout.be (never run plans against
 * production; this read-only check is safe anywhere).
 * Exit 1 only on hard failures; gaps are the known roadmap.
 */
import { evaluateDiscovery, summarizeFindings } from "../../src/lib/oauth/conformance-check";

const issuer = (process.argv[2] ?? "https://eu-staging.rout.be").replace(/\/+$/, "");
const url = `${issuer}/.well-known/openid-configuration`;
const res = await fetch(url, { headers: { accept: "application/json" } });
if (!res.ok) {
  console.error(`FAIL discovery ${url}: HTTP ${res.status}`);
  process.exit(1);
}
const meta = (await res.json()) as Record<string, unknown>;
const findings = evaluateDiscovery(meta);
for (const f of findings) {
  console.log(`${f.level.toUpperCase().padEnd(4)} ${f.check}: ${f.detail}`);
}
const s = summarizeFindings(findings);
console.log(`\n${s.pass} pass, ${s.gap} gap, ${s.fail} fail — ${url}`);
process.exit(s.fail > 0 ? 1 : 0);
