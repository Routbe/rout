#!/usr/bin/env node
/**
 * db-audit — offline auditor for the db/0334 schema snapshot.
 *
 * Zero dependencies, no database connection, no secret access. It reads
 * db/schema.snapshot.json (the committed replay snapshot) plus the explicit
 * per-table domain registry in classification.json and reports:
 *
 *   - every one of the 285 tables classified into exactly one target
 *     database domain: identity (db-identity), public (db-public) or
 *     audit (db-audit). A table missing from the registry, or a registry
 *     entry with no table, is a hard failure — new tables can never be
 *     silently classified by a keyword default.
 *   - cross-domain foreign keys: the joins/FKs that a physical
 *     identity/public/audit split would have to replace with outbox/API
 *     flows. Unqualified REFERENCES targets (e.g. vault_enclave tables
 *     referencing `users`) resolve to the unique snapshot table with that
 *     name; zero or multiple candidates are reported as unresolved, never
 *     guessed.
 *   - RLS posture: FORCE ROW LEVEL SECURITY missing, RLS disabled,
 *     RLS enabled with zero policies (deny-all for non-owners), and
 *     policies granted TO public (roles includes "public": every present
 *     and future login role, not just rout_app).
 *   - SECURITY DEFINER posture (598 at 0334): how many definers take the
 *     caller from the app-set GUC rout.current_user_id, how many treat an
 *     empty context as the trusted system/cron path
 *     (`rout_current_user_id() is not null and ...` guards), and how many
 *     decide admin-ness from that same forgeable GUC
 *     (rout_caller_is_admin). This is a measurement, not a fix: while
 *     public and admin share the rout_app login, any SQL execution as
 *     rout_app can set the GUC to an admin UUID or clear it to become
 *     "system". src/test/db-audit-forged-admin-guc.test.ts proves that
 *     on a real replay; closing it needs per-process logins/roles.
 *   - sensitivity flags on public-domain tables (email/phone/IBAN/secret/
 *     token-shaped columns): db-public is supposed to hold zero PII/auth
 *     material, so every hit is a split blocker to move or seal, listed
 *     by table and column name only.
 *
 * Usage:
 *   node tools/db-audit/audit.mjs            # markdown report to stdout
 *   node tools/db-audit/audit.mjs --json     # machine-readable report
 *   node tools/db-audit/audit.mjs --check    # exit 1 on registry drift or
 *                                            # any pinned 0334 count moving
 *
 * --check pins are the measured 0334 numbers. When a migration moves one,
 * update the pin in the same PR and say why in the PR body; never lower a
 * pin to make a red gate green without that explanation.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const DOMAINS = ["identity", "public", "audit"];

/** Measured at db/0334 (main fefc7ca). See header: pins move only with a reason. */
export const PINNED_0334 = {
  tables: 285,
  identity: 183,
  public: 81,
  audit: 21,
  foreignKeys: 274,
  crossDomainForeignKeys: 89,
  rlsEnabled: 272,
  forceRls: 7,
  forceRlsMissing: 278,
  rlsDisabled: 13,
  rlsNoPolicies: 85,
  policies: 369,
  policiesToPublic: 173,
  policiesToPublicTables: 119,
  definers: 598,
  definersPublic: 515,
  definersVaultEnclave: 83,
  definersGucCaller: 254,
  definersEmptyContextSystem: 140,
  definersAdminFromGuc: 145,
};

const SENSITIVE_COLUMN =
  /(^|_)(email|phone|iban|secret|password|passwd|token|api_key|access_token|refresh_token|client_secret)(_|$)|email|phone_number/i;

const GUARD_MARKER =
  /rout_current_user_id|caller_user_id|auth\.uid|anon_caller|current_app_user_id|rout_identity_account_visible|rout_purge_due|rout_booking_ledger_caller|rout_recovery_caller_admin|rout_oauth_can_manage|rout_ws_support_manager|rout_ws_group_manager|rout_caller|rout_require|rout_workspace_role|vault_enclave\.caller|anon_stepup/i;

function countBy(items, keyFn) {
  const out = {};
  for (const item of items) {
    const k = keyFn(item);
    out[k] = (out[k] ?? 0) + 1;
  }
  return Object.fromEntries(Object.entries(out).sort(([a], [b]) => a.localeCompare(b)));
}

function parseFkTarget(def, tablesByName) {
  const m = /REFERENCES\s+("[^"]+"|[A-Za-z_][\w$]*)(?:\.("[^"]+"|[A-Za-z_][\w$]*))?/i.exec(def);
  if (!m) return null;
  const unquote = (s) => s.replace(/^"|"$/g, "");
  if (m[2]) return `${unquote(m[1])}.${unquote(m[2])}`;
  const candidates = tablesByName.get(unquote(m[1])) ?? [];
  return candidates.length === 1 ? candidates[0] : `?.${unquote(m[1])}`;
}

export function auditSnapshot(snapshot, classification) {
  const registry = classification.tables ?? {};
  const tables = snapshot.tables ?? [];
  const keyOf = (t) => `${t.schema}.${t.name}`;
  const tableKeys = new Set(tables.map(keyOf));

  const unclassified = tables.filter((t) => !(keyOf(t) in registry)).map(keyOf).sort();
  const staleRegistry = Object.keys(registry).filter((k) => !tableKeys.has(k)).sort();
  const invalidDomain = Object.entries(registry)
    .filter(([, v]) => !DOMAINS.includes(v))
    .map(([k, v]) => `${k}=${v}`)
    .sort();

  const domainOf = (key) => registry[key] ?? "unclassified";
  const byDomain = countBy(tables, (t) => domainOf(keyOf(t)));
  const bySchema = countBy(tables, (t) => t.schema);

  // --- foreign keys / cross-domain joins ---------------------------------
  const tablesByName = new Map();
  for (const t of tables) {
    const list = tablesByName.get(t.name) ?? [];
    list.push(keyOf(t));
    tablesByName.set(t.name, list);
  }
  const foreignKeys = [];
  for (const t of tables) {
    for (const c of t.constraints ?? []) {
      if (c.kind !== "f") continue;
      const target = parseFkTarget(c.def, tablesByName);
      foreignKeys.push({
        from: keyOf(t),
        fromDomain: domainOf(keyOf(t)),
        to: target,
        toDomain: target && tableKeys.has(target) ? domainOf(target) : "unresolved",
        constraint: c.name,
        def: c.def,
      });
    }
  }
  const crossDomain = foreignKeys.filter(
    (fk) => fk.toDomain !== "unresolved" && fk.fromDomain !== fk.toDomain,
  );
  const unresolved = foreignKeys.filter((fk) => fk.toDomain === "unresolved");

  // --- RLS / policies ------------------------------------------------------
  const forceRlsTables = tables.filter((t) => t.forceRls).map(keyOf).sort();
  const rlsDisabled = tables.filter((t) => !t.rls).map(keyOf).sort();
  const rlsNoPolicies = tables
    .filter((t) => t.rls && (t.policies ?? []).length === 0)
    .map(keyOf)
    .sort();
  const policies = tables.flatMap((t) =>
    (t.policies ?? []).map((p) => ({ table: keyOf(t), domain: domainOf(keyOf(t)), ...p })),
  );
  const policiesToPublic = policies.filter((p) => (p.roles ?? []).includes("public"));

  // --- sensitivity flags in the public domain ------------------------------
  const publicSensitive = tables
    .filter((t) => domainOf(keyOf(t)) === "public")
    .map((t) => ({
      table: keyOf(t),
      columns: (t.columns ?? []).map((c) => c.name).filter((n) => SENSITIVE_COLUMN.test(n)),
    }))
    .filter((x) => x.columns.length > 0)
    .sort((a, b) => a.table.localeCompare(b.table));

  // --- SECURITY DEFINER functions ------------------------------------------
  const definers = (snapshot.functions ?? []).filter((f) =>
    /SECURITY\s+DEFINER/i.test(f.def),
  );
  const has = (re) => definers.filter((f) => re.test(f.def));
  const definerReport = {
    total: definers.length,
    bySchema: countBy(definers, (f) => f.schema),
    gucCaller: has(/rout_current_user_id\(\)/).length,
    // Guard shape "if caller is not null and <not allowed> then raise":
    // an empty GUC skips the check entirely, i.e. empty context = system.
    emptyContextSystem: has(/rout_current_user_id\(\)\s+is\s+not\s+null/i).length,
    emptyContextSystemNames: has(/rout_current_user_id\(\)\s+is\s+not\s+null/i)
      .map((f) => `${f.schema}.${f.name}`)
      .sort(),
    adminFromGuc: has(/rout_caller_is_admin\(\)/).length,
    vaultCaller: has(/vault_enclave\.caller|caller\(\)/i).length,
    writes: has(/\b(insert into|update\s+(public|vault_enclave|neon_auth)\.|delete from)\b/i).length,
    raises42501: has(/42501/).length,
    noGuardMarker: definers.filter((f) => !GUARD_MARKER.test(f.def)).length,
    searchPathPinned: has(/search_path[^;]*pg_catalog[^;]*pg_temp/i).length,
  };

  return {
    schemaLevel: classification.schemaLevel ?? null,
    tables: {
      total: tables.length,
      byDomain,
      bySchema,
      unclassified,
      staleRegistry,
      invalidDomain,
      registry: Object.fromEntries(
        tables.map((t) => [keyOf(t), domainOf(keyOf(t))]).sort(([a], [b]) => a.localeCompare(b)),
      ),
    },
    foreignKeys: {
      total: foreignKeys.length,
      crossDomain: crossDomain.length,
      crossDomainByPair: countBy(crossDomain, (fk) => `${fk.fromDomain} -> ${fk.toDomain}`),
      crossDomainEdges: crossDomain
        .map(({ from, to, fromDomain, toDomain, constraint }) => ({
          from,
          to,
          fromDomain,
          toDomain,
          constraint,
        }))
        .sort((a, b) => `${a.from} ${a.to}`.localeCompare(`${b.from} ${b.to}`)),
      unresolved: unresolved.map(({ from, to, constraint }) => ({ from, to, constraint })),
    },
    rls: {
      enabled: tables.filter((t) => t.rls).length,
      disabled: rlsDisabled,
      forceRls: forceRlsTables,
      forceRlsMissing: tables.length - forceRlsTables.length,
      enabledNoPolicies: rlsNoPolicies,
      policies: policies.length,
      policiesByRole: countBy(policies, (p) => (p.roles ?? []).join(",")),
      policiesByCommand: countBy(policies, (p) => p.cmd),
      policiesToPublic: policiesToPublic.length,
      policiesToPublicByCommand: countBy(policiesToPublic, (p) => p.cmd),
      policiesToPublicTables: [...new Set(policiesToPublic.map((p) => p.table))].sort(),
      routAppGrantTables: tables.filter((t) => t.grants?.rout_app).length,
    },
    publicSensitive,
    definers: definerReport,
  };
}

export function checkReport(report, pinned = PINNED_0334) {
  const actual = {
    tables: report.tables.total,
    identity: report.tables.byDomain.identity ?? 0,
    public: report.tables.byDomain.public ?? 0,
    audit: report.tables.byDomain.audit ?? 0,
    foreignKeys: report.foreignKeys.total,
    crossDomainForeignKeys: report.foreignKeys.crossDomain,
    rlsEnabled: report.rls.enabled,
    forceRls: report.rls.forceRls.length,
    forceRlsMissing: report.rls.forceRlsMissing,
    rlsDisabled: report.rls.disabled.length,
    rlsNoPolicies: report.rls.enabledNoPolicies.length,
    policies: report.rls.policies,
    policiesToPublic: report.rls.policiesToPublic,
    policiesToPublicTables: report.rls.policiesToPublicTables.length,
    definers: report.definers.total,
    definersPublic: report.definers.bySchema.public ?? 0,
    definersVaultEnclave: report.definers.bySchema.vault_enclave ?? 0,
    definersGucCaller: report.definers.gucCaller,
    definersEmptyContextSystem: report.definers.emptyContextSystem,
    definersAdminFromGuc: report.definers.adminFromGuc,
  };
  const failures = [];
  for (const [k, v] of Object.entries(pinned)) {
    if (v === null || v === undefined) continue;
    if (actual[k] !== v) failures.push(`${k}: pinned ${v}, measured ${actual[k]}`);
  }
  if (report.tables.unclassified.length)
    failures.push(`unclassified tables: ${report.tables.unclassified.join(", ")}`);
  if (report.tables.staleRegistry.length)
    failures.push(`stale registry entries: ${report.tables.staleRegistry.join(", ")}`);
  if (report.tables.invalidDomain.length)
    failures.push(`invalid domains: ${report.tables.invalidDomain.join(", ")}`);
  if (report.foreignKeys.unresolved.length)
    failures.push(
      `unresolved FK targets: ${report.foreignKeys.unresolved.map((f) => `${f.from} -> ${f.to}`).join(", ")}`,
    );
  return { actual, failures };
}

export function renderMarkdown(r) {
  const lines = [];
  lines.push(`# db-audit report — schema level ${r.schemaLevel}`);
  lines.push("");
  lines.push("Generated by `node tools/db-audit/audit.mjs` from `db/schema.snapshot.json`");
  lines.push("+ `tools/db-audit/classification.json`. Offline measurement only; no");
  lines.push("database was contacted and no production state is claimed.");
  lines.push("");
  lines.push("## Classification (285 tables -> identity / public / audit)");
  lines.push("");
  lines.push(`- total: ${r.tables.total}`);
  for (const d of DOMAINS) lines.push(`- ${d}: ${r.tables.byDomain[d] ?? 0}`);
  lines.push(`- by schema: ${Object.entries(r.tables.bySchema).map(([k, v]) => `${k}=${v}`).join(", ")}`);
  lines.push(`- unclassified: ${r.tables.unclassified.length}; stale registry: ${r.tables.staleRegistry.length}`);
  lines.push("");
  for (const d of DOMAINS) {
    const names = Object.entries(r.tables.registry).filter(([, v]) => v === d).map(([k]) => k);
    lines.push(`### ${d} (${names.length})`);
    lines.push("");
    lines.push(names.map((n) => `\`${n}\``).join(", "));
    lines.push("");
  }
  lines.push("## Cross-domain foreign keys (split blockers)");
  lines.push("");
  lines.push(`- foreign keys total: ${r.foreignKeys.total}`);
  lines.push(`- cross-domain: ${r.foreignKeys.crossDomain}`);
  for (const [pair, n] of Object.entries(r.foreignKeys.crossDomainByPair))
    lines.push(`  - ${pair}: ${n}`);
  lines.push(`- unresolved targets: ${r.foreignKeys.unresolved.length}`);
  lines.push("");
  lines.push("| from | domain | to | domain | constraint |");
  lines.push("|---|---|---|---|---|");
  for (const e of r.foreignKeys.crossDomainEdges)
    lines.push(`| \`${e.from}\` | ${e.fromDomain} | \`${e.to}\` | ${e.toDomain} | \`${e.constraint}\` |`);
  lines.push("");
  lines.push("## RLS posture");
  lines.push("");
  lines.push(`- RLS enabled: ${r.rls.enabled}/${r.tables.total}; disabled: ${r.rls.disabled.length} (${r.rls.disabled.map((t) => `\`${t}\``).join(", ")})`);
  lines.push(`- FORCE RLS: ${r.rls.forceRls.length}/${r.tables.total}; missing on ${r.rls.forceRlsMissing} tables (table owner bypasses RLS on those)`);
  lines.push(`  - forced: ${r.rls.forceRls.map((t) => `\`${t}\``).join(", ")}`);
  lines.push(`- RLS enabled, zero policies (deny-all for non-owners): ${r.rls.enabledNoPolicies.length}`);
  lines.push(`- policies: ${r.rls.policies} total; by role ${JSON.stringify(r.rls.policiesByRole)}; by command ${JSON.stringify(r.rls.policiesByCommand)}`);
  lines.push(`- TO public policies: ${r.rls.policiesToPublic} on ${r.rls.policiesToPublicTables.length} tables, by command ${JSON.stringify(r.rls.policiesToPublicByCommand)} — "public" means every login role, present and future, not just rout_app`);
  lines.push(`- tables with direct rout_app grants: ${r.rls.routAppGrantTables}`);
  lines.push("");
  lines.push("## SECURITY DEFINER posture");
  lines.push("");
  lines.push(`- definers: ${r.definers.total} (${Object.entries(r.definers.bySchema).map(([k, v]) => `${k}=${v}`).join(", ")})`);
  lines.push(`- caller taken from app-set GUC rout.current_user_id: ${r.definers.gucCaller}`);
  lines.push(`- empty context = system guard shape: ${r.definers.emptyContextSystem}`);
  lines.push(`- admin decided from that GUC (rout_caller_is_admin): ${r.definers.adminFromGuc}`);
  lines.push(`- writing definers: ${r.definers.writes}; raising 42501: ${r.definers.raises42501}; no guard marker: ${r.definers.noGuardMarker}`);
  lines.push(`- search_path pinned pg_catalog, pg_temp: ${r.definers.searchPathPinned}/${r.definers.total}`);
  lines.push("");
  lines.push("While public and admin share the rout_app login, SQL execution as");
  lines.push("rout_app can forge an admin GUC or clear it to become \"system\".");
  lines.push("Proven on replay in `src/test/db-audit-forged-admin-guc.test.ts`");
  lines.push("(expected-failure gate: it turns red when the fix lands).");
  lines.push("");
  lines.push("## Public-domain tables carrying PII/secret-shaped columns");
  lines.push("");
  lines.push("db-public target is zero PII/auth material; each row is a move-or-seal blocker.");
  lines.push("");
  if (!r.publicSensitive.length) lines.push("- none");
  for (const x of r.publicSensitive) lines.push(`- \`${x.table}\`: ${x.columns.join(", ")}`);
  lines.push("");
  return lines.join("\n");
}

function main(argv) {
  const here = dirname(fileURLToPath(import.meta.url));
  const root = join(here, "..", "..");
  const snapshot = JSON.parse(readFileSync(join(root, "db", "schema.snapshot.json"), "utf8"));
  const classification = JSON.parse(readFileSync(join(here, "classification.json"), "utf8"));
  const report = auditSnapshot(snapshot, classification);
  if (argv.includes("--json")) {
    console.log(JSON.stringify(report, null, 2));
  } else if (!argv.includes("--check")) {
    console.log(renderMarkdown(report));
  }
  if (argv.includes("--check")) {
    const { actual, failures } = checkReport(report);
    console.log(`db-audit check: ${JSON.stringify(actual)}`);
    if (failures.length) {
      for (const f of failures) console.error(`FAIL ${f}`);
      process.exitCode = 1;
    } else {
      console.log("db-audit check: all pinned 0334 counts match, registry exact");
    }
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main(process.argv.slice(2));
}
