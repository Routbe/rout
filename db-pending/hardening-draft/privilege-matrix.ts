/**
 * Track F privilege matrix — offline PGlite replay, no mocks, no prod.
 *
 * Order is deliberate (negative test first):
 *   1. Replay db/ exactly as the runners do (scripts/formal-rls/replay).
 *   2. BASELINE negatives: prove the holes exist today — forged admin
 *      GUC and empty-GUC-as-system both succeed as rout_app; count
 *      FORCE RLS / TO-public policies / definers (Track D pins).
 *   3. Apply the four .sql.draft files in this folder (never part of
 *      the db/ replay set; production needs numbered migrations).
 *   4. MATRIX: every SECURITY DEFINER function x role EXECUTE, every
 *      table x role DML, plus live forged/empty/member GUC probes per
 *      role. rout_app_public must end at 0/0; rout_app must lose
 *      neon_auth (Better Auth contract); TO-public policies must be 0;
 *      FORCE RLS must cover every policy-bearing table.
 *   5. RESIDUAL pin: forged admin GUC as rout_app still succeeds after
 *      the draft (single login). Asserted as a known-open hole so the
 *      day per-process logins close it, this script goes red and must
 *      be updated in that PR — never silently deleted.
 *
 * Run: bun db-pending/hardening-draft/privilege-matrix.ts
 * Exit 0 = all assertions hold. Prints a JSON summary line.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { replayDb } from "../../scripts/formal-rls/replay";

const HERE = dirname(fileURLToPath(import.meta.url));
const ADMIN = "03340000-0000-4000-8000-0000000000a1";
const MEMBER = "03340000-0000-4000-8000-0000000000a2";
const ROLES = ["rout_app", "rout_app_public", "rout_auth", "rout_system"] as const;

let failures = 0;
function check(name: string, ok: boolean, detail = "") {
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? ` — ${detail}` : ""}`);
  if (!ok) failures++;
}

const db = await replayDb();
await db.exec(`
  insert into public.users (id, email) values
    ('${ADMIN}', 'admin-hardening@example.test'),
    ('${MEMBER}', 'member-hardening@example.test')
  on conflict (id) do nothing;
  insert into public.user_roles (user_id, role) values ('${ADMIN}', 'admin')
  on conflict (user_id, role) do nothing;
`);

/** Probe rout_any_admin() as `role` with GUC `caller` (null = empty). */
async function probe(role: string, caller: string | null): Promise<string> {
  await db.exec(`begin; set local role ${role};`);
  try {
    if (caller) {
      await db.query("select set_config('rout.current_user_id', $1, true)", [caller]);
    }
    await db.query("select public.rout_any_admin() as ok");
    await db.exec("commit;");
    return "ok";
  } catch (e) {
    await db.exec("rollback;").catch(() => undefined);
    return (e as { code?: string }).code ?? "error";
  }
}

async function scalar(sql: string): Promise<number> {
  const rows = (await db.query<{ n: number }>(sql)).rows;
  return Number(rows[0]!.n);
}

// ---- 1. Baseline negatives (holes proven before any draft SQL) ----
check("baseline: honest member GUC refused", (await probe("rout_app", MEMBER)) === "42501");
check("baseline HOLE: forged admin GUC as rout_app succeeds",
  (await probe("rout_app", ADMIN)) === "ok");
check("baseline HOLE: empty GUC as rout_app = system",
  (await probe("rout_app", null)) === "ok");

const baseDefiners = await scalar(`
  select count(*)::int n from pg_proc p
  join pg_namespace n on n.oid = p.pronamespace
  where p.prosecdef and n.nspname in ('public','vault_enclave')`);
const baseForce = await scalar(`
  select count(*)::int n from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  where c.relkind in ('r','p') and c.relforcerowsecurity
    and n.nspname in ('public','neon_auth','vault_enclave','storage')`);
const baseToPublic = await scalar(`
  select count(*)::int n from pg_policies where roles = '{public}'`);
const baseTables = await scalar(`
  select count(*)::int n from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  where c.relkind in ('r','p')
    and n.nspname in ('public','neon_auth','vault_enclave','storage')`);
console.log(`baseline: definers=${baseDefiners} forceRLS=${baseForce} toPublicPolicies=${baseToPublic} tables=${baseTables}`);
check("baseline pin: 598 definers (Track D)", baseDefiners === 598, `${baseDefiners}`);
check("baseline pin: FORCE RLS 7 (Track D)", baseForce === 7, `${baseForce}`);
check("baseline pin: 173 TO-public policies (Track D)", baseToPublic === 173, `${baseToPublic}`);

// ---- 2. Apply draft hardening (replay only) ----
for (const f of [
  "01-roles-and-definer-execute.sql.draft",
  "02-force-rls-and-policy-roles.sql.draft",
  "03-betterauth-contract.sql.draft",
  "04-empty-guc-system.sql.draft",
]) {
  await db.exec(readFileSync(join(HERE, f), "utf8"));
  console.log(`applied draft ${f}`);
}

// ---- 3. Privilege matrix: definers x roles, tables x roles ----
const matrix: Record<string, { definerExecute: number; tableDml: number }> = {};
for (const role of ROLES) {
  const definerExecute = await scalar(`
    select count(*)::int n from pg_proc p
    join pg_namespace n on n.oid = p.pronamespace
    where p.prosecdef and n.nspname in ('public','vault_enclave')
      and has_function_privilege('${role}', p.oid, 'execute')`);
  const tableDml = await scalar(`
    select count(*)::int n from pg_class c
    join pg_namespace n on n.oid = c.relnamespace
    where c.relkind in ('r','p')
      and n.nspname in ('public','neon_auth','vault_enclave','storage')
      and (has_table_privilege('${role}', c.oid, 'select')
        or has_table_privilege('${role}', c.oid, 'insert')
        or has_table_privilege('${role}', c.oid, 'update')
        or has_table_privilege('${role}', c.oid, 'delete'))`);
  matrix[role] = { definerExecute, tableDml };
  console.log(`matrix ${role}: definerExecute=${definerExecute}/${baseDefiners} tableDml=${tableDml}/${baseTables}`);
}

check("rout_app_public executes 0 definers", matrix.rout_app_public!.definerExecute === 0);
check("rout_app_public has DML on 0 tables", matrix.rout_app_public!.tableDml === 0);
check("rout_app_public not member of privileged roles",
  (await scalar(`
    select count(*)::int n from pg_auth_members m
    join pg_roles g on g.oid = m.roleid
    join pg_roles u on u.oid = m.member
    where u.rolname = 'rout_app_public'
      and g.rolname in ('rout_app','rout_auth','rout_system')`)) === 0);

// Better Auth contract: rout_app out of neon_auth, rout_auth keeps its six.
const appNeonAuth = await scalar(`
  select count(*)::int n from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'neon_auth' and c.relkind in ('r','p')
    and has_table_privilege('rout_app', c.oid, 'select')`);
const authNeonAuth = await scalar(`
  select count(*)::int n from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'neon_auth' and c.relkind in ('r','p')
    and has_table_privilege('rout_auth', c.oid, 'select')`);
check("contract: rout_app neon_auth select = 0 tables", appNeonAuth === 0, `${appNeonAuth}`);
check("contract: rout_auth keeps neon_auth select (6 adapter tables)",
  authNeonAuth === 6, `${authNeonAuth}`);

// RLS: TO-public gone; FORCE covers every policy-bearing table.
const toPublicAfter = await scalar(
  `select count(*)::int n from pg_policies where roles = '{public}'`);
const policyTables = await scalar(`
  select count(distinct c.oid)::int n from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  join pg_policy pol on pol.polrelid = c.oid
  where c.relkind in ('r','p')
    and n.nspname in ('public','neon_auth','vault_enclave','storage')`);
const forceAfter = await scalar(`
  select count(*)::int n from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  where c.relkind in ('r','p') and c.relforcerowsecurity
    and n.nspname in ('public','neon_auth','vault_enclave','storage')`);
const noPolicyTables = baseTables - policyTables;
console.log(`rls: toPublic ${baseToPublic}->${toPublicAfter} force ${baseForce}->${forceAfter} policyTables=${policyTables} noPolicyBlockers=${noPolicyTables}`);
check("TO-public policies = 0 after draft", toPublicAfter === 0);
check("FORCE RLS covers every policy-bearing table", forceAfter >= policyTables,
  `${forceAfter} >= ${policyTables}`);

// ---- 4. Live GUC probes per role after draft ----
check("rout_app_public forged admin GUC -> 42501",
  (await probe("rout_app_public", ADMIN)) === "42501");
check("rout_app_public empty GUC -> 42501",
  (await probe("rout_app_public", null)) === "42501");
check("rout_app_public member GUC -> 42501",
  (await probe("rout_app_public", MEMBER)) === "42501");
check("rout_auth forged admin GUC -> 42501",
  (await probe("rout_auth", ADMIN)) === "42501");
check("rout_auth empty GUC -> 42501",
  (await probe("rout_auth", null)) === "42501");
check("rout_app honest member GUC still 42501",
  (await probe("rout_app", MEMBER)) === "42501");

// Exemplar source: empty branch must consult the login, not fall through.
const src = (await db.query<{ s: string }>(
  `select pg_get_functiondef('public.rout_any_admin()'::regprocedure) as s`)).rows[0]!.s;
check("rout_any_admin empty-GUC branch checks rout_system_caller()",
  src.includes("rout_system_caller()"));

// ---- 5. Residual pin (known open until per-process logins) ----
const residual = await probe("rout_app", ADMIN);
check("RESIDUAL PIN: forged admin GUC as rout_app still succeeds (single login)",
  residual === "ok", `got ${residual}; if this fails the hole closed — update this pin in that PR`);

console.log(JSON.stringify({
  baseline: { definers: baseDefiners, forceRLS: baseForce, toPublic: baseToPublic, tables: baseTables },
  after: { forceRLS: forceAfter, toPublic: toPublicAfter, policyTables, noPolicyBlockers: noPolicyTables },
  matrix,
}));
await db.close();
process.exit(failures === 0 ? 0 : 1);
