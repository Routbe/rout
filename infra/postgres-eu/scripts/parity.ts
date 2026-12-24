/**
 * EU-PostgreSQL Pad A parity snapshot + compare (docs/POSTGRES-EU-PAD-A.md).
 *
 * Read-only on both sides. A snapshot contains only counts and SHA-256
 * hashes — never row content — so it can travel through CI logs, tickets
 * and custody exports without becoming a data leak.
 *
 *   PARITY_DATABASE_URL=postgresql://... \
 *     bun infra/postgres-eu/scripts/parity.ts snapshot --out source.json
 *   bun infra/postgres-eu/scripts/parity.ts compare source.json target.json
 *
 * Exit codes: 0 = equal, 2 = differences found, 1 = usage/runtime error.
 * The URL travels via the environment, never argv (process lists).
 *
 * Per-table hash: SHA-256 over the sorted per-row SHA-256 hex digests of
 * to_jsonb(row)::text. Sorting the row digests makes the result
 * order-independent (no PK assumption, works for tables without one);
 * duplicate rows still count, because every row contributes one digest.
 * Session GUCs that influence text rendering (timezone, datestyle,
 * intervalstyle, bytea_output, extra_float_digits) are pinned inside the
 * read-only transaction, so a Neon session and a self-hosted session
 * render the same value to the same bytes. Known ceiling: string_agg of
 * 64-byte digests is ~64 MB per million rows in one query; if a table
 * outgrows that, chunk by PK range in a follow-up instead of weakening
 * the hash to a sample.
 */
import { readFileSync, writeFileSync } from "node:fs";
import postgres from "postgres";

export const PARITY_SCHEMAS = ["public", "neon_auth", "vault_enclave", "auth"] as const;

export type TableParity = { rows: number; sha256: string };
export type Snapshot = {
  format: 1;
  takenAt: string;
  serverVersionNum: number;
  tables: Record<string, TableParity>;
  sequences: Record<string, { lastValue: string | null; isCalled: boolean }>;
  schemaMigrations: { count: number; maxFilename: string | null; sha256: string } | null;
  structure: {
    securityDefiners: number;
    policies: number;
    rls: Record<string, { enabled: boolean; forced: boolean }>;
    extensions: Record<string, string>;
  };
  roles: Record<
    string,
    {
      login: boolean;
      superuser: boolean;
      bypassRls: boolean;
      createDb: boolean;
      createRole: boolean;
      replication: boolean;
      inherit: boolean;
      memberOf: string[];
    }
  >;
  audit: { head: string | null; outboxPending: number | null };
};

export function quoteIdent(name: string): string {
  return '"' + name.replaceAll('"', '""') + '"';
}

/** One query per table: row count + order-independent SHA-256. */
export function tableHashSql(schema: string, table: string): string {
  const rel = `${quoteIdent(schema)}.${quoteIdent(table)}`;
  return `
    select count(*)::bigint as rows,
           encode(sha256(convert_to(coalesce(
             string_agg(encode(sha256(convert_to(to_jsonb(t)::text, 'UTF8')), 'hex'),
                        '' order by encode(sha256(convert_to(to_jsonb(t)::text, 'UTF8')), 'hex')),
             ''), 'UTF8')), 'hex') as sha256
    from ${rel} t`;
}

type Sql = ReturnType<typeof postgres>;

async function snapshot(sql: Sql): Promise<Snapshot> {
  return sql.begin("read only", async (tx) => {
    // Pin every GUC that changes text rendering, on both sides alike.
    await tx`select set_config('timezone', 'UTC', true),
                    set_config('datestyle', 'ISO, YMD', true),
                    set_config('intervalstyle', 'iso_8601', true),
                    set_config('bytea_output', 'hex', true),
                    set_config('extra_float_digits', '1', true)`;

    const version = await tx<{ num: number }[]>`
      select current_setting('server_version_num')::int as num`;

    const tableRows = await tx<{ schema: string; table: string }[]>`
      select n.nspname as schema, c.relname as table
      from pg_class c
      join pg_namespace n on n.oid = c.relnamespace
      where c.relkind in ('r', 'p')
        and not c.relispartition
        and n.nspname = any(${[...PARITY_SCHEMAS]})
      order by 1, 2`;
    const tables: Snapshot["tables"] = {};
    for (const { schema, table } of tableRows) {
      const [row] = await tx.unsafe<{ rows: string; sha256: string }[]>(
        tableHashSql(schema, table),
      );
      tables[`${schema}.${table}`] = { rows: Number(row.rows), sha256: row.sha256 };
    }

    const seqRows = await tx<{ schema: string; name: string; last_value: string | null }[]>`
      select schemaname as schema, sequencename as name,
             last_value::text as last_value
      from pg_sequences
      where schemaname = any(${[...PARITY_SCHEMAS]})
      order by 1, 2`;
    const sequences: Snapshot["sequences"] = {};
    for (const s of seqRows) {
      // pg_sequences has no is_called; read it from the sequence itself.
      const [called] = await tx.unsafe<{ is_called: boolean }[]>(
        `select is_called from ${quoteIdent(s.schema)}.${quoteIdent(s.name)}`,
      );
      sequences[`${s.schema}.${s.name}`] = {
        lastValue: s.last_value,
        isCalled: called.is_called,
      };
    }

    let schemaMigrations: Snapshot["schemaMigrations"] = null;
    const [migExists] = await tx<{ reg: string | null }[]>`
      select to_regclass('public.schema_migrations')::text as reg`;
    if (migExists.reg !== null) {
      const [m] = await tx<{ count: string; max: string | null; sha256: string }[]>`
        select count(*)::bigint as count, max(filename) as max,
               encode(sha256(convert_to(coalesce(
                 string_agg(filename || '=' || checksum, E'\n' order by filename), ''),
                 'UTF8')), 'hex') as sha256
        from public.schema_migrations`;
      schemaMigrations = { count: Number(m.count), maxFilename: m.max, sha256: m.sha256 };
    }

    const [definers] = await tx<{ n: string }[]>`
      select count(*)::bigint as n
      from pg_proc p join pg_namespace n on n.oid = p.pronamespace
      where p.prosecdef and n.nspname = any(${[...PARITY_SCHEMAS]})`;
    const [policies] = await tx<{ n: string }[]>`
      select count(*)::bigint as n from pg_policies
      where schemaname = any(${[...PARITY_SCHEMAS]})`;
    const rlsRows = await tx<{ schema: string; table: string; enabled: boolean; forced: boolean }[]>`
      select n.nspname as schema, c.relname as table,
             c.relrowsecurity as enabled, c.relforcerowsecurity as forced
      from pg_class c join pg_namespace n on n.oid = c.relnamespace
      where c.relkind in ('r', 'p') and not c.relispartition
        and n.nspname = any(${[...PARITY_SCHEMAS]})
      order by 1, 2`;
    const rls: Snapshot["structure"]["rls"] = {};
    for (const r of rlsRows) rls[`${r.schema}.${r.table}`] = { enabled: r.enabled, forced: r.forced };
    const extRows = await tx<{ name: string; version: string }[]>`
      select extname as name, extversion as version from pg_extension order by 1`;
    const extensions: Record<string, string> = {};
    for (const e of extRows) extensions[e.name] = e.version;

    const roleRows = await tx<
      {
        name: string;
        login: boolean;
        superuser: boolean;
        bypass: boolean;
        createdb: boolean;
        createrole: boolean;
        replication: boolean;
        inherit: boolean;
        member_of: string[];
      }[]
    >`
      select r.rolname as name, r.rolcanlogin as login, r.rolsuper as superuser,
             r.rolbypassrls as bypass, r.rolcreatedb as createdb,
             r.rolcreaterole as createrole, r.rolreplication as replication,
             r.rolinherit as inherit,
             coalesce(array_agg(g.rolname order by g.rolname)
                        filter (where g.rolname is not null), '{}') as member_of
      from pg_roles r
      left join pg_auth_members m on m.member = r.oid
      left join pg_roles g on g.oid = m.roleid
      where r.rolname like 'rout\\_%'
      group by r.oid
      order by 1`;
    const roles: Snapshot["roles"] = {};
    for (const r of roleRows) {
      roles[r.name] = {
        login: r.login,
        superuser: r.superuser,
        bypassRls: r.bypass,
        createDb: r.createdb,
        createRole: r.createrole,
        replication: r.replication,
        inherit: r.inherit,
        memberOf: r.member_of,
      };
    }

    let head: string | null = null;
    let outboxPending: number | null = null;
    const [auditExists] = await tx<{ reg: string | null }[]>`
      select to_regclass('public.security_audit_logs')::text as reg`;
    if (auditExists.reg !== null) {
      const [h] = await tx<{ head: string | null }[]>`
        select (select current_hash from public.security_audit_logs
                order by id desc limit 1) as head`;
      head = h.head;
    }
    const [outboxExists] = await tx<{ reg: string | null }[]>`
      select to_regclass('public.audit_outbox')::text as reg`;
    if (outboxExists.reg !== null) {
      const [o] = await tx<{ n: string }[]>`
        select count(*)::bigint as n from public.audit_outbox
        where delivered_at is null and dead_at is null`;
      outboxPending = Number(o.n);
    }

    return {
      format: 1 as const,
      takenAt: new Date().toISOString(),
      serverVersionNum: version[0].num,
      tables,
      sequences,
      schemaMigrations,
      structure: {
        securityDefiners: Number(definers.n),
        policies: Number(policies.n),
        rls,
        extensions,
      },
      roles,
      audit: { head, outboxPending },
    };
  });
}

export type CompareResult = { failures: string[]; warnings: string[] };

function diffRecord<T>(
  label: string,
  source: Record<string, T>,
  target: Record<string, T>,
  failures: string[],
  equal: (a: T, b: T) => boolean = (a, b) => JSON.stringify(a) === JSON.stringify(b),
): void {
  for (const key of Object.keys(source).sort()) {
    if (!(key in target)) failures.push(`${label} missing on target: ${key}`);
    else if (!equal(source[key], target[key]))
      failures.push(
        `${label} differs: ${key} source=${JSON.stringify(source[key])} target=${JSON.stringify(target[key])}`,
      );
  }
  for (const key of Object.keys(target).sort()) {
    if (!(key in source)) failures.push(`${label} extra on target: ${key}`);
  }
}

/**
 * Source = Neon (before), target = EU node (after). Everything must be
 * exact, except sequences (target may be ahead, never behind — a restore
 * that reissues IDs is data corruption) and the server version (PG17
 * source to PG18 target is the planned path; reported as a warning).
 */
export function compareSnapshots(source: Snapshot, target: Snapshot): CompareResult {
  const failures: string[] = [];
  const warnings: string[] = [];

  if (source.serverVersionNum !== target.serverVersionNum) {
    warnings.push(
      `server_version_num source=${source.serverVersionNum} target=${target.serverVersionNum} (major upgrade is planned; rehearsal must prove the restore)`,
    );
  }
  diffRecord("table", source.tables, target.tables, failures);
  diffRecord("rls", source.structure.rls, target.structure.rls, failures);
  diffRecord("extension", source.structure.extensions, target.structure.extensions, failures);
  diffRecord("role", source.roles, target.roles, failures);

  for (const [name, s] of Object.entries(source.sequences)) {
    const t = target.sequences[name];
    if (!t) {
      failures.push(`sequence missing on target: ${name}`);
      continue;
    }
    const sv = s.lastValue === null ? null : BigInt(s.lastValue);
    const tv = t.lastValue === null ? null : BigInt(t.lastValue);
    if (sv !== null && (tv === null || tv < sv || (tv === sv && s.isCalled && !t.isCalled))) {
      failures.push(
        `sequence behind on target: ${name} source=${s.lastValue}/${s.isCalled} target=${t.lastValue}/${t.isCalled}`,
      );
    }
  }
  for (const name of Object.keys(target.sequences)) {
    if (!(name in source.sequences)) failures.push(`sequence extra on target: ${name}`);
  }

  if (JSON.stringify(source.schemaMigrations) !== JSON.stringify(target.schemaMigrations)) {
    failures.push(
      `schema_migrations differs: source=${JSON.stringify(source.schemaMigrations)} target=${JSON.stringify(target.schemaMigrations)}`,
    );
  }
  if (source.structure.securityDefiners !== target.structure.securityDefiners) {
    failures.push(
      `security definers differ: source=${source.structure.securityDefiners} target=${target.structure.securityDefiners}`,
    );
  }
  if (source.structure.policies !== target.structure.policies) {
    failures.push(
      `policies differ: source=${source.structure.policies} target=${target.structure.policies}`,
    );
  }
  if (source.audit.head !== target.audit.head) {
    failures.push(`audit hash-chain head differs: source=${source.audit.head} target=${target.audit.head}`);
  }
  if (source.audit.outboxPending !== 0 || target.audit.outboxPending !== 0) {
    failures.push(
      `audit_outbox pending must be 0 on both sides before the switch: source=${source.audit.outboxPending} target=${target.audit.outboxPending}`,
    );
  }
  return { failures, warnings };
}

async function main(argv: string[]): Promise<number> {
  const [cmd, ...rest] = argv;
  if (cmd === "snapshot") {
    const url = process.env.PARITY_DATABASE_URL;
    if (!url) throw new Error("PARITY_DATABASE_URL ontbreekt (env, nooit argv)");
    const outIdx = rest.indexOf("--out");
    const out = outIdx >= 0 ? rest[outIdx + 1] : undefined;
    const sql = postgres(url, { max: 1, prepare: false });
    try {
      const snap = await snapshot(sql);
      const json = JSON.stringify(snap, null, 2) + "\n";
      if (out) writeFileSync(out, json, { mode: 0o600 });
      else process.stdout.write(json);
      console.error(
        `parity_snapshot_ok tables=${Object.keys(snap.tables).length} sequences=${Object.keys(snap.sequences).length}`,
      );
      return 0;
    } finally {
      await sql.end({ timeout: 5 });
    }
  }
  if (cmd === "compare" && rest.length === 2) {
    const source = JSON.parse(readFileSync(rest[0], "utf8")) as Snapshot;
    const target = JSON.parse(readFileSync(rest[1], "utf8")) as Snapshot;
    const { failures, warnings } = compareSnapshots(source, target);
    for (const w of warnings) console.error(`parity_warning: ${w}`);
    for (const f of failures) console.error(`parity_failure: ${f}`);
    console.error(
      failures.length === 0
        ? "parity_compare_ok"
        : `parity_compare_failed failures=${failures.length}`,
    );
    return failures.length === 0 ? 0 : 2;
  }
  console.error("gebruik: parity.ts snapshot [--out bestand] | compare bron.json doel.json");
  return 1;
}

if ((import.meta as { main?: boolean }).main) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (error: unknown) => {
      console.error(`parity_failed: ${error instanceof Error ? error.message : String(error)}`);
      process.exit(1);
    },
  );
}
