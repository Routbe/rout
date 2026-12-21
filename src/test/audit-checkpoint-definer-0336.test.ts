// @vitest-environment node
/**
 * db-pending/0336 (prepared, NOT applied): the daily audit checkpoint
 * must be stored through a SECURITY DEFINER function. Today
 * createDailyCheckpoint inserts directly into
 * public.security_audit_checkpoints as rout_app, but db/0149 revoked
 * every right on that table from rout_app and RLS has no policy, so the
 * cron insert is denied on a correctly locked-down database.
 *
 * The definer recomputes the chain head for the day and refuses a
 * checkpoint that does not match it, refuses member contexts, future
 * days and malformed signatures, and treats a conflicting existing
 * checkpoint for the same day as a fork (raise), never silent
 * `on conflict do nothing`.
 */
import { PGlite } from "@electric-sql/pglite";
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

let db: PGlite;
type Row = Record<string, unknown>;
const MEMBER = "11111111-1111-4111-8111-111111111111";
const HASH = "a".repeat(64);
const SIG = "c2lnbmF0dXJlLXZhbHVlLWZvci10ZXN0aW5nLW9ubHk=";

async function asApp(
  query: string,
  params: unknown[] = [],
  user: string | null = null,
): Promise<Row[]> {
  await db.query("select set_config('rout.current_user_id', $1, false)", [user ?? ""]);
  await db.exec("set role rout_app");
  try {
    return (await db.query<Row>(query, params)).rows;
  } finally {
    await db.exec("reset role");
  }
}
const owner = async (query: string, params: unknown[] = []) =>
  (await db.query<Row>(query, params)).rows;

const STORE =
  "select public.rout_audit_checkpoint_store($1::date, $2::bigint, $3, $4::bigint, $5, $6, $7) as status";

beforeAll(async () => {
  db = new PGlite();
  await db.exec(`
    create role rout_app;
    create function public.rout_current_user_id() returns uuid language sql stable as $$
      select nullif(current_setting('rout.current_user_id', true), '')::uuid $$;
    create function public.rout_caller_is_admin() returns boolean language sql stable as $$
      select false $$;
    grant execute on function public.rout_current_user_id() to rout_app;
    grant execute on function public.rout_caller_is_admin() to rout_app;
    create table public.security_audit_logs (
      id bigserial primary key, event_type text not null, user_id text, actor_id text,
      ip_hash text, user_agent_hash text, payload_json jsonb not null default '{}',
      prev_hash text not null, current_hash text not null,
      created_at timestamptz not null default now());
    create table public.security_audit_checkpoints (
      day date primary key, last_id bigint not null, last_hash text not null,
      row_count bigint not null, signature text not null,
      signature_alg text not null default 'hmac-sha256', public_key text,
      created_at timestamptz not null default now());
    alter table public.security_audit_logs enable row level security;
    alter table public.security_audit_checkpoints enable row level security;
    revoke all on public.security_audit_logs, public.security_audit_checkpoints from rout_app;
    -- Two rows yesterday (UTC), one today: head for yesterday is id 2.
    insert into public.security_audit_logs (event_type, prev_hash, current_hash, created_at) values
      ('a', repeat('0',64), repeat('b',64), (now() at time zone 'UTC')::date - interval '1 day' + interval '1 hour'),
      ('b', repeat('b',64), '${HASH}', (now() at time zone 'UTC')::date - interval '1 day' + interval '2 hours'),
      ('c', '${HASH}', repeat('d',64), now());
  `);
  await db.exec(
    readFileSync(
      new URL("../../db-pending/0336_audit_checkpoint_definer.sql", import.meta.url),
      "utf8",
    ),
  );
}, 30_000);
afterAll(async () => db?.close());

describe("rout_audit_checkpoint_store (0336, prepared not applied)", () => {
  it("direct insert as rout_app stays denied; the definer stores the real head", async () => {
    await expect(
      asApp(
        "insert into public.security_audit_checkpoints (day, last_id, last_hash, row_count, signature) values (current_date - 1, 2, $1, 2, $2)",
        [HASH, SIG],
      ),
    ).rejects.toThrow(/permission denied/);
  });

  it("stores yesterday's checkpoint in system context, idempotently", async () => {
    const day = (await owner("select ((now() at time zone 'UTC')::date - 1)::text as d"))[0]!["d"];
    const first = await asApp(STORE, [day, 2, HASH, 2, SIG, "hmac-sha256", null]);
    expect(first[0]!["status"]).toBe("inserted");
    const again = await asApp(STORE, [day, 2, HASH, 2, SIG, "hmac-sha256", null]);
    expect(again[0]!["status"]).toBe("existing");
    const stored = await owner(
      "select last_id, last_hash, row_count, signature_alg from public.security_audit_checkpoints",
    );
    expect(stored).toHaveLength(1);
    expect(Number(stored[0]!["last_id"])).toBe(2);
  });

  it("a conflicting checkpoint for the same day is a fork, not silent", async () => {
    const day = (await owner("select ((now() at time zone 'UTC')::date - 1)::text as d"))[0]!["d"];
    await expect(
      asApp(STORE, [
        day,
        2,
        HASH,
        2,
        "b3RoZXItc2lnbmF0dXJlLXZhbHVlLWZvci10ZXN0",
        "hmac-sha256",
        null,
      ]),
    ).rejects.toThrow(/checkpoint conflict/);
  });

  it("refuses a forged head, a future day and a member context", async () => {
    const day = (await owner("select ((now() at time zone 'UTC')::date - 2)::text as d"))[0]!["d"];
    // Day-2 head is empty (no rows before yesterday): claiming id 2 is forged.
    await expect(asApp(STORE, [day, 2, HASH, 2, SIG, "hmac-sha256", null])).rejects.toThrow(
      /does not match/,
    );
    const today = (await owner("select (now() at time zone 'UTC')::date::text as d"))[0]!["d"];
    await expect(
      asApp(STORE, [today, 3, "d".repeat(64), 3, SIG, "hmac-sha256", null]),
    ).rejects.toThrow(/past day/);
    const yesterday = (await owner("select ((now() at time zone 'UTC')::date - 1)::text as d"))[0]![
      "d"
    ];
    await expect(
      asApp(STORE, [yesterday, 2, HASH, 2, SIG, "hmac-sha256", null], MEMBER),
    ).rejects.toThrow(/system or admin only/);
  });

  it("empty day checkpoints the empty head; alg/key shape is validated", async () => {
    const day = (await owner("select ((now() at time zone 'UTC')::date - 2)::text as d"))[0]!["d"];
    const emptyHash = (
      await owner("select encode(sha256(convert_to('empty','UTF8')),'hex') as h")
    )[0]!["h"];
    const rows = await asApp(STORE, [
      day,
      0,
      emptyHash,
      0,
      SIG,
      "ed25519",
      "cHVibGljLWtleS1mb3ItdGVzdGluZy1vbmx5",
    ]);
    expect(rows[0]!["status"]).toBe("inserted");
    const day3 = (await owner("select ((now() at time zone 'UTC')::date - 3)::text as d"))[0]!["d"];
    await expect(asApp(STORE, [day3, 0, emptyHash, 0, SIG, "ed25519", null])).rejects.toThrow(
      /public_key/,
    );
    await expect(asApp(STORE, [day3, 0, emptyHash, 0, SIG, "md5", null])).rejects.toThrow(
      /signature_alg/,
    );
    await expect(asApp(STORE, [day3, 0, "not-hex", 0, SIG, "hmac-sha256", null])).rejects.toThrow(
      /does not match|last_hash/,
    );
  });

  it("execute rights: rout_app only, never PUBLIC; search_path pinned", async () => {
    const rows = await owner(
      `select p.proconfig, has_function_privilege('rout_app', p.oid, 'execute') as app_exec,
              exists (select 1 from aclexplode(p.proacl) a where a.grantee = 0 and a.privilege_type = 'EXECUTE') as public_exec
         from pg_proc p join pg_namespace n on n.oid = p.pronamespace
        where n.nspname = 'public' and p.proname = 'rout_audit_checkpoint_store'`,
    );
    expect(rows).toHaveLength(1);
    expect(rows[0]!["app_exec"]).toBe(true);
    expect(rows[0]!["public_exec"]).toBe(false);
    expect(JSON.stringify(rows[0]!["proconfig"])).toContain("search_path=pg_catalog, pg_temp");
  });
});
