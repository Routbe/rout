// @vitest-environment node
/**
 * db/0337 transactional audit outbox on an offline replay of db/:
 * enqueue is caller-checked, relay delivers exactly once into the hash
 * chain (double relay = no duplicate), a poison row dead-letters
 * without blocking its neighbours, rout_app has no table rights, and
 * an enqueue inside a rolled-back transaction leaves nothing behind.
 * Raakt Neon nooit; de migratie is voorbereid, niet toegepast.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";

let db: PGlite;
beforeAll(async () => { db = await replayDb(() => true); }, 600_000);
afterAll(async () => { await db?.close(); });

const SELF = "03370000-0000-4000-8000-000000000001";
const OTHER = "03370000-0000-4000-8000-000000000002";
const q = async <T>(sql: string, params: unknown[] = []) => (await db.query<T>(sql, params)).rows;

async function asApp<T>(caller: string | null, fn: () => Promise<T>): Promise<T> {
  await db.exec("begin; set local role rout_app;");
  try {
    if (caller) await db.query("select set_config('rout.current_user_id', $1, true)", [caller]);
    return await fn();
  } finally { await db.exec("rollback;"); }
}

describe("db/0337 audit outbox", () => {
  it("enqueue -> relay delivers once; double relay adds no duplicate chain row", async () => {
    const [{ id }] = await q<{ id: string }>(
      `select public.rout_audit_enqueue('step_up.granted', $1, $1, null, '{"method":"passkey"}'::jsonb) as id`, [SELF]);
    expect(id).toBeTruthy();
    const [r1] = await q<{ r: { delivered: number } }>(`select public.rout_audit_outbox_relay(200) as r`);
    expect(r1!.r.delivered).toBe(1);
    const [r2] = await q<{ r: { delivered: number } }>(`select public.rout_audit_outbox_relay(200) as r`);
    expect(r2!.r.delivered).toBe(0);
    const rows = await q(`select event_type, ip_hash from public.security_audit_logs where payload_json->>'_outbox_id' = $1`, [id]);
    expect(rows).toEqual([{ event_type: "step_up.granted", ip_hash: null }]);
    const [p] = await q<{ n: string }>(`select public.rout_audit_outbox_pending() as n`);
    expect(Number(p!.n)).toBe(0);
  });

  it("member session may only enqueue for itself; relay is system-only", async () => {
    await asApp(SELF, async () => {
      await expect(db.query(`select public.rout_audit_enqueue('sudo.granted', $1, $1, null, '{}'::jsonb)`, [OTHER]))
        .rejects.toThrow(/only audit itself/);
    });
    await asApp(SELF, async () => {
      await expect(db.query(`select public.rout_audit_outbox_relay(10)`)).rejects.toThrow(/system or admin only/);
    });
    await asApp(SELF, async () => {
      await expect(db.query(`select public.rout_audit_outbox_pending()`)).rejects.toThrow(/system or admin only/);
    });
  });

  it("rout_app has no direct table rights on the outbox", async () => {
    const [r] = await q<{ s: boolean; i: boolean; u: boolean; d: boolean }>(
      `select has_table_privilege('rout_app','public.audit_outbox','select') as s,
              has_table_privilege('rout_app','public.audit_outbox','insert') as i,
              has_table_privilege('rout_app','public.audit_outbox','update') as u,
              has_table_privilege('rout_app','public.audit_outbox','delete') as d`);
    expect(r).toEqual({ s: false, i: false, u: false, d: false });
  });

  it("enqueue inside a rolled-back transaction leaves nothing (same-tx atomicity)", async () => {
    await db.exec("begin;");
    await db.query(`select public.rout_audit_enqueue('card.blocked', $1, $1, null, '{}'::jsonb)`, [SELF]);
    await db.exec("rollback;");
    const [p] = await q<{ n: string }>(`select public.rout_audit_outbox_pending() as n`);
    expect(Number(p!.n)).toBe(0);
  });

  it("forged _outbox_id payload and invalid event types are refused at enqueue", async () => {
    await expect(db.query(`select public.rout_audit_enqueue('x.y', $1, $1, null, '{"_outbox_id":"forged"}'::jsonb)`, [SELF]))
      .rejects.toThrow(/invalid audit entry/);
    await expect(db.query(`select public.rout_audit_enqueue('bad type!', $1, $1, null, '{}'::jsonb)`, [SELF]))
      .rejects.toThrow(/invalid audit entry/);
  });

  it("poison row dead-letters after 8 attempts and does not block neighbours", async () => {
    // Bypass enqueue validation as table owner to plant a row the chain
    // writer must refuse (oversized payload is CHECK-blocked, so use an
    // event_type the chain trigger rejects via length > column? Instead:
    // ua_hash shape passes outbox CHECK but payload marker collision is
    // deduped. Use a payload that makes the chain insert fail: none
    // exists by construction — so simulate failure by revoking insert
    // is not possible as owner. Plant attempts=7 + a row, then force
    // failure with a temporary trigger.)
    await db.exec(`create or replace function public.zz_poison() returns trigger language plpgsql as $$ begin
      if new.event_type = 'poison.test' then raise exception 'poison'; end if; return new; end $$;
      create trigger zz_poison before insert on public.security_audit_logs
        for each row execute function public.zz_poison();`);
    try {
      await q(`select public.rout_audit_enqueue('poison.test', $1, $1, null, '{}'::jsonb)`, [SELF]);
      await q(`select public.rout_audit_enqueue('card.frozen', $1, $1, null, '{}'::jsonb)`, [SELF]);
      const [r] = await q<{ r: { delivered: number; failed: number } }>(`select public.rout_audit_outbox_relay(200) as r`);
      expect(r!.r).toMatchObject({ delivered: 1, failed: 1 });
      for (let i = 0; i < 7; i++) await q(`select public.rout_audit_outbox_relay(200)`);
      const rows = await q<{ attempts: number; dead: boolean }>(
        `select attempts, dead_at is not null as dead from public.audit_outbox where event_type='poison.test'`);
      expect(rows).toEqual([{ attempts: 8, dead: true }]);
      const [p] = await q<{ n: string }>(`select public.rout_audit_outbox_pending() as n`);
      expect(Number(p!.n)).toBe(1); // dead letter stays visible to checkpoint gate
    } finally {
      await db.exec(`drop trigger zz_poison on public.security_audit_logs; drop function public.zz_poison();`);
    }
  });
});
