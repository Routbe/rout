// @vitest-environment node
/**
 * db/0314 on an offline replay of db/: anonymous quarantine lane without
 * proof-of-work, quota counted on live unclaimed sandboxes per egress
 * bucket, atomic Idempotency-Key claim/replay/conflict, claim rotation
 * killing the old pair, and nothing public before claim. Never touches Neon.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { PGlite } from "@electric-sql/pglite";
import { replayDb } from "../../scripts/formal-rls/replay";
import { GLOBAL_UNCLAIMED_SANDBOX_CAP, MAX_CLAIM_ROTATIONS, UNCLAIMED_SANDBOX_QUOTA } from "@/lib/agent/agent-protocol";

let db: PGlite;
let seq = 0;
const h = () => (++seq).toString(16).padStart(64, "0");
const bucket = () => h();

async function register(opts: {
  lane?: "anonymous" | "pow";
  egress?: "unknown" | "provider";
  net?: string;
  keyHash?: string;
  powHash?: string | null;
}) {
  const lane = opts.lane ?? "anonymous";
  const rows = (
    await db.query<{ sandbox_id: string; expires_at: string }>(
      "select sandbox_id, expires_at from public.rout_agent_sandbox_register_v2($1, $2, $3, $4, $5, 'Test Agent')",
      [opts.keyHash ?? h(), lane === "pow" ? (opts.powHash ?? h()) : null, opts.net ?? bucket(), opts.egress ?? "unknown", lane],
    )
  ).rows;
  return rows[0]!;
}

beforeAll(async () => {
  db = await replayDb(() => true);
}, 600_000);
afterAll(async () => {
  await db?.close();
});

describe("db/0314 agent lane phase 1", () => {
  it("registers anonymously without proof-of-work; the PoW lane still requires its hash", async () => {
    const anon = await register({});
    expect(anon.sandbox_id).toBeTruthy();
    const row = (await db.query<{ lane: string; pow_hash: string | null }>(
      "select lane, pow_hash from public.agent_sandboxes where id = $1", [anon.sandbox_id],
    )).rows[0]!;
    expect(row).toEqual({ lane: "anonymous", pow_hash: null });
    await expect(
      db.query("select * from public.rout_agent_sandbox_register_v2($1, null, $2, 'unknown', 'pow', 'Test Agent')", [h(), bucket()]),
    ).rejects.toThrow(/validation: pow_hash/);
    await expect(
      db.query("select * from public.rout_agent_sandbox_register_v2($1, $2, $3, 'unknown', 'anonymous', 'Test Agent')", [h(), h(), bucket()]),
    ).rejects.toThrow(/validation: pow_hash/);
  });

  it("counts live unclaimed sandboxes per bucket: claim and expiry free the slot, lanes cannot stack", async () => {
    const net = bucket();
    const quota = UNCLAIMED_SANDBOX_QUOTA.anonymous.unknown;
    const ids: string[] = [];
    for (let i = 0; i < quota; i++) ids.push((await register({ net })).sandbox_id);
    await expect(register({ net })).rejects.toThrow(/sandbox_quota_reached/);

    // The provider egress bucket is a separate, roomier budget for the same network identity.
    for (let i = 0; i < quota + 1; i++) await register({ net, egress: "provider" });

    // Claiming revokes the sandbox key (db/0202 claim) and frees quota at once.
    await db.query("update public.agent_sandboxes set revoked_at = now() where id = $1", [ids[0]]);
    ids.push((await register({ net })).sandbox_id);
    await expect(register({ net })).rejects.toThrow(/sandbox_quota_reached/);

    // Expiry frees it too.
    await db.query(
      "update public.agent_sandboxes set created_at = created_at - interval '25 hours', expires_at = expires_at - interval '25 hours' where id = $1",
      [ids[1]],
    );
    await register({ net });

    // PoW raises the ceiling for the same bucket but counts both lanes together.
    const powCeiling = UNCLAIMED_SANDBOX_QUOTA.pow.unknown;
    for (let live = quota; live < powCeiling; live++) await register({ net, lane: "pow" });
    await expect(register({ net, lane: "pow" })).rejects.toThrow(/sandbox_quota_reached/);
    await expect(register({ net })).rejects.toThrow(/sandbox_quota_reached/);
  });

  it("claims an Idempotency-Key atomically: replay returns the same claim, a different body conflicts", async () => {
    const scope = h();
    const key = h();
    const req = h();
    const claim = async (s: string, k: string, r: string) =>
      (await db.query<{ state: string; workspace_id: string | null; slug: string | null }>(
        "select state, workspace_id, slug from public.rout_agent_idempotency_claim($1, $2, $3)", [s, k, r],
      )).rows[0]!;

    expect((await claim(scope, key, req)).state).toBe("claimed");
    // Concurrent retry with the same key/body waits instead of executing twice.
    expect((await claim(scope, key, req)).state).toBe("in_progress");
    // Same key, different body: conflict, never a silent second operation.
    expect((await claim(scope, key, h())).state).toBe("conflict");
    // Another actor bucket with the same key is independent.
    expect((await claim(h(), key, req)).state).toBe("claimed");

    const sandbox = await register({});
    const ws = "00000000-0000-4000-8000-000000031401";
    await db.query(
      "select public.rout_agent_idempotency_complete($1, $2, $3, $4, 'bakery-x7k2', now() + interval '24 hours')",
      [scope, key, sandbox.sandbox_id, ws],
    );
    const replay = await claim(scope, key, req);
    expect(replay).toMatchObject({ state: "completed", workspace_id: ws, slug: "bakery-x7k2" });
    expect((await claim(scope, key, h())).state).toBe("conflict");

    // A released claim (operation never created anything) can be retried,
    // and a stale in-progress lease is taken over by the same request.
    const scope2 = h();
    const key2 = h();
    expect((await claim(scope2, key2, req)).state).toBe("claimed");
    await db.query("select public.rout_agent_idempotency_release($1, $2)", [scope2, key2]);
    expect((await claim(scope2, key2, req)).state).toBe("claimed");
    await db.query(
      "update public.agent_idempotency_keys set created_at = now() - interval '6 minutes' where scope_hash = $1 and key_hash = $2",
      [scope2, key2],
    );
    expect((await claim(scope2, key2, req)).state).toBe("claimed");
  });

  it("keeps the anonymous one-shot quarantined and rotates the claim pair atomically", async () => {
    const keyHash = h();
    const sandbox = await register({ keyHash });
    const tokenHash = h();
    const codeHash = h();
    const sealed = { $sealed: { v: 1, alg: "A256GCM", sid: sandbox.sandbox_id, iv: "x", ct: "y", wraps: {} } };
    const ws = (
      await db.query<{ workspace_id: string; slug: string }>(
        "select workspace_id, slug from public.rout_agent_sandbox_provision($1, 'Bakery', 'bakery-x7k2', 'Fresh bread', $2, $3, $4::jsonb)",
        [keyHash, tokenHash, codeHash, JSON.stringify(sealed)],
      )
    ).rows[0]!;
    expect(ws.slug).toBe("bakery-x7k2");

    // Nothing public before claim: no public card, no trust surface, no owner.
    expect((await db.query("select * from public.rout_public_workspace('bakery-x7k2')")).rows).toEqual([]);
    const trust = (await db.query<{ t: unknown }>("select public.rout_public_workspace_trust('bakery-x7k2') as t")).rows[0]!;
    expect(trust.t).toBeNull();
    expect((await db.query("select * from public.workspace_members where workspace_id = $1", [ws.workspace_id])).rows).toEqual([]);
    const claimRow = (await db.query<{ claimed_at: string | null; pending_apps: unknown }>(
      "select claimed_at, pending_apps from public.agent_workspace_claims where workspace_id = $1", [ws.workspace_id],
    )).rows[0]!;
    expect(claimRow.claimed_at).toBeNull();
    expect(claimRow.pending_apps).toEqual([]);

    // Rotation kills the old pair in the same transaction as the new one.
    const newToken = h();
    const newCode = h();
    const rotated = (
      await db.query<{ rotations: number; slug: string }>(
        "select rotations, slug from public.rout_agent_sandbox_rotate_claim($1, $2, $3, $4::jsonb)",
        [keyHash, newToken, newCode, JSON.stringify({ $sealed: { v: 1, rotated: true } })],
      )
    ).rows[0]!;
    expect(rotated).toMatchObject({ rotations: 1, slug: "bakery-x7k2" });
    const after = (await db.query<{ token_hash: string; code_hash: string }>(
      "select token_hash, code_hash from public.agent_workspace_claims where workspace_id = $1", [ws.workspace_id],
    )).rows[0]!;
    expect(after).toEqual({ token_hash: newToken, code_hash: newCode });
    expect(after.token_hash).not.toBe(tokenHash);
    expect(after.code_hash).not.toBe(codeHash);
    const draft = (await db.query<{ payload: { $sealed: { rotated?: boolean } } }>(
      "select payload from public.workspace_profile_drafts where workspace_id = $1", [ws.workspace_id],
    )).rows[0]!;
    expect(draft.payload.$sealed.rotated).toBe(true);

    // Repeatable, so a lost rotation response is itself recoverable.
    const again = (
      await db.query<{ rotations: number }>(
        "select rotations from public.rout_agent_sandbox_rotate_claim($1, $2, $3, null)", [keyHash, h(), h()],
      )
    ).rows[0]!;
    expect(again.rotations).toBe(2);

    // Bounded per sandbox lifetime: the cap refuses without killing the
    // last valid pair, so a refused rotation never strands the claim.
    let lastToken = "";
    let lastCode = "";
    for (let n = 3; n <= MAX_CLAIM_ROTATIONS; n++) {
      lastToken = h();
      lastCode = h();
      const r = (
        await db.query<{ rotations: number }>(
          "select rotations from public.rout_agent_sandbox_rotate_claim($1, $2, $3, null)", [keyHash, lastToken, lastCode],
        )
      ).rows[0]!;
      expect(r.rotations).toBe(n);
    }
    await expect(
      db.query("select * from public.rout_agent_sandbox_rotate_claim($1, $2, $3, null)", [keyHash, h(), h()]),
    ).rejects.toThrow(/sandbox_rotation_limit/);
    const capped = (await db.query<{ token_hash: string; code_hash: string; claim_rotations: number }>(
      "select token_hash, code_hash, claim_rotations from public.agent_workspace_claims where workspace_id = $1", [ws.workspace_id],
    )).rows[0]!;
    expect(capped).toEqual({ token_hash: lastToken, code_hash: lastCode, claim_rotations: MAX_CLAIM_ROTATIONS });

    // After a human claims, rotation is refused and the workspace can go public.
    await db.query("update public.agent_workspace_claims set claimed_at = now() where workspace_id = $1", [ws.workspace_id]);
    await expect(
      db.query("select * from public.rout_agent_sandbox_rotate_claim($1, $2, $3, null)", [keyHash, h(), h()]),
    ).rejects.toThrow(/sandbox_claimed/);
    expect((await db.query("select * from public.rout_public_workspace('bakery-x7k2')")).rows).toHaveLength(1);
  });

  it("bounds the anonymous lane globally while the PoW lane stays open", async () => {
    await db.query(
      `insert into public.agent_sandboxes (key_hash, pow_hash, ip_bucket, egress_bucket, lane, agent_name, created_at, expires_at)
       select pg_catalog.lpad(pg_catalog.to_hex(1000000 + g), 64, '0'), null, pg_catalog.lpad(pg_catalog.to_hex(2000000 + g), 64, '0'),
              'unknown', 'anonymous', 'Filler', now(), now() + interval '24 hours'
         from pg_catalog.generate_series(1, $1) as g`,
      [GLOBAL_UNCLAIMED_SANDBOX_CAP],
    );
    await expect(register({})).rejects.toThrow(/sandbox_quota_reached_global/);
    const pow = await register({ lane: "pow" });
    expect(pow.sandbox_id).toBeTruthy();
  });

  it("revokes the old register function from rout_app so quota cannot be bypassed", async () => {
    const roles = (await db.query<{ rolname: string }>("select rolname from pg_catalog.pg_roles where rolname = 'rout_app'")).rows;
    if (roles.length === 0) return;
    const priv = (
      await db.query<{ old_fn: boolean; new_fn: boolean }>(
        `select pg_catalog.has_function_privilege('rout_app', 'public.rout_agent_sandbox_register(text,text,text,text)', 'execute') as old_fn,
                pg_catalog.has_function_privilege('rout_app', 'public.rout_agent_sandbox_register_v2(text,text,text,text,text,text)', 'execute') as new_fn`,
      )
    ).rows[0]!;
    expect(priv).toEqual({ old_fn: false, new_fn: true });
  });
});
