/**
 * Postgres adapter for the ZK layer: only the db/0333 SECURITY DEFINER
 * functions, never direct table access (tables are revoked from
 * rout_app; caller checks live in the function bodies).
 */
import { sql, withDbContext } from "@/shared/platform/neon";
import { toHex } from "./anchor";
import type { ZkAnchorRow, ZkDbPort, ZkKeyRow, ZkKeyStatus } from "./port";

type Row = Record<string, unknown>;

export const zkDb: ZkDbPort = {
  async registerKey(userId, keyName, wrappedDek, keyVersion) {
    const rows = (await sql`
      select public.rout_zk_key_register(${userId}, ${keyName}, ${wrappedDek}, ${keyVersion}) as result`) as Row[];
    return rows[0]?.["result"] === "registered" ? "registered" : "exists";
  },
  async getKey(userId) {
    const rows = (await sql`select * from public.rout_zk_key_get(${userId})`) as Row[];
    const r = rows[0];
    if (!r) return null;
    const row: ZkKeyRow = {
      status: r["status"] as ZkKeyStatus,
      wrappedDek: (r["wrapped_dek"] as string | null) ?? null,
      transitKeyName: String(r["transit_key_name"]),
      transitKeyVersion: r["transit_key_version"] == null ? null : Number(r["transit_key_version"]),
    };
    return row;
  },
  async putSealed(userId, field, ciphertext) {
    const rows = (await sql`
      select public.rout_zk_sealed_put(${userId}, ${field}, ${ciphertext}) as ok`) as Row[];
    return rows[0]?.["ok"] === true;
  },
  async getSealed(userId, field) {
    const rows = (await sql`
      select public.rout_zk_sealed_get(${userId}, ${field}) as ciphertext`) as Row[];
    return (rows[0]?.["ciphertext"] as string | null) ?? null;
  },
  async putBlindIndex(userId, field, index, version) {
    const rows = (await sql`
      select public.rout_zk_blind_put(${userId}, ${field}, decode(${toHex(index)}, 'hex'), ${version}) as ok`) as Row[];
    return rows[0]?.["ok"] === true;
  },
  async lookupBlindIndex(field, index, version) {
    // System context only: the definer refuses a signed-in caller.
    const rows = (await withDbContext({ userId: null, workspaceId: null }, () => sql`
      select public.rout_zk_blind_lookup(${field}, decode(${toHex(index)}, 'hex'), ${version}) as user_id`)) as Row[];
    return (rows[0]?.["user_id"] as string | null) ?? null;
  },
  async shredBegin(userId) {
    const rows = (await withDbContext({ userId: null, workspaceId: null }, () => sql`
      select * from public.rout_zk_shred_begin(${userId})`)) as Row[];
    const r = rows[0];
    if (!r) return null;
    return { status: r["status"] as ZkKeyStatus, transitKeyName: String(r["transit_key_name"]) };
  },
  async shredComplete(userId) {
    const rows = (await withDbContext({ userId: null, workspaceId: null }, () => sql`
      select public.rout_zk_shred_complete(${userId}) as ok`)) as Row[];
    return rows[0]?.["ok"] === true;
  },
  async disclosureHeads() {
    const rows = (await withDbContext({ userId: null, workspaceId: null }, () => sql`
      select public.rout_zk_disclosure_heads() as head`)) as Row[];
    return rows.map((r) => String(r["head"]));
  },
  async auditHead(day) {
    const rows = (await withDbContext({ userId: null, workspaceId: null }, () => sql`
      select id, current_hash, n from public.rout_audit_head(${day}::date)`)) as Row[];
    const r = rows[0];
    if (!r) {
      // Empty chain: anchor the well-known empty hash, like the daily
      // checkpoint does, so the first anchor is still meaningful.
      const { sha256Hex } = await import("@/lib/audit-chain");
      return { lastId: 0, lastHash: await sha256Hex("empty"), rowCount: 0 };
    }
    return { lastId: Number(r["id"]), lastHash: String(r["current_hash"]), rowCount: Number(r["n"]) };
  },
  async recordAnchor(row: ZkAnchorRow) {
    const rows = (await withDbContext({ userId: null, workspaceId: null }, () => sql`
      select public.rout_zk_anchor_record(${row.day}::date, ${row.lastId}, ${row.lastHash},
        ${row.disclosureRoot}, ${row.entryHash}, ${row.tlogIndex}) as id`)) as Row[];
    return Number(rows[0]?.["id"]);
  },
  async latestAnchor() {
    const rows = (await withDbContext({ userId: null, workspaceId: null }, () => sql`
      select * from public.rout_zk_anchor_latest()`)) as Row[];
    const r = rows[0];
    if (!r) return null;
    return {
      day: String(r["day"]).slice(0, 10),
      lastId: Number(r["last_id"]),
      lastHash: String(r["last_hash"]),
      disclosureRoot: String(r["disclosure_root"]),
      entryHash: String(r["entry_hash"]),
      tlogIndex: r["tlog_index"] == null ? null : Number(r["tlog_index"]),
    };
  },
};
