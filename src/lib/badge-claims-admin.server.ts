/**
 * Admin claim-link management (create/list/revoke), split out of
 * badge-claims.server.ts for the rout-os / rout-admin drain (Blok B
 * batch 0): the public preview/redeem path in badge-claims.server.ts
 * must not import admin code, and these admin operations must not ship
 * in the rout-os tree. Callers assert the admin role first
 * (badge-claims-admin.functions.ts); SQL is verbatim from the original.
 */
import { sql } from "@/shared/platform/neon";
import { writeAudit } from "./admin-assert.server";

type Row = Record<string, unknown>;
const iso = (v: unknown) => (v ? new Date(v as string).toISOString() : null);

function newToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return "stamp_" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function createClaimLink(adminId: string, input: { badgeId: string; maxClaims: number | null; expiresAt: string | null; reason: string | null }) {
  const token = newToken();
  const rows = (await sql`insert into public.badge_claim_links (token, badge_id, reason, max_claims, expires_at, created_by)
    values (${token}, ${input.badgeId}, ${input.reason}, ${input.maxClaims}, ${input.expiresAt}, ${adminId}) returning id`) as Row[];
  await writeAudit({ adminId, action: "badge_claim_link_create", targetLabel: `${input.badgeId} (${token})` });
  return { ok: true as const, id: String(rows[0]?.["id"]), token };
}

export async function listClaimLinks(badgeId: string) {
  const rows = (await sql`select id, token, reason, max_claims, claims_count, expires_at, revoked_at, created_at
    from public.badge_claim_links where badge_id = ${badgeId} order by created_at desc limit 100`) as Row[];
  return rows.map((r) => ({
    id: String(r["id"]),
    token: String(r["token"]),
    reason: (r["reason"] as string | null) ?? null,
    maxClaims: r["max_claims"] == null ? null : Number(r["max_claims"]),
    claims: Number(r["claims_count"] ?? 0),
    expiresAt: iso(r["expires_at"]),
    revoked: r["revoked_at"] != null,
    createdAt: iso(r["created_at"]),
  }));
}

export async function revokeClaimLink(adminId: string, id: string) {
  await sql`update public.badge_claim_links set revoked_at = now() where id = ${id} and revoked_at is null`;
  await writeAudit({ adminId, action: "badge_claim_link_revoke", targetLabel: id });
  return { ok: true as const };
}

