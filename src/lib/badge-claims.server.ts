/**
 * Claim-a-Stamp public path: preview and redeem a claim link.
 * Admin create/list/revoke live in badge-claims-admin.server.ts so this
 * rout-os module imports no admin code (Blok B drain batch 0).
 */
import { sql } from "@/shared/platform/neon";
import { claimState } from "@/shared/lib/stamp-rules";

type Row = Record<string, unknown>;
const iso = (v: unknown) => (v ? new Date(v as string).toISOString() : null);

export type ClaimResult = "claimed" | "already" | "invalid" | "expired" | "exhausted";

/** Public preview of a link (no secrets beyond the badge itself). */
export async function previewClaim(token: string) {
  const r = ((await sql`select l.max_claims, l.claims_count, l.expires_at, l.revoked_at,
      b.slug, b.name, b.description, b.image_url, b.kind, b.accent_color, b.motto
    from public.badge_claim_links l join public.custom_badges b on b.id = l.badge_id
    where l.token = ${token} limit 1`) as Row[])[0];
  if (!r) return null;
  const state = claimState({ revoked: r["revoked_at"] != null, expiresAt: iso(r["expires_at"]),
    maxClaims: r["max_claims"] == null ? null : Number(r["max_claims"]), claims: Number(r["claims_count"]) });
  return {
    state,
    badge: {
      slug: String(r["slug"]),
      name: String(r["name"]),
      description: (r["description"] as string | null) ?? null,
      imageUrl: (r["image_url"] as string | null) ?? null,
      kind: (["crest", "emblem", "award", "partner"].includes(String(r["kind"])) ? r["kind"] : "crest") as "crest" | "emblem" | "award" | "partner",
      accentColor: (r["accent_color"] as string | null) ?? null,
      motto: (r["motto"] as string | null) ?? null,
    },
  };
}

/** Lock first, then take a fresh READ COMMITTED snapshot in the same gateway transaction. */
export async function redeemClaim(token: string, userId: string): Promise<ClaimResult> {
  const results = await sql.transaction([
    sql`select id from public.badge_claim_links where token = ${token} for update`,
    sql`
    with l as (
      select id, badge_id, reason from public.badge_claim_links
       where token = ${token} and revoked_at is null
         and (expires_at is null or expires_at > now())
         and (max_claims is null or claims_count < max_claims)
          and not exists (select 1 from public.badge_claim_redemptions r where r.link_id = badge_claim_links.id and r.user_id = ${userId})
    ), g as (
      insert into public.user_custom_badges (user_id, badge_id, granted_by, reason)
      select ${userId}, badge_id, null, reason from l
      on conflict (user_id, badge_id) do nothing returning badge_id
    ), r as (
      insert into public.badge_claim_redemptions (link_id, user_id)
       select l.id, ${userId} from l join g on g.badge_id = l.badge_id
       on conflict do nothing returning link_id
    ), c as (
      update public.badge_claim_links set claims_count = claims_count + 1 where id in (select link_id from r) returning id
    )
    select case
      when exists (select 1 from r) then 'claimed'
      when exists (select 1 from public.user_custom_badges u join public.badge_claim_links b on b.badge_id = u.badge_id where b.token = ${token} and u.user_id = ${userId})
        or exists (select 1 from l) then 'already'
      when not exists (select 1 from public.badge_claim_links where token = ${token} and revoked_at is null) then 'invalid'
      when exists (select 1 from public.badge_claim_links where token = ${token} and expires_at <= now()) then 'expired'
      else 'exhausted' end as result
  `]);
  return (results[1]?.[0]?.["result"] ?? "invalid") as ClaimResult;
}
