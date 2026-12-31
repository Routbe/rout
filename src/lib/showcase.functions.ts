import { createServerFn } from "@tanstack/react-start";
import { showcaseDisplay, type ShowcaseDisplay } from "./showcase-display";

const FALLBACK = ["maximilien.brussels"];
async function db() {
  const { sql } = await import("@/shared/platform/neon");
  return sql;
}

/** Public: handles to render as live phone previews. */
export const listShowcaseHandles = createServerFn({ method: "GET" }).handler(async () => {
  try {
    const sql = await db();
    const rows = (await sql`select handle from public.showcase_profiles order by position, created_at`) as { handle: string }[];
    return rows.length ? rows.map((r) => r.handle) : FALLBACK;
  } catch (e) {
    console.warn("[showcase] list failed", e);
    return FALLBACK;
  }
});

export type ShowcaseCard = {
  handle: string;
  displayName: string | null;
  tagline: string | null;
  bio: string | null;
  avatarUrl: string | null;
  verified: boolean;
  theme?: string;
  display?: ShowcaseDisplay;
};

/** Public: snapshot data for the /explore bento grid (private profiles are skipped). */
export const listShowcaseCards = createServerFn({ method: "GET" }).handler(async (): Promise<ShowcaseCard[]> => {
  const handles = await listShowcaseHandles();
  if (!handles.length) return [];
  try {
    const { sql } = await import("@/shared/platform/neon");
    const rows = (await sql`
      select id, username, display_name, tagline, bio, avatar_url, display_prefs,
             theme, is_business, is_influencer, subdomain_alias
        from public.profiles where lower(username) = any(${handles})
    `) as Record<string, unknown>[];
    const byHandle = new Map(rows.map((r) => [String(r["username"]).toLowerCase(), r]));
    // The identity mark on cards follows the profile page: a completed Didit check only (db/0282).
    const { readPublicIdentities } = await import("@/lib/identity/public-identity.server");
    const identities = await readPublicIdentities(rows.map((r) => String(r["id"])));
    return handles.flatMap((h) => {
      const r = byHandle.get(h);
      if (!r) return [];
      const prefs = (r["display_prefs"] ?? {}) as Record<string, unknown>;
      if (prefs["publicProfile"] === false) return [];
      return [{
        handle: h,
        displayName: (r["display_name"] as string | null) ?? null,
        tagline: (r["tagline"] as string | null) ?? null,
        bio: (r["bio"] as string | null) ?? null,
        avatarUrl: (r["avatar_url"] as string | null) ?? null,
        verified: identities.get(String(r["id"]))?.diditVerified === true,
        theme: String(r["theme"] ?? ""),
        display: showcaseDisplay(prefs, Boolean(r["is_business"]), Boolean(r["is_influencer"]), /^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(String(r["subdomain_alias"] ?? ""))),
      }];
    });
  } catch (e) {
    console.warn("[showcase] cards failed", e);
    return handles.map((h) => ({ handle: h, displayName: null, tagline: null, bio: null, avatarUrl: null, verified: false }));
  }
});
