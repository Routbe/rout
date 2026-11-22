import type { TourDraft } from "@/lib/tour-draft";

export type DraftApplyResult = "applied" | "handle_taken" | "skipped";

/** Accounts younger than this count as "just signed up" (free handle auto-assigned at sign-up). */
const NEW_ACCOUNT_WINDOW_MS = 30 * 60 * 1000;

/** Canvas the tour choices land on: the verified root profile or the private /u/ alias. */
export type DraftSpace = "verified" | "alias";

export type DraftAccount = {
  /** Root handle (rout.be/<handle>); null until identity verification. */
  handle: string | null;
  createdAt: Date | null;
  /** False until a successful identity verification: only the /u/ alias may be set. */
  rootAllowed?: boolean;
  /** The member's private alias (rout.be/u/<alias>), auto-created at sign-up. */
  aliasHandle?: string | null;
  /** The alias page has been published at least once. */
  aliasPublished?: boolean;
};

export type DraftApplyDeps = {
  readAccount: (userId: string) => Promise<DraftAccount>;
  claimHandle: (userId: string, handle: string) => Promise<{ ok: boolean; handle?: string }>;
  /** Checks an alias name against the alias rules and the shared namespace; never writes. */
  checkAlias?: (userId: string, handle: string) => Promise<{ ok: boolean; handle?: string }>;
  writeProfile: (
    userId: string,
    input: Record<string, unknown> & { username: string },
    space?: DraftSpace,
  ) => Promise<unknown>;
  now?: () => number;
};

function draftBlocks(socials: Record<string, string>) {
  return Object.entries(socials ?? {})
    .filter(([, v]) => typeof v === "string" && v.trim() !== "")
    .map(([kind, value]) => ({ id: `onboarding-${kind}`, kind, label: kind, value: value.trim() }));
}

function draftPrefs(d: TourDraft) {
  return {
    typography: d.typography,
    backgroundStyle: d.backgroundStyle,
    wallpaperType: d.wallpaperType,
    ...(d.wallpaperColor ? { wallpaperColor: d.wallpaperColor } : {}),
    wallpaperGradient: d.wallpaperGradient,
    fontPairing: d.fontPairing,
    footerTagline: d.footerTagline,
    footerStyle: d.footerStyle,
    ...(d.footerAccent ? { footerAccent: d.footerAccent } : {}),
    showRoutBadge: d.showRoutBadge,
  };
}

/**
 * Applies a tour draft to a freshly created account. Existing members are never
 * overwritten (`skipped`). Members without identity verification (every new
 * member) get the choices on their private /u/ alias, because the root address
 * is only chosen after verification. When the chosen name is no longer free the
 * rest of the choices are still saved and the caller sends the member to the
 * name screen (`handle_taken`).
 */
export async function applyTourDraftToUser(
  userId: string,
  draft: TourDraft,
  deps?: DraftApplyDeps,
  /** Drafts found only by e-mail (another browser) apply to brand-new accounts only. */
  opts: { recentOnly?: boolean } = {},
): Promise<DraftApplyResult> {
  const d = deps ?? (await defaultDeps());
  const now = (d.now ?? Date.now)();
  const account = await d.readAccount(userId);
  const rootAllowed = account.rootAllowed ?? true;
  const recent = account.createdAt !== null && now - account.createdAt.getTime() < NEW_ACCOUNT_WINDOW_MS;
  // Without verification nobody holds a root handle, so "no handle" alone no longer means "new":
  // a member who already published an alias page keeps it untouched.
  const untouched = !account.handle && !(account.aliasPublished ?? false);
  if (!recent && (opts.recentOnly || !untouched)) return "skipped";

  const space: DraftSpace = rootAllowed ? "verified" : "alias";
  const current = space === "verified" ? account.handle : (account.aliasHandle ?? null);
  let username: string | null = null;
  let taken = false;
  const wanted = (draft.handle ?? "").trim();
  if (wanted) {
    const check = space === "verified" ? d.claimHandle : d.checkAlias;
    const claim = check
      ? await check(userId, wanted).catch(() => ({ ok: false }) as { ok: boolean; handle?: string })
      : { ok: false };
    if (claim.ok) username = claim.handle ?? wanted;
    else taken = true;
  } else {
    taken = true; // no name chosen in the tour: let the name screen ask for one
  }
  username = username ?? current;

  if (username) {
    await d.writeProfile(
      userId,
      {
        username,
        displayName: draft.displayName?.trim() || null,
        tagline: draft.bio?.trim() || null,
        avatarUrl: draft.avatarUrl?.trim() || null,
        theme: draft.theme || null,
        cardStyle: "bordered",
        blocks: draftBlocks(draft.socials),
        displayPrefs: draftPrefs(draft),
      },
      space,
    );
  }
  return taken ? "handle_taken" : "applied";
}

async function defaultDeps(): Promise<DraftApplyDeps> {
  const { sql } = await import("@/lib/neon");
  const { claimHandleFor } = await import("@/lib/claim.server");
  const { readStudioProfile } = await import("@/lib/studio-profile.server");
  const { readOrCreateProfileDraft, patchProfileDraft } = await import("@/lib/profile-drafts.server");
  return {
    readAccount: async (userId) => {
      const { memberMayHoldRootHandle } = await import("@/lib/kyc/root-handle-gate.server");
      const { ensureFreeAliasProfile } = await import("@/lib/alias-profile.server");
      const rows = (await sql`
        select username, created_at from public.profiles where id = ${userId} limit 1
      `) as Record<string, unknown>[];
      const r = rows[0];
      const rootAllowed = await memberMayHoldRootHandle(userId);
      // Every account has a free alias; create it now if sign-up did not.
      const ensured = rootAllowed ? { handle: null } : await ensureFreeAliasProfile(userId);
      const alias = (await sql`
        select a.handle, coalesce(d.published_revision, 0) > 0 as published
          from public.alias_profiles a
          left join public.profile_drafts d on d.user_id = a.user_id and d.space = 'alias'
         where a.user_id = ${userId} limit 1
      `.catch(() => [])) as { handle: string | null; published: boolean }[];
      return {
        handle: (r?.["username"] as string | null) ?? null,
        createdAt: r?.["created_at"] ? new Date(r["created_at"] as string) : null,
        rootAllowed,
        aliasHandle: alias[0]?.handle ?? ensured.handle ?? null,
        aliasPublished: Boolean(alias[0]?.published),
      };
    },
    claimHandle: (userId, handle) => claimHandleFor(userId, handle) as Promise<{ ok: boolean; handle?: string }>,
    checkAlias: async (userId, handle) => {
      const { normalizeHandleForStorage } = await import("@/lib/handle-rules");
      const { strictHandleIssue } = await import("@/lib/handle-validation");
      const { isAliasHandleFree } = await import("@/lib/alias-profile.server");
      const normalized = normalizeHandleForStorage(handle);
      if (!normalized || strictHandleIssue(normalized, { alias: true })) return { ok: false };
      const free = await isAliasHandleFree(normalized, userId);
      return free.ok ? { ok: true, handle: normalized } : { ok: false };
    },
    writeProfile: async (userId, input, space = "verified") => {
      if (space === "alias") {
        const { readAliasProfile } = await import("@/lib/alias-profile.server");
        const live = await readAliasProfile(userId);
        if (!live) throw new Error("profile_not_found");
        await readOrCreateProfileDraft(userId, "alias", {
          username: live.username ?? input.username,
          displayName: live.displayName,
          tagline: live.tagline,
          avatarUrl: live.avatarUrl,
          faviconUrl: live.faviconUrl,
          theme: live.theme,
          cardStyle: live.cardStyle,
          blocks: live.blocks,
          displayPrefs: live.displayPrefs,
        });
      } else {
        const live = await readStudioProfile(userId);
        if (!live) throw new Error("profile_not_found");
        await readOrCreateProfileDraft(userId, "verified", {
          username: live.username ?? input.username,
          displayName: live.displayName,
          tagline: live.tagline,
          avatarUrl: live.avatarUrl,
          faviconUrl: live.faviconUrl,
          theme: live.theme,
          cardStyle: live.cardStyle,
          blocks: live.blocks,
          displayPrefs: live.displayPrefs,
        });
      }
      const { displayPrefs, ...fields } = input;
      return patchProfileDraft(userId, space, { fields, prefs: displayPrefs as Record<string, unknown> });
    },
  };
}
