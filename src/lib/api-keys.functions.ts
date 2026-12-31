import { requireDeveloperAccess } from "@/lib/auth/developer-access";
import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth } from "@/lib/auth/middleware";
import {
  newApiKey,
  patExpiresAt,
  PAT_DEFAULT_EXPIRY_DAYS,
  PAT_DEFAULT_OVERLAP_DAYS,
  PAT_EXPIRY_DAYS,
  PAT_ROTATION_OVERLAP_DAYS,
} from "./api-keys.server";

/**
 * Personal access tokens (db/0322): `rout_pat_<keyId>_<secret>_<crc32>`,
 * mandatory expiry (default 90 days, max a year), rotation with overlap,
 * and a per-user agent kill-switch that also stops OAuth agent tokens.
 * The plaintext token is returned exactly once, at create/rotate.
 */

const scopeSchema = z.enum([
  "qr:read",
  "qr:write",
  "links:read",
  "links:write",
  "analytics:read",
  "domains:read",
  "profile:read",
  "profile:write",
  "bookings:read",
  "bookings:write",
  // Agent scopes: a PAT is issued by the human, scoped, expiring and
  // kill-switchable, so it may carry them (unlike machine tokens).
  "assets:write",
  "profile:draft",
  "identity:read_public",
]);

const expirySchema = z
  .number()
  .int()
  .refine((d) => (PAT_EXPIRY_DAYS as readonly number[]).includes(d), {
    message: `expiryDays must be one of ${PAT_EXPIRY_DAYS.join("/")}`,
  })
  .default(PAT_DEFAULT_EXPIRY_DAYS);

const ROW_COLUMNS =
  "id, name, key_id, key_prefix, scopes, rate_limit, request_count, last_used_at, revoked_at, expires_at, rotated_from, created_at";

export const listApiKeys = createServerFn({ method: "GET" })
  .middleware([requireDeveloperAccess])
  .handler(async ({ context }) => {
    const { data, error } = await context.db
      .from("api_keys")
      .select(ROW_COLUMNS)
      .eq("user_id", context.userId)
      .is("workspace_id", context.activeWorkspaceId ?? null)
      .order("created_at", { ascending: false });
    if (error) throw new Error(error.message);
    return data ?? [];
  });

export const createApiKey = createServerFn({ method: "POST" })
  .middleware([requireDeveloperAccess])
  .inputValidator((data) =>
    z
      .object({
        name: z.string().trim().min(1).max(60),
        scopes: z.array(scopeSchema).min(1),
        expiryDays: expirySchema,
      })
      .parse(data),
  )
  .handler(async ({ data, context }) => {
    const { assertDeveloperLegalIdentity } = await import("@/lib/oauth/legal-identity-gate.server");
    await assertDeveloperLegalIdentity(context.userId);
    const pat = await newApiKey();
    const { data: row, error } = await context.db
      .from("api_keys")
      .insert({
        user_id: context.userId,
        workspace_id: context.activeWorkspaceId ?? null,
        name: data.name,
        key_hash: pat.secretHash,
        key_id: pat.keyId,
        key_prefix: pat.prefix,
        scopes: data.scopes,
        expires_at: patExpiresAt(data.expiryDays).toISOString(),
      })
      .select(ROW_COLUMNS)
      .single();
    if (error) throw new Error(error.message);
    return { row, key: pat.key };
  });

/**
 * Rotate: mint a successor with the same name/scopes/workspace and shorten
 * the old token's life to the overlap window, so both work while clients
 * are reconfigured and the old one then dies on its own.
 */
export const rotateApiKey = createServerFn({ method: "POST" })
  .middleware([requireDeveloperAccess])
  .inputValidator((data) =>
    z
      .object({
        id: z.string().uuid(),
        expiryDays: expirySchema,
        overlapDays: z
          .number()
          .int()
          .refine((d) => (PAT_ROTATION_OVERLAP_DAYS as readonly number[]).includes(d), {
            message: `overlapDays must be one of ${PAT_ROTATION_OVERLAP_DAYS.join("/")}`,
          })
          .default(PAT_DEFAULT_OVERLAP_DAYS),
      })
      .parse(data),
  )
  .handler(async ({ data, context }) => {
    const { data: old, error: readError } = await context.db
      .from("api_keys")
      .select("id, name, scopes, workspace_id, revoked_at, expires_at")
      .eq("id", data.id)
      .eq("user_id", context.userId)
      .single();
    if (readError || !old) throw new Error("Key not found");
    if (old.revoked_at) throw new Error("Key is revoked");
    if (!old.expires_at || new Date(old.expires_at as string).getTime() <= Date.now()) {
      throw new Error("Key is expired");
    }
    const pat = await newApiKey();
    const { data: row, error } = await context.db
      .from("api_keys")
      .insert({
        user_id: context.userId,
        workspace_id: (old.workspace_id as string | null) ?? null,
        name: old.name as string,
        key_hash: pat.secretHash,
        key_id: pat.keyId,
        key_prefix: pat.prefix,
        scopes: old.scopes as string[],
        expires_at: patExpiresAt(data.expiryDays).toISOString(),
        rotated_from: old.id as string,
      })
      .select(ROW_COLUMNS)
      .single();
    if (error) throw new Error(error.message);
    const overlapUntil = new Date(Date.now() + data.overlapDays * 86_400_000);
    const oldExpiry = new Date(old.expires_at as string);
    const { error: shortenError } = await context.db
      .from("api_keys")
      .update({
        expires_at: (overlapUntil < oldExpiry ? overlapUntil : oldExpiry).toISOString(),
      })
      .eq("id", data.id)
      .eq("user_id", context.userId);
    if (shortenError) throw new Error(shortenError.message);
    return { row, key: pat.key, overlapUntil: overlapUntil.toISOString() };
  });

export const revokeApiKey = createServerFn({ method: "POST" })
  .middleware([requireDeveloperAccess])
  .inputValidator((data) => z.object({ id: z.string().uuid() }).parse(data))
  .handler(async ({ data, context }) => {
    const { error } = await context.db
      .from("api_keys")
      .update({ revoked_at: new Date().toISOString() })
      .eq("id", data.id)
      .eq("user_id", context.userId);
    if (error) throw new Error(error.message);
    return { ok: true };
  });

/** Global agent kill-switch for the signed-in member (PATs + OAuth agents). */
export const getAgentKillSwitch = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async ({ context }) => {
    const { sql, withDbContext } = await import("@/shared/platform/neon");
    const rows = (await withDbContext({ userId: context.userId, workspaceId: null }, () =>
      sql`select public.rout_agent_kill_switch_get() as disabled`)) as { disabled: boolean }[];
    return { disabled: rows[0]?.disabled === true };
  });

export const setAgentKillSwitch = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((data) => z.object({ disabled: z.boolean() }).parse(data))
  .handler(async ({ data, context }) => {
    const { sql, withDbContext } = await import("@/shared/platform/neon");
    const rows = (await withDbContext({ userId: context.userId, workspaceId: null }, () =>
      sql`select public.rout_agent_kill_switch_set(${data.disabled}) as disabled`)) as {
      disabled: boolean;
    }[];
    return { disabled: rows[0]?.disabled === true };
  });
