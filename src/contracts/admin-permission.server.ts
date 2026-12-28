/**
 * Contract layer (ADR-000): delegated-permission assertions and feature
 * block reads as a typed contract. Member/shared handlers and the admin
 * portal assert through here; granting permissions, editing legal names
 * and other admin operations stay admin-only in
 * src/lib/admin-access.server.ts. Contains no admin operations and no
 * server functions of its own.
 */
import { sql } from "@/lib/neon";

type Row = Record<string, unknown>;

/** Every capability that can be delegated without the full admin role. */
export const ADMIN_PERMISSIONS = [
  "verify_users",
  "edit_names",
  "manage_promos",
  "view_device_data",
  "block_features",
  "manage_admins",
  "approve_sepa",
  "grant_badges",
  "manage_integrations",
  "review_apps",
  "export_data",
  "triage_contact",
] as const;

export type AdminPermission = (typeof ADMIN_PERMISSIONS)[number];

export const FEATURE_BLOCKS = [
  "handle_change",
  "name_change",
  "avatar_change",
  "links_edit",
  "payments",
] as const;

export type BlockableFeature = (typeof FEATURE_BLOCKS)[number];

export function isAdminPermission(value: string): value is AdminPermission {
  return (ADMIN_PERMISSIONS as readonly string[]).includes(value);
}

async function isFullAdmin(userId: string): Promise<boolean> {
  const rows = (await sql`
    select public.rout_has_role(${userId}::uuid, 'admin') as ok
  `) as Row[];
  return rows[0]?.["ok"] === true;
}

/** Full admins implicitly hold every permission. */
export async function hasAdminPermission(
  userId: string,
  permission: AdminPermission,
): Promise<boolean> {
  if (await isFullAdmin(userId)) return true;
  try {
    const rows = (await sql`
      select ${permission}::text = any (public.rout_admin_permissions_of(${userId}::uuid)) as ok
    `) as Row[];
    return rows[0]?.["ok"] === true;
  } catch {
    return false;
  }
}

export async function assertAdminPermission(userId: string, permission: AdminPermission) {
  const { isPublicMode } = await import("@/lib/app-mode");
  if (isPublicMode()) throw new Error("forbidden");
  if (!(await hasAdminPermission(userId, permission))) {
    throw Object.assign(new Error("forbidden"), { statusCode: 403 });
  }
  // Every admin surface requires 2FA switched on.
  const { memberTwoFactorEnabled } = await import("@/lib/auth/second-factor.server");
  const { ADMIN_TWO_FACTOR_REQUIRED } = await import("@/contracts/sign-in-policy");
  if (!(await memberTwoFactorEnabled(userId))) throw Object.assign(new Error(ADMIN_TWO_FACTOR_REQUIRED), { statusCode: 403 });
}

/** Permissions of the signed-in user, for gating the admin UI. */
export async function myAdminAccess(userId: string) {
  const { memberTwoFactorEnabled } = await import("@/lib/auth/second-factor.server");
  const twoFactorEnabled = await memberTwoFactorEnabled(userId).catch(() => false);
  const fullAdmin = await isFullAdmin(userId);
  if (fullAdmin) return { fullAdmin, twoFactorEnabled, permissions: [...ADMIN_PERMISSIONS] as AdminPermission[] };
  try {
    const rows = (await sql`
      select unnest(public.rout_admin_permissions_of(${userId}::uuid)) as permission
    `) as Row[];
    return {
      fullAdmin,
      twoFactorEnabled,
      permissions: rows
        .map((r) => String(r["permission"]))
        .filter(isAdminPermission) as AdminPermission[],
    };
  } catch {
    return { fullAdmin, twoFactorEnabled, permissions: [] as AdminPermission[] };
  }
}

export async function listFeatureBlocks(userId: string) {
  try {
    const rows = (await sql`
      select feature, reason, until from public.user_feature_blocks
       where user_id = ${userId} and (until is null or until > now())
    `) as Row[];
    return rows.map((r) => ({
      feature: String(r["feature"]),
      reason: (r["reason"] as string | null) ?? null,
      until: (r["until"] as string | null) ?? null,
    }));
  } catch {
    return [];
  }
}

/** True when the user is currently blocked from a capability. Never throws so
 *  a missing migration cannot lock everybody out. */
export async function isFeatureBlocked(
  userId: string,
  feature: BlockableFeature,
): Promise<boolean> {
  try {
    const rows = (await sql`
      select 1 from public.user_feature_blocks
       where user_id = ${userId} and feature = ${feature}
         and (until is null or until > now())
       limit 1
    `) as Row[];
    return rows.length > 0;
  } catch {
    return false;
  }
}
