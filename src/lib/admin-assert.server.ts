/**
 * Shared server-side admin assertions and the audit writer.
 *
 * This is the ONLY admin-adjacent server module public handlers may
 * import: it can refuse a caller and append an audit row, but it
 * contains no admin operations. The operations themselves live in
 * admin.server.ts behind the admin boundary, so they never ship in
 * the public bundle (bundle leak gate).
 */
import { sql } from "@/shared/platform/neon";
import { sessionAuthPort } from "@/shared/ports/admin-ports";

type Row = Record<string, unknown>;

/** True when `userId` holds `role` in `public.user_roles`. Role is compared as text
 *  so callers can probe roles that may not exist in the `app_role` enum yet. */
async function hasRole(userId: string, role: string): Promise<boolean> {
  const rows = (await sql`
    select public.rout_has_role(${userId}::uuid, ${role}) as ok
  `) as Row[];
  return rows[0]?.["ok"] === true;
}

/** Throws unless the caller holds the admin role. */
export async function assertAdminRole(userId: string) {
  // Public deployment (rout.be) never executes admin server functions.
  const { isPublicMode } = await import("@/shared/lib/app-mode");
  if (isPublicMode()) throw new Error("Forbidden");
  if (!(await hasRole(userId, "admin"))) throw new Error("Forbidden");
  await assertAdminTwoFactor(userId);
}

/** Admin surfaces answer only once the admin has 2FA switched on. */
async function assertAdminTwoFactor(userId: string) {
  const { memberTwoFactorEnabled } = sessionAuthPort();
  const { adminAccessDecision, ADMIN_TWO_FACTOR_REQUIRED } = await import("@/shared/lib/sign-in-policy");
  if (adminAccessDecision(true, await memberTwoFactorEnabled(userId)) !== "allow") {
    throw Object.assign(new Error(ADMIN_TWO_FACTOR_REQUIRED), { statusCode: 403 });
  }
}

/** Roles allowed into the VIP short-handle console. */
export const VIP_CONSOLE_ROLES = ["admin", "security"] as const;
export type VipConsoleRole = (typeof VIP_CONSOLE_ROLES)[number];

/**
 * Resolves the caller's VIP console role. Returns `null` when neither the
 * `admin` nor the `security` role is held.
 */
export async function resolveVipConsoleRole(userId: string): Promise<VipConsoleRole | null> {
  for (const role of VIP_CONSOLE_ROLES) {
    if (await hasRole(userId, role)) return role;
  }
  return null;
}

/** Hard gate for every VIP panel server function. */
export async function assertVipConsoleRole(userId: string): Promise<VipConsoleRole> {
  const { isPublicMode } = await import("@/shared/lib/app-mode");
  if (isPublicMode()) throw new Error("Forbidden");
  const role = await resolveVipConsoleRole(userId);
  if (!role) throw new Error("Forbidden");
  if (role === "admin") await assertAdminTwoFactor(userId);
  return role;
}

/** Append-only trail of every admin action. Never throws — auditing must not block the action. */
export async function writeAudit(entry: {
  adminId: string;
  action: string;
  targetUserId?: string | null;
  targetLabel?: string | null;
  notes?: string | null;
}) {
  try {
    // The database attributes the entry to the context user, checks that they
    // really are an admin and derives the e-mail itself (db/0227).
    const { currentDbUserId, withDbContext } = await import("@/shared/platform/neon");
    const write = () => sql`
      select public.rout_audit_write(${entry.action}, ${entry.targetUserId ?? null}::uuid,
        ${entry.targetLabel ?? null}, ${entry.notes ?? null}) as ok
    `;
    const rows = (currentDbUserId() === entry.adminId
      ? await write()
      : await withDbContext({ userId: entry.adminId, workspaceId: null }, write)) as Row[];
    if (rows[0]?.["ok"] !== true) console.error("audit log write refused", { action: entry.action });
  } catch (error) {
    console.error("audit log write failed", error);
  }
}

