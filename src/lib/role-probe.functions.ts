/**
 * Public-safe admin-role probe: the ONLY admin-adjacent server function a
 * public page may import. It answers "is the signed-in member an admin"
 * for shell/menu/post-login routing and exposes nothing else.
 *
 * It lives apart from the admin handler file on purpose: importing that file
 * from a public page would register all ~42 admin server functions on
 * the public deployment (bundle leak gate, scripts/bundle-leak-gate.ts).
 */
import { createServerFn } from "@tanstack/react-start";
import { requireAuth } from "@/lib/auth/middleware";

/** Portal entry: full `admin` role, or at least one delegated admin permission. */
export const amIAdmin = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async ({ context }) => {
    const { sql } = await import("@/shared/platform/neon");
    const rows = (await sql`
      select public.rout_has_role(${context.userId}::uuid, 'admin') as full,
             public.rout_is_admin_member(${context.userId}::uuid) as member
    `) as Record<string, unknown>[];
    // Co-admins with delegated permissions may enter the portal; each action still checks its own permission.
    return { isAdmin: rows[0]?.["member"] === true, fullAdmin: rows[0]?.["full"] === true };
  });

