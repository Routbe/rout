/**
 * Admin bunq API health, split out of bunq.functions.ts: member
 * verification imports the checkout handlers there, so this admin
 * probe must not ship in the public bundle.
 */
import { createServerFn } from "@tanstack/react-start";
import { requireAuth } from "@/shared/ports/admin-ports";

/** Compacte bunq API-status voor de admin (SessionServer-check). */

export const getBunqApiHealth = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async ({ context }) => {
    const { assertAdminRole } = await import("./admin.server");
    await assertAdminRole(context.userId);
    const { bunqConfigured, checkBunqApiStatus } = await import("./bunq.server");
    if (!bunqConfigured()) {
      return { ok: false, status: 0, message: "Niet geconfigureerd", configured: false };
    }
    const result = await checkBunqApiStatus();
    return { ...result, configured: true };
  });
