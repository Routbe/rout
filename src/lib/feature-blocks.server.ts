/**
 * Read model for per-user feature blocks (rout-os side of the split).
 *
 * Admin writes blocks (admin-access.server, rout-admin); public/member
 * paths only need this fail-open read. Keeping the read here means os
 * code never imports admin modules. SQL moved verbatim from
 * admin-access.server (split-drain batch 1); admin-access re-exports
 * isFeatureBlocked so existing admin callers are unchanged.
 */
import { sql } from "@/shared/platform/neon";

type Row = Record<string, unknown>;

/** True when the user is currently blocked from a capability. Never throws so
 *  a missing migration cannot lock everybody out. */
export async function isFeatureBlocked(
  userId: string,
  feature: string,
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
