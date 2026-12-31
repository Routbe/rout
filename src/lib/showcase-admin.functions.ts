/**
 * Admin showcase ordering, split out of showcase.functions.ts: the
 * public home/explore pages import the showcase reads there, so the
 * write handler must not ship in the public bundle.
 */
import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth } from "@/shared/ports/admin-ports";

const handleSchema = z
  .string()
  .trim()
  .transform((s) => s.replace(/^@/, "").replace(/^https?:\/\/(www\.)?rout\.be\//i, "").replace(/^u\//, "").toLowerCase())
  .pipe(z.string().regex(/^[a-z0-9._-]{1,64}$/));

async function db() {
  const { sql } = await import("@/shared/platform/neon");
  return sql;
}

/** Admin: replace the full ordered list. */
export const saveShowcaseHandles = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((d: unknown) => z.object({ handles: z.array(handleSchema).max(20) }).parse(d))
  .handler(async ({ data, context }) => {
    const { assertAdminRole } = await import("./admin.server");
    await assertAdminRole(context.userId);
    const sql = await db();
    const unique = [...new Set(data.handles)];
    // Replaces the list in one transaction; the database re-checks the admin role (db/0238).
    await sql`select public.rout_showcase_replace(${unique}::text[])`;
    return unique;
  });

