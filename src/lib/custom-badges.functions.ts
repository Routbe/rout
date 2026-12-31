/**
 * Public custom-badge read for profile pages. Admin management lives in
 * the admin badge handler file and never ships to rout.be.
 */
import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";

/** Publiek: eigen badges op een profiel. */
export const getPublicCustomBadges = createServerFn({ method: "GET" })
  .inputValidator((d: { handle: string }) => z.object({ handle: z.string().max(80) }).parse(d))
  .handler(async ({ data }) => {
    const { publicBadgesForHandle } = await import("@/shared/platform/custom-badges.server");
    return publicBadgesForHandle(data.handle);
  });
