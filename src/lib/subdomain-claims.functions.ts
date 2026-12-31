import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth } from "@/lib/auth/middleware";

/** Claim-historie van de ingelogde gebruiker (Studio-overzicht). */
export const getMyRootClaims = createServerFn({ method: "GET" })
  .middleware([requireAuth])
  .handler(async ({ context }) => {
    const { fetchMyClaims } = await import("@/lib/subdomain-claims.server");
    return fetchMyClaims(context.userId);
  });

/** Laat de gebruiker zelf de notificatiemails opnieuw versturen. */
export const resendMyClaimMail = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((data: unknown) => z.object({ claimId: z.string().uuid() }).parse(data))
  .handler(async ({ data, context }) => {
    const { fetchMyClaims, resendClaimMails } = await import("@/lib/subdomain-claims.server");
    const mine = await fetchMyClaims(context.userId);
    if (!mine.some((c) => c.id === data.claimId)) throw new Error("Claim niet gevonden");
    return resendClaimMails(data.claimId);
  });
