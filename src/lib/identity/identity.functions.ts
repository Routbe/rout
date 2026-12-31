import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireAuth } from "@/lib/auth/middleware";

export const getMyIdentityStatus = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .handler(async ({ context }) => {
    const { getIdentityStatus, diditSuccessCount, providerConfigured } = await import("./identity.server");
    const { diditAvailable } = await import("./identity-rules");
    const status = await getIdentityStatus(context.userId);
    const count = await diditSuccessCount().catch(() => 0);
    const { sql } = await import("@/shared/platform/neon");
    const pioneer = (await sql`select coalesce(is_early_believer, false) or coalesce(is_paid, false) as p
      from public.profiles where id = ${context.userId} limit 1`.catch(() => [])) as { p: boolean }[];
    return {
      ...status,
      /** Paid the legacy €3.99 verification: shown as Pioneer, must still verify identity. */
      isPioneer: Boolean(pioneer[0]?.p),
      wConfigured: providerConfigured("w_identity"),
      diditConfigured: providerConfigured("didit"),
      diditAvailable: diditAvailable(count),
    };
  });

function b64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Start een verificatie en geef de URL terug waar de gebruiker heen moet. */
export const startIdentityVerification = createServerFn({ method: "POST" })
  .middleware([requireAuth])
  .inputValidator((d) => z.object({ provider: z.enum(["w_identity", "didit"]), origin: z.string().url() }).parse(d))
  .handler(async ({ data, context }): Promise<{ ok: true; url: string } | { ok: false; reason: string }> => {
    const id = await import("./identity.server");
    if (!id.providerConfigured(data.provider)) return { ok: false, reason: "not_configured" };
    const { verificationDecision } = await import("./identity-tiers");
    if (verificationDecision(await id.getIdentityStatus(context.userId), data.provider) === "reject") {
      return { ok: false, reason: "already_verified" };
    }
    // Per-user fail-closed cap on verification starts: each start can
    // burn provider credits (Didit session) or mint session rows (W),
    // and the monthly cap counts successes only, not starts.
    const { hitRateLimit } = await import("@/shared/platform/rate-limit-db.server");
    const [hourly, daily] = await Promise.all([
      hitRateLimit("identity-verify-start-hour", context.userId, { limit: 3, windowSec: 3600 }, { failClosed: true }),
      hitRateLimit("identity-verify-start-day", context.userId, { limit: 10, windowSec: 86_400 }, { failClosed: true }),
    ]);
    if (!hourly.ok || !daily.ok) return { ok: false, reason: "rate_limited" };
    const { trustedOrigin } = await import("@/lib/safe-redirect");
    // Client-supplied origin: only our own domains (dev hosts outside production) may receive callbacks.
    const { devOriginsAllowed } = await import("@/lib/runtime-env");
    const origin = trustedOrigin(data.origin, { allowDev: devOriginsAllowed() }) ?? "https://rout.be";

    if (data.provider === "w_identity") {
      const issuer = process.env["W_IDENTITY_ISSUER"]!.replace(/\/$/, "");
      const { pinnedOutboundFetch } = await import("@/lib/security/ssrf-guard.server");
      const discoRes = await pinnedOutboundFetch(`${issuer}/.well-known/openid-configuration`, { headers: { accept: "application/json" } }, { timeoutMs: 8000, maxBytes: 256 * 1024 });
      if (!discoRes.ok) return { ok: false, reason: "provider_error" };
      const disco = (await discoRes.json().catch(() => null)) as { authorization_endpoint?: string } | null;
      // The browser is redirected to this endpoint: it must live on the
      // configured issuer origin, never wherever discovery points.
      if (!disco?.authorization_endpoint || new URL(disco.authorization_endpoint).origin !== new URL(issuer).origin) {
        return { ok: false, reason: "provider_error" };
      }
      const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
      const challenge = b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
      const state = await id.createSession(context.userId, "w_identity", verifier);
      const url = new URL(disco.authorization_endpoint);
      url.search = new URLSearchParams({
        response_type: "code",
        client_id: process.env["W_IDENTITY_CLIENT_ID"]!,
        redirect_uri: `${origin}/api/public/identity/w-callback`,
        scope: "openid profile",
        state,
        code_challenge: challenge,
        code_challenge_method: "S256",
      }).toString();
      return { ok: true, url: url.toString() };
    }

    // Didit goes through the zero-plaintext KYC engine (v3 session, sealed vendor reference).
    const { startDiditKyc } = await import("@/lib/kyc/kyc-engine.server");
    const res = await startDiditKyc(context.userId, origin);
    return res.ok ? { ok: true, url: res.session_url } : { ok: false, reason: res.reason };
  });
