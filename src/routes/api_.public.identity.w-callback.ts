import { createFileRoute } from "@tanstack/react-router";

const back = (origin: string, result: string) => Response.redirect(`${origin}/settings?identity=${result}`, 302);

/**
 * W Identity OIDC-callback. De state is single-use en gebonden aan de
 * gebruiker die de flow startte; de pairwise `sub` wordt gepeperd gehasht.
 */
export const Route = createFileRoute("/api_/public/identity/w-callback")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const url = new URL(request.url);
        const origin = url.origin;
        const code = url.searchParams.get("code");
        const state = url.searchParams.get("state");
        if (!code || !state) return back(origin, "failed");
        const id = await import("@/lib/identity/identity.server");
        if (!id.providerConfigured("w_identity")) return back(origin, "not_configured");
        const session = await id.consumeSession(state, "w_identity");
        if (!session) return back(origin, "expired");

        try {
          const issuer = process.env["W_IDENTITY_ISSUER"]!.replace(/\/$/, "");
          const { pinnedOutboundFetch } = await import("@/lib/security/ssrf-guard.server");
          const discoRes = await pinnedOutboundFetch(`${issuer}/.well-known/openid-configuration`, { headers: { accept: "application/json" } }, { timeoutMs: 8000, maxBytes: 256 * 1024 });
          if (!discoRes.ok) return back(origin, "failed");
          const disco = (await discoRes.json().catch(() => null)) as {
            token_endpoint?: string;
            userinfo_endpoint?: string;
          } | null;
          // Client secret and access token only ever go to endpoints on
          // the configured issuer origin.
          const issuerOrigin = new URL(issuer).origin;
          if (!disco?.token_endpoint || !disco.userinfo_endpoint
              || new URL(disco.token_endpoint).origin !== issuerOrigin
              || new URL(disco.userinfo_endpoint).origin !== issuerOrigin) {
            return back(origin, "failed");
          }
          const tokenRes = await pinnedOutboundFetch(disco.token_endpoint, {
            method: "POST",
            headers: { "content-type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
              grant_type: "authorization_code",
              code,
              redirect_uri: `${origin}/api/public/identity/w-callback`,
              client_id: process.env["W_IDENTITY_CLIENT_ID"]!,
              client_secret: process.env["W_IDENTITY_CLIENT_SECRET"]!,
              code_verifier: session.code_verifier ?? "",
            }),
          }, { timeoutMs: 8000, maxBytes: 256 * 1024 });
          if (!tokenRes.ok) {
            console.error(`[identity] W token exchange failed [${tokenRes.status}]`);
            return back(origin, "failed");
          }
          const { access_token } = (await tokenRes.json()) as { access_token: string };
          const infoRes = await pinnedOutboundFetch(disco.userinfo_endpoint, { headers: { authorization: `Bearer ${access_token}` } }, { timeoutMs: 8000, maxBytes: 256 * 1024 });
          if (!infoRes.ok) return back(origin, "failed");
          const info = (await infoRes.json()) as { sub?: string; name?: string; given_name?: string; family_name?: string };
          const realName = info.name ?? [info.given_name, info.family_name].filter(Boolean).join(" ");
          if (!info.sub) return back(origin, "failed");
          const result = await id.completeVerification({
            userId: session.user_id,
            provider: "w_identity",
            rawHumanId: info.sub,
            realName,
          });
          return back(origin, result.ok ? "verified" : result.reason);
        } catch (error) {
          console.error("[identity] W callback error", error instanceof Error ? error.message : "unknown");
          return back(origin, "failed");
        }
      },
    },
  },
});
