import { createFileRoute } from "@tanstack/react-router";

/**
 * POST /api/public/oauth/register — RFC 7591 dynamic client registration,
 * narrowed to the blueprint fallback (6B phase 2): rate-limited per
 * network, class-1 scopes only, public clients only (no secret issued,
 * PKCE required), exact https/loopback redirect URIs. CIMD is the
 * primary path; DCR exists for hosts that cannot publish a metadata
 * document and is switched off later on adoption evidence.
 */
export const Route = createFileRoute("/api_/public/oauth/register")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const cors = { "access-control-allow-origin": "*" };
        const fail = (description: string, status = 400) =>
          Response.json(
            { error: "invalid_client_metadata", error_description: description },
            { status, headers: { ...cors, "cache-control": "no-store" } },
          );

        const { hitRateLimit, clientIp } = await import("@/shared/platform/rate-limit-db.server");
        const { RATE_RULES, tooManyRequests } = await import("@/shared/lib/rate-limit-rules");
        const limit = await hitRateLimit(
          "oauth-register",
          clientIp(request),
          RATE_RULES.oauthRegister,
          {
            failClosed: true,
          },
        );
        if (!limit.ok) return tooManyRequests(limit.retryAfter, cors);

        const body: unknown = await request.json().catch(() => null);
        const { validateDcrRequest } = await import("@/lib/oauth/agent-lane");
        const suffix = [...crypto.getRandomValues(new Uint8Array(16))]
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("");
        const decision = validateDcrRequest(body, `rout_dcr_${suffix}`);
        if (!decision.ok) return fail(decision.error);

        const { registerDynamicClient } = await import("@/lib/oauth/cimd.server");
        const registered = await registerDynamicClient("dcr", decision.client).catch(() => false);
        if (!registered) return fail("Registration was refused.", 500);

        const { recordSecurityEvent } = await import("@/lib/audit-log.server");
        await recordSecurityEvent({
          eventType: "oauth.dcr_register",
          payload: {
            clientId: decision.client.clientId,
            name: decision.client.name,
            scopes: decision.client.scopes,
            redirectHosts: decision.client.redirectUris.map((u) => new URL(u).hostname),
          },
        }).catch(() => undefined);

        return Response.json(
          {
            client_id: decision.client.clientId,
            client_id_issued_at: Math.floor(Date.now() / 1000),
            client_name: decision.client.name,
            redirect_uris: decision.client.redirectUris,
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
            token_endpoint_auth_method: "none",
            scope: decision.client.scopes.join(" "),
          },
          { status: 201, headers: { ...cors, "cache-control": "no-store" } },
        );
      },
    },
  },
});
