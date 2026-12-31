import { createFileRoute } from "@tanstack/react-router";

/**
 * POST /api/public/oauth/device_authorization — RFC 8628 §3.1.
 * Class-1 agent scopes only; the member approves on /oauth/device
 * with their own session (anti-phishing UX there, never auto-approve).
 */
export const Route = createFileRoute("/api_/public/oauth/device_authorization")({
  server: {
    handlers: {
      OPTIONS: async () =>
        new Response(null, {
          status: 204,
          headers: {
            "access-control-allow-origin": "*",
            "access-control-allow-methods": "POST, OPTIONS",
            "access-control-allow-headers": "content-type, authorization",
          },
        }),
      POST: async ({ request }) => {
        const cors = {
          "access-control-allow-origin": "*",
          "cache-control": "no-store",
          pragma: "no-cache",
        };
        const fail = (code: string, description: string, status = 400) =>
          Response.json({ error: code, error_description: description }, { status, headers: cors });
        const { hitRateLimit, clientIp } = await import("@/shared/platform/rate-limit-db.server");
        const { RATE_RULES, tooManyRequests } = await import("@/shared/lib/rate-limit-rules");
        const limit = await hitRateLimit("oauth-device", clientIp(request), RATE_RULES.oauthToken, {
          failClosed: true,
        });
        if (!limit.ok) return tooManyRequests(limit.retryAfter, cors);
        let form: URLSearchParams;
        try {
          const contentType = request.headers.get("content-type") ?? "";
          form = contentType.includes("application/json")
            ? new URLSearchParams(Object.entries((await request.json()) as Record<string, string>))
            : new URLSearchParams(await request.text());
        } catch {
          return fail("invalid_request", "De aanvraag kon niet gelezen worden.");
        }
        const clientId = form.get("client_id");
        if (!clientId) return fail("invalid_client", "client_id ontbreekt.", 401);
        try {
          const { createDeviceAuthorization } = await import("@/lib/oauth/device-flow.server");
          const body = await createDeviceAuthorization({
            clientId,
            clientSecret: form.get("client_secret"),
            clientAssertion: form.get("client_assertion"),
            clientAssertionType: form.get("client_assertion_type"),
            scope: form.get("scope"),
            resource: form.get("resource"),
            ip: clientIp(request) === "unknown" ? null : clientIp(request),
          });
          return Response.json(body, { headers: cors });
        } catch (error) {
          const anyError = error as { code?: string; message?: string };
          return fail(
            anyError.code ?? "invalid_request",
            anyError.message ?? "Device-autorisatie mislukt.",
            anyError.code === "invalid_client" ? 401 : 400,
          );
        }
      },
    },
  },
});
