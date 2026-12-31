import { createFileRoute } from "@tanstack/react-router";

/**
 * POST /api/public/oauth/par — Pushed Authorization Requests (RFC 9126).
 * Client-authenticated (confidential clients only, FAPI 2.0); returns a
 * one-time `request_uri` (90 s) the browser carries to /oauth/authorize
 * together with client_id. All other authorization parameters travel
 * server-to-server here, never through the browser URL.
 */
export const Route = createFileRoute("/api_/public/oauth/par")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const headers = { "cache-control": "no-store", pragma: "no-cache" };
        const fail = (code: string, description: string, status = 400) =>
          Response.json({ error: code, error_description: description }, { status, headers });
        const { hitRateLimit, clientIp } = await import("@/shared/platform/rate-limit-db.server");
        const { RATE_RULES, tooManyRequests } = await import("@/shared/lib/rate-limit-rules");
        const limit = await hitRateLimit("oauth-par", clientIp(request), RATE_RULES.oauthToken, {
          failClosed: true,
        });
        if (!limit.ok) return tooManyRequests(limit.retryAfter, headers);
        let form: URLSearchParams;
        try {
          const contentType = request.headers.get("content-type") ?? "";
          if (!contentType.includes("application/x-www-form-urlencoded"))
            return fail("invalid_request", "Content-Type moet application/x-www-form-urlencoded zijn.");
          form = new URLSearchParams(await request.text());
        } catch {
          return fail("invalid_request", "De aanvraag kon niet gelezen worden.");
        }
        // Client authentication: exactly one method (body or Basic), the
        // registered one is enforced in authenticateTokenClient.
        let clientSecret = form.get("client_secret");
        const auth = request.headers.get("authorization");
        if (auth?.toLowerCase().startsWith("basic ")) {
          if (clientSecret) return fail("invalid_client", "Gebruik slechts één client-authenticatiemethode.", 401);
          try {
            const [, secretPart] = atob(auth.slice(6)).split(":");
            clientSecret = decodeURIComponent(secretPart ?? "");
          } catch {
            return fail("invalid_client", "Ongeldige client-authenticatie.", 401);
          }
        }
        try {
          const { createPushedAuthorizationRequest } = await import("@/lib/oauth/par.server");
          const body = await createPushedAuthorizationRequest({
            form,
            clientSecret,
            clientAssertion: form.get("client_assertion"),
            clientAssertionType: form.get("client_assertion_type"),
            ip: clientIp(request) === "unknown" ? null : clientIp(request),
          });
          return Response.json(body, { status: 201, headers });
        } catch (error) {
          const anyError = error as { code?: string; message?: string };
          return fail(
            anyError.code ?? "invalid_request",
            anyError.message ?? "PAR-aanvraag mislukt.",
            anyError.code === "invalid_client" ? 401 : 400,
          );
        }
      },
    },
  },
});
