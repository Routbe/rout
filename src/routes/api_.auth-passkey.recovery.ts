import { createFileRoute } from "@tanstack/react-router";

/**
 * Quarantine exit, step 1: a member whose account has no passkey files a
 * mailbox confirmation before a recovery request. An admin
 * verifies the person out-of-band and issues a single-use binding link.
 */
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const noStore = { "cache-control": "no-store" };

export const Route = createFileRoute("/api_/auth-passkey/recovery")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const body = (await request.json().catch(() => null)) as Record<string, unknown> | null;
        const email = typeof body?.["email"] === "string" ? body["email"].trim().toLowerCase() : "";
        const note = typeof body?.["note"] === "string" ? body["note"].trim().slice(0, 1000) || null : null;
        const verifying = body?.["action"] === "confirm";
        if (!EMAIL.test(email) || email.length > 254) return Response.json({ code: "email_invalid", message: "Vul een geldig e-mailadres in." }, { status: 400, headers: noStore });

        const { hitRateLimit, clientIp } = await import("@/shared/platform/rate-limit-db.server");
        const { RATE_RULES, tooManyRequests } = await import("@/shared/lib/rate-limit-rules");
        const limit = await hitRateLimit("auth", `${clientIp(request)}:/passkey-recovery`, RATE_RULES.authAttempt, { failClosed: true });
        if (!limit.ok) return tooManyRequests(limit.retryAfter);
        const { verifyAltcha } = await import("@/lib/altcha.server");
        const altcha = await verifyAltcha(request.headers.get("x-altcha"), { request, action: "auth" });
        if (!altcha.ok) return Response.json({ code: "altcha_invalid", reason: altcha.reason, message: "Botcontrole mislukt. Probeer het opnieuw." }, { status: 400, headers: noStore });

        if (verifying) {
          const challenge = typeof body?.["challenge"] === "string" ? body["challenge"] : "";
          const code = typeof body?.["code"] === "string" ? body["code"] : "";
          try {
            const { fileRecoveryRequest } = await import("@/lib/auth/quarantine.server");
            if (!(await fileRecoveryRequest(email, challenge, code))) {
              return Response.json({ code: "confirmation_invalid" }, { status: 400, headers: noStore });
            }
            return Response.json({ ok: true }, { status: 202, headers: noStore });
          } catch {
            console.error("[recovery] confirmation_unavailable");
            return Response.json({ code: "confirmation_unavailable" }, { status: 503, headers: noStore });
          }
        }
        // Mailbox throttle is independent of IP; never expose account existence.
        const { sha256Hex } = await import("@/shared/platform/rate-limit-db.server");
        const mailboxLimit = await hitRateLimit("recovery-email", await sha256Hex(email), { limit: 3, windowSec: 600 }, { failClosed: true });
        const { generateToken } = await import("@/lib/auth/token-hash.server");
        let challenge = generateToken();
        if (mailboxLimit.ok) {
          try {
            const { issueRecoveryConfirmation } = await import("@/lib/auth/recovery-email.server");
            challenge = await issueRecoveryConfirmation(email, note, request);
          } catch {
            console.error("[recovery] confirmation_unavailable");
          }
        }
        return Response.json({ ok: true, challenge }, { status: 202, headers: noStore });
      },
    },
  },
});
