import { createFileRoute } from "@tanstack/react-router";

/**
 * DBSC refresh endpoint (W3C DBSC §5/§9): Chrome POSTs with
 * Sec-Secure-Session-Id (our signed binding token) when the bound cookie
 * expired; we answer 403 + Secure-Session-Challenge, Chrome retries with a
 * signed dbsc+jwt proof, and only then is the bound cookie re-issued.
 * A 4xx other than the challenge answer would terminate the DBSC session
 * in the browser, so refusals here are 403 with a fresh challenge or 401
 * only for a binding that no longer matches the sign-in session.
 */
async function handle(request: Request): Promise<Response> {
  const started = performance.now();
  const { paddedJsonResponse, shapeJsonResponse } = await import("@/lib/security/side-channel");
  const answer = async (body: unknown, status = 200, headers?: HeadersInit) =>
    shapeJsonResponse(paddedJsonResponse(body, { status, headers }), started);
  const { guardRequest } = await import("@/lib/api-guard.server");
  const limited = guardRequest(request, "auth-dbsc-refresh", 120, 60_000);
  if (limited) return shapeJsonResponse(limited, started);

  const {
    deviceRequestContext,
    deviceThumbprint,
    mintChallengeToken,
    spendDeviceChallenge,
    verifyBindingToken,
    verifyChallengeToken,
    verifyDbscProof,
  } = await import("@/lib/auth/device-binding.server");
  const { deviceBoundSetCookie, parseDbscProof } = await import("@/lib/auth/device-binding");
  const { constantTimeEqual } = await import("@/lib/auth/sudo-rules");

  const ctx = await deviceRequestContext(request).catch(() => null);
  if (!ctx) return answer({ code: "unauthorized" }, 401);
  const nowSec = Math.floor(Date.now() / 1000);
  const sessionId = request.headers.get("sec-secure-session-id") ?? "";
  const binding = await verifyBindingToken(sessionId, nowSec).catch(() => null);
  if (
    !binding ||
    binding.method !== "dbsc" ||
    binding.userId !== ctx.userId ||
    !constantTimeEqual(binding.sessionBinding, ctx.sessionBinding)
  )
    return answer({ code: "step_up_required", reason: "bound_without_proof" }, 401);

  const jwt = request.headers.get("secure-session-response");
  if (!jwt) {
    const { token } = await mintChallengeToken({
      userId: ctx.userId,
      sessionBinding: ctx.sessionBinding,
      purpose: "refresh",
      jwk: binding.jwk,
      nowSec,
    });
    return answer({ code: "challenge" }, 403, {
      "secure-session-challenge": `"${token}"`,
    });
  }

  const parsed = parseDbscProof(jwt);
  const challengeToken = typeof parsed?.payload.jti === "string" ? parsed.payload.jti : "";
  const challenge = challengeToken
    ? await verifyChallengeToken(challengeToken, nowSec).catch(() => null)
    : null;
  const proof =
    challenge &&
    challenge.purpose === "refresh" &&
    challenge.userId === ctx.userId &&
    constantTimeEqual(challenge.sessionBinding, ctx.sessionBinding) &&
    constantTimeEqual(challenge.thumbprint, await deviceThumbprint(binding.jwk))
      ? await verifyDbscProof({ jwt, expectedChallenge: challengeToken, boundJwk: binding.jwk }).catch(
          () => null,
        )
      : null;
  if (!proof || !challenge || !(await spendDeviceChallenge(challenge).catch(() => false)))
    return answer({ code: "step_up_required", reason: "bound_without_proof" }, 401);

  return answer({ ok: true, bound: true, method: "dbsc" }, 200, {
    "set-cookie": deviceBoundSetCookie(sessionId),
  });
}

export const Route = createFileRoute("/api_/v1/auth/dbsc/refresh")({
  server: { handlers: { POST: ({ request }) => handle(request) } },
});
