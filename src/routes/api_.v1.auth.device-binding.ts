import { createFileRoute } from "@tanstack/react-router";

/**
 * /api/v1/auth/device-binding — WebCrypto device-bound sessions (CEILING-6).
 *   GET   { enforced, bound, method } (+ Secure-Session-Registration header
 *         for native DBSC when enforced and enrolment is authorised)
 *   POST  { action: "challenge", purpose, jwk }  -> { challenge }
 *         { action: "enroll", challenge, signature, jwk } -> bound cookie
 *         { action: "refresh", challenge, signature }     -> bound cookie re-issued
 *         { action: "sensitive", challenge, signature }   -> { ok: true }
 * Enrolment needs a fresh login or fresh step-up; a bound session without a
 * valid proof gets 401 step_up_required, never a silent downgrade. Every
 * answer is bucket-padded and held to a timing class (side-channel.ts).
 */
async function handle(request: Request): Promise<Response> {
  const started = performance.now();
  const { paddedJsonResponse, shapeJsonResponse } = await import("@/lib/security/side-channel");
  const answer = async (body: unknown, status = 200, headers?: HeadersInit) =>
    shapeJsonResponse(paddedJsonResponse(body, { status, headers }), started);

  const { guardRequest } = await import("@/lib/api-guard.server");
  const limited = guardRequest(request, "auth-device-binding", 60, 60_000);
  if (limited) return shapeJsonResponse(limited, started);

  const {
    deviceBindingEnforced,
    deviceRequestContext,
    mintBindingToken,
    mintChallengeToken,
    mintDbscEnrollChallenge,
    verifyBindingToken,
    verifyWebCryptoProof,
  } = await import("@/lib/auth/device-binding.server");
  const {
    dbscRegistrationHeader,
    deviceBoundSetCookie,
    enrollmentAuthorized,
    parseDevicePublicJwk,
  } = await import("@/lib/auth/device-binding");
  const { constantTimeEqual } = await import("@/lib/auth/sudo-rules");

  const ctx = await deviceRequestContext(request).catch(() => null);
  if (!ctx) return answer({ code: "unauthorized" }, 401);
  const nowSec = Math.floor(Date.now() / 1000);
  const binding = await verifyBindingToken(ctx.boundCookie, nowSec).catch(() => null);
  const bound =
    !!binding &&
    binding.userId === ctx.userId &&
    constantTimeEqual(binding.sessionBinding, ctx.sessionBinding);
  const enrollOk = enrollmentAuthorized({
    sessionCreatedAtSec: ctx.sessionCreatedAtSec,
    stepUpVerifiedAtSec: ctx.stepUpVerifiedAtSec,
    nowSec,
  });

  if (request.method === "GET") {
    const headers = new Headers();
    if (deviceBindingEnforced() && !bound && enrollOk) {
      const challenge = await mintDbscEnrollChallenge({
        userId: ctx.userId,
        sessionBinding: ctx.sessionBinding,
        nowSec,
      });
      headers.set("secure-session-registration", dbscRegistrationHeader(challenge));
    }
    return answer(
      { enforced: deviceBindingEnforced(), bound, method: bound ? binding.method : null },
      200,
      headers,
    );
  }

  const origin = request.headers.get("origin");
  if (origin && origin !== new URL(request.url).origin)
    return answer({ code: "forbidden" }, 403);
  const body = (await request.json().catch(() => null)) as Record<string, unknown> | null;
  if (!body) return answer({ code: "invalid_body" }, 400);
  const action = body["action"];

  if (action === "challenge") {
    const purpose = body["purpose"];
    if (purpose !== "enroll" && purpose !== "refresh" && purpose !== "sensitive")
      return answer({ code: "invalid_purpose" }, 400);
    if (purpose === "enroll" && !enrollOk)
      return answer({ code: "step_up_required", reason: "enrollment_requires_fresh_login_or_step_up" }, 401);
    const jwk = purpose === "enroll" ? parseDevicePublicJwk(body["jwk"]) : bound ? binding.jwk : null;
    if (!jwk)
      return answer(
        purpose === "enroll" ? { code: "invalid_jwk" } : { code: "step_up_required", reason: "bound_without_proof" },
        purpose === "enroll" ? 400 : 401,
      );
    const { token } = await mintChallengeToken({
      userId: ctx.userId,
      sessionBinding: ctx.sessionBinding,
      purpose,
      jwk,
      nowSec,
    });
    return answer({ challenge: token });
  }

  if (action === "enroll" || action === "refresh" || action === "sensitive") {
    const challenge = typeof body["challenge"] === "string" ? body["challenge"] : "";
    const signature = typeof body["signature"] === "string" ? body["signature"] : "";
    if (action === "enroll") {
      if (!enrollOk)
        return answer({ code: "step_up_required", reason: "enrollment_requires_fresh_login_or_step_up" }, 401);
      const jwk = parseDevicePublicJwk(body["jwk"]);
      if (!jwk) return answer({ code: "invalid_jwk" }, 400);
      const proof = await verifyWebCryptoProof({
        challengeToken: challenge,
        signature,
        jwk,
        userId: ctx.userId,
        sessionBinding: ctx.sessionBinding,
        purpose: "enroll",
        nowSec,
      }).catch(() => null);
      if (!proof) return answer({ code: "proof_invalid" }, 401);
      const minted = await mintBindingToken({
        userId: ctx.userId,
        sessionBinding: ctx.sessionBinding,
        method: "webcrypto",
        jwk,
        nowSec,
      });
      const { recordSecurityEvent } = await import("@/lib/audit-log.server");
      await recordSecurityEvent({ eventType: "device_binding.enrolled", userId: ctx.userId, payload: { method: "webcrypto" } });
      return answer({ ok: true, bound: true, method: "webcrypto" }, 200, {
        "set-cookie": deviceBoundSetCookie(minted.token),
      });
    }
    // refresh / sensitive: proof must come from the already-bound key.
    if (!bound) return answer({ code: "step_up_required", reason: "bound_without_proof" }, 401);
    const proof = await verifyWebCryptoProof({
      challengeToken: challenge,
      signature,
      jwk: binding.jwk,
      userId: ctx.userId,
      sessionBinding: ctx.sessionBinding,
      purpose: action,
      nowSec,
    }).catch(() => null);
    if (!proof) return answer({ code: "step_up_required", reason: "bound_without_proof" }, 401);
    if (action === "refresh") {
      return answer({ ok: true, bound: true, method: binding.method }, 200, {
        "set-cookie": deviceBoundSetCookie(ctx.boundCookie!),
      });
    }
    return answer({ ok: true });
  }

  return answer({ code: "invalid_action" }, 400);
}

export const Route = createFileRoute("/api_/v1/auth/device-binding")({
  server: { handlers: { GET: ({ request }) => handle(request), POST: ({ request }) => handle(request) } },
});
