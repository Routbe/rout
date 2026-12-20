import { createFileRoute } from "@tanstack/react-router";

/**
 * DBSC registration endpoint (W3C Device Bound Session Credentials §9.6).
 * Chrome POSTs here after a Secure-Session-Registration header, with the
 * hardware-backed public key in a `dbsc+jwt` Secure-Session-Response whose
 * `jti` copies our signed enrolment challenge. Enrolment still needs the
 * fresh-login/step-up gate: the session cookie alone never enrols a key.
 * Answers the JSON session instructions plus the short-lived bound cookie.
 */
async function handle(request: Request): Promise<Response> {
  const started = performance.now();
  const { paddedJsonResponse, shapeJsonResponse } = await import("@/lib/security/side-channel");
  const answer = async (body: unknown, status = 200, headers?: HeadersInit) =>
    shapeJsonResponse(paddedJsonResponse(body, { status, headers }), started);
  const { guardRequest } = await import("@/lib/api-guard.server");
  const limited = guardRequest(request, "auth-dbsc-register", 30, 60_000);
  if (limited) return shapeJsonResponse(limited, started);

  const {
    deviceRequestContext,
    mintBindingToken,
    spendDbscEnrollChallenge,
    verifyDbscProof,
  } = await import("@/lib/auth/device-binding.server");
  const { dbscSessionConfig, deviceBoundSetCookie, enrollmentAuthorized, parseDbscProof } =
    await import("@/lib/auth/device-binding");

  const ctx = await deviceRequestContext(request).catch(() => null);
  if (!ctx) return answer({ code: "unauthorized" }, 401);
  const nowSec = Math.floor(Date.now() / 1000);
  if (
    !enrollmentAuthorized({
      sessionCreatedAtSec: ctx.sessionCreatedAtSec,
      stepUpVerifiedAtSec: ctx.stepUpVerifiedAtSec,
      nowSec,
    })
  )
    return answer({ code: "step_up_required" }, 401);

  const jwt = request.headers.get("secure-session-response") ?? "";
  const parsed = parseDbscProof(jwt);
  const challenge = typeof parsed?.payload.jti === "string" ? parsed.payload.jti : "";
  const proof = challenge
    ? await verifyDbscProof({ jwt, expectedChallenge: challenge }).catch(() => null)
    : null;
  if (!proof) return answer({ code: "proof_invalid" }, 401);
  const spent = await spendDbscEnrollChallenge({
    challengeToken: challenge,
    userId: ctx.userId,
    sessionBinding: ctx.sessionBinding,
    nowSec,
  }).catch(() => false);
  if (!spent) return answer({ code: "proof_invalid" }, 401);

  const minted = await mintBindingToken({
    userId: ctx.userId,
    sessionBinding: ctx.sessionBinding,
    method: "dbsc",
    jwk: proof.jwk,
    nowSec,
  });
  const { recordSecurityEvent } = await import("@/lib/audit-log.server");
  await recordSecurityEvent({ eventType: "device_binding.enrolled", userId: ctx.userId, payload: { method: "dbsc" } });
  return answer(
    dbscSessionConfig({
      sessionIdentifier: minted.token,
      origin: new URL(request.url).origin,
    }),
    200,
    { "set-cookie": deviceBoundSetCookie(minted.token) },
  );
}

export const Route = createFileRoute("/api_/v1/auth/dbsc/register")({
  server: { handlers: { POST: ({ request }) => handle(request) } },
});
