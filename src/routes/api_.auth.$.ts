// Guarded auth endpoint: missing provider credentials fail fast with a readable
// code instead of a generic 500 (see handleAuthRequest below).
import { createFileRoute } from "@tanstack/react-router";
import { authConfigurationReadiness, AUTH_UNAVAILABLE_TEXT } from "@/lib/auth-readiness";
import { logServerError } from "@/shared/platform/safe-errors";

/**
 * ROUT's own auth endpoint (self-hosted Better Auth).
 * First factor: passkey, one-time e-mail link or e-mail + password
 * (`sign-in-policy.ts`); with 2FA on, password and e-mail-link sign-ins need a
 * second step. Social providers can only be linked to a signed-in member.
 * Admins can never switch 2FA off.
 */

/** POST endpoints where the provider id travels in the JSON body. */
const SOCIAL_BODY_PATHS = new Set(["/sign-in/social", "/sign-in/oauth2", "/link-social", "/oauth2/link"]);
/** Callback errors that just mean "second/stale hit of the same callback". */
const STALE_CALLBACK_ERRORS = new Set(["state_mismatch", "please_restart_the_process", "invalid_code", "state_not_found"]);

/** Registration endpoints for the first passkey (`context` = sign-up ticket or recovery token). */
const REGISTER_PATHS = new Set(["/passkey/generate-register-options", "/passkey/verify-registration"]);

function json(body: unknown, status: number) {
  return Response.json(body, { status, headers: { "cache-control": "no-store" } });
}

/** `/callback/<provider>` (built-in) or `/oauth2/callback/<provider>` (generic). */
function providerFromPath(relativePath: string): string | null {
  const match = relativePath.match(/\/callback\/([a-z0-9-]+)$/);
  return match?.[1] ?? null;
}

async function providerFromBody(request: Request, relativePath: string): Promise<string | null> {
  if (request.method !== "POST" || !SOCIAL_BODY_PATHS.has(relativePath)) return null;
  try {
    const body = (await request.clone().json()) as { provider?: unknown; providerId?: unknown };
    const id = body.provider ?? body.providerId;
    return typeof id === "string" && id ? id : null;
  } catch {
    return null;
  }
}

const PROVIDER_NOT_CONFIGURED_MESSAGE =
  "Deze koppeling is nog niet ingesteld op de server.";

function providerNotConfigured(provider: string, missing: string[]) {
  console.warn(
    `[auth] provider "${provider}" has no credentials configured (missing: ${missing.join(", ") || "unknown"}) — refusing with provider_not_configured`,
  );
  return Response.json(
    { code: "provider_not_configured", provider, message: PROVIDER_NOT_CONFIGURED_MESSAGE },
    { status: 400, headers: { "cache-control": "no-store" } },
  );
}

/** Non-secret request facts for diagnosing cookie / state / host problems. */
function traceContext(request: Request, relativePath?: string) {
  const url = new URL(request.url);
  const cookieNames = (request.headers.get("cookie") ?? "")
    .split(";")
    .map((c) => c.split("=")[0]?.trim())
    .filter((n): n is string => typeof n === "string" && Boolean(n) && /auth|state|session/i.test(n));
  return {
    method: request.method,
    path: relativePath ?? url.pathname,
    hasCode: url.searchParams.has("code"),
    hasState: url.searchParams.has("state"),
    providerError: url.searchParams.get("error"),
    host: request.headers.get("host"),
    forwardedHost: request.headers.get("x-forwarded-host"),
    forwardedProto: request.headers.get("x-forwarded-proto"),
    betterAuthUrl: process.env["BETTER_AUTH_URL"] ?? process.env["NEXT_PUBLIC_APP_URL"] ?? null,
    authCookies: cookieNames, // names only, never values
  };
}

/**
 * Redirect for a new social member, or null. Only a `signup_disabled` refusal with a verified
 * provider profile qualifies; everything else (linking errors, stale callbacks) keeps its path.
 */
export async function socialOnboardingHandoff(res: Response, request: Request, profile: import("@/lib/auth/social-onboarding").CapturedSocialProfile | null): Promise<Response | null> {
  const loc = res.headers.get("location");
  if (!loc || !profile) return null;
  let error: string | null = null;
  try {
    error = new URL(loc, request.url).searchParams.get("error");
  } catch {
    return null;
  }
  if (error !== "signup_disabled") return null;
  const { onboardingFromProfile, signSocialOnboarding, onboardingCookie, SOCIAL_ONBOARD_PATH } = await import("@/lib/auth/social-onboarding");
  const data = onboardingFromProfile(profile);
  if (!data) return null;
  const { resolveAuthSecret } = await import("@/lib/better-auth.server");
  const secret = resolveAuthSecret()?.secret;
  if (!secret) return null;
  const ticket = await signSocialOnboarding(secret, data, Math.floor(Date.now() / 1000));
  const headers = new Headers({ location: SOCIAL_ONBOARD_PATH, "cache-control": "no-store" });
  // Keep Better Auth's own cookie updates (state cleanup) next to the onboarding ticket.
  for (const c of res.headers.getSetCookie?.() ?? []) headers.append("set-cookie", c);
  headers.append("set-cookie", onboardingCookie(ticket));
  console.info("[auth] new social member handed to passkey onboarding", { provider: data.provider });
  return new Response(null, { status: 302, headers });
}

export async function handleAuthRequest({ request }: { request: Request }) {
  // Side-channel shaping (CEILING-6): JSON auth answers are bucket-padded
  // and held to a timing class; redirects pass through (their Location is
  // the class). See src/lib/security/side-channel.ts.
  const started = performance.now();
  // Browser binding for magic links: the browser that requests a link
  // gets a fresh ml_binding nonce (HttpOnly, Secure, SameSite=Lax).
  // It is injected into the forwarded request so sendMagicLink can tag
  // the mailed URL for exactly this browser, and set on the response
  // so the browser stores it. Redemption without it (scanner
  // detonation, forwarded link) is refused below without consuming
  // the token. See magic-link-binding.server.ts.
  let bindingCookie: string | null = null;
  const pathname = new URL(request.url).pathname.replace(/\/+$/, "");
  if (request.method === "POST" && pathname.endsWith("/api/auth/sign-in/magic-link")) {
    const { newMlBindingNonce, rotateMlBinding } =
      await import("@/lib/auth/magic-link-binding.server");
    // Rotation keeps the previous nonces behind the fresh one, so a
    // link already in the inbox is not orphaned by this request —
    // including when this request sends no mail at all.
    const rotated = await rotateMlBinding(request, newMlBindingNonce());
    request = rotated.request;
    bindingCookie = rotated.setCookie;
  }
  let response = await handleAuthRequestInner({ request });
  if (bindingCookie) {
    const headers = new Headers(response.headers);
    for (const c of response.headers.getSetCookie?.() ?? []) headers.append("set-cookie", c);
    headers.append("set-cookie", bindingCookie);
    response = new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  }
  const { shapeJsonResponse } = await import("@/lib/security/side-channel");
  return shapeJsonResponse(response, started);
}

async function handleAuthRequestInner({ request }: { request: Request }) {
  try {
    const { createRoutAuth, isProviderConfigured, missingProviderKeys, resolveAuthSecret } = await import("@/lib/better-auth.server");

    // A provider without credentials must never reach Better Auth: it would
    // throw and surface as a generic 500. Fail fast with a readable code so
    // one unconfigured provider cannot break the handler or other methods.
    const pathname = new URL(request.url).pathname.replace(/\/+$/, "");
    const relativePath = pathname.startsWith("/api/auth")
      ? pathname.slice("/api/auth".length) || "/"
      : pathname;
    if (relativePath === "/change-email") return Response.json(
      { code: "passkey_email_change_required", message: "Wijzig je primaire e-mailadres via de beveiligde ROUT-accountpagina." },
      { status: 403, headers: { "cache-control": "no-store" } },
    );
    const { signInPathDecision, METHOD_DISABLED_MESSAGE, FIRST_FACTOR_PATHS } = await import("@/shared/lib/sign-in-policy");
    if (!signInPathDecision(relativePath).allow) {
      return json({ code: "method_disabled", message: METHOD_DISABLED_MESSAGE }, 410);
    }
    // Scanner-proof magic link: Better Auth redeems (and burns) the token on
    // GET /magic-link/verify, which is exactly the request mail scanners and
    // prefetchers make before the member clicks. A GET therefore only ever
    // renders the confirmation page — no token lookup, nothing consumed —
    // and redemption requires the same-origin POST of its form, rewritten
    // here to the GET the plugin registers. See magic-link-confirm.ts.
    // HEAD gets the same inert answer as GET (headers only): it is
    // the other scanner/prefetcher verb and must never fall through
    // to Better Auth's token-burning GET handler.
    if (relativePath === "/magic-link/verify" && (request.method === "GET" || request.method === "HEAD")) {
      const { magicLinkConfirmResponse } = await import("@/lib/auth/magic-link-confirm");
      return magicLinkConfirmResponse(request);
    }
    if (request.method === "HEAD") {
      // No other auth endpoint is HEAD-addressable; fail closed
      // instead of letting the framework guess a GET equivalent.
      return new Response(null, { status: 405, headers: { allow: "GET, POST", "cache-control": "no-store" } });
    }
    if (relativePath === "/magic-link/verify" && request.method === "POST") {
      // Same-origin proof + browser binding / code-proof assertion,
      // decided in one place (magic-link-gateway.server.ts). A
      // refusal is a readable page for a browser navigation (the
      // phone-without-cookie case), JSON for API-shaped callers, and
      // never reaches Better Auth: the token stays unconsumed.
      const { authorizeMagicLinkRedeem } = await import("@/lib/auth/magic-link-gateway.server");
      const decision = await authorizeMagicLinkRedeem(
        request,
        resolveAuthSecret()?.secret,
        Math.floor(Date.now() / 1000),
      );
      if (!decision.ok) return decision.response;
      request = decision.redeem.request;
    }
    // Zero-IP sketch layer over the whole auth surface (db/0334/0335):
    // RAM-only Count-Min Sketch, daily-rotating keyed HMAC, the client
    // address exists only transiently as sketch input — never stored,
    // never logged. Code-guessing paths get the strict rule; every
    // other POST a generous per-path ceiling; magic-link redemption
    // is capped too. Fail-closed: a broken counter refuses, it does
    // not wave guesses through. First-factor paths keep their own
    // stricter rule + ALTCHA below and are not double-counted here.
    const { LOCKOUT_PATHS } = await import("@/lib/auth/lockout.server");
    const lockoutFactor = request.method === "POST" ? LOCKOUT_PATHS[relativePath] : undefined;
    if (!FIRST_FACTOR_PATHS.has(relativePath) && (request.method === "POST" || relativePath === "/magic-link/verify")) {
      const { hitRateLimit, clientIp } = await import("@/shared/platform/rate-limit-db.server");
      const { RATE_RULES, tooManyRequests } = await import("@/shared/lib/rate-limit-rules");
      const rule = lockoutFactor || relativePath === "/two-factor/send-otp"
        ? RATE_RULES.authVerify
        : relativePath === "/magic-link/verify"
          ? RATE_RULES.authMagicVerify
          : RATE_RULES.authPost;
      const limit = await hitRateLimit("auth", `${clientIp(request)}:${relativePath}`, rule, { failClosed: true });
      if (!limit.ok) return tooManyRequests(limit.retryAfter);
    }
    // Password, e-mail link and reset requests: fail-closed rate limit + bot check first.
    if (request.method === "POST" && FIRST_FACTOR_PATHS.has(relativePath)) {
      const { hitRateLimit, clientIp } = await import("@/shared/platform/rate-limit-db.server");
      const { RATE_RULES, tooManyRequests } = await import("@/shared/lib/rate-limit-rules");
      const limit = await hitRateLimit("auth", `${clientIp(request)}:${relativePath}`, RATE_RULES.authAttempt, { failClosed: true });
      if (!limit.ok) return tooManyRequests(limit.retryAfter);
      const { verifyAltcha } = await import("@/lib/altcha.server");
      const altcha = await verifyAltcha(request.headers.get("x-altcha"), { request, action: "auth" });
      if (!altcha.ok) return json({ code: "altcha_invalid", message: "Botcontrole mislukt. Probeer het opnieuw." }, 400);
      // Per-mailbox cap, independent of IP: IP rotation must not turn
      // magic-link into a mail-bombing / credit-burning relay against
      // one victim mailbox. Fail-closed, keyed on the hashed mailbox,
      // and answered with the exact success shape so neither account
      // existence nor the limit itself leaks.
      if (relativePath === "/sign-in/magic-link") {
        const body = (await request.clone().json().catch(() => null)) as { email?: unknown } | null;
        const rawEmail = typeof body?.email === "string" ? body.email.trim().toLowerCase() : "";
        // +tag variants deliver to the same mailbox: one budget for all.
        const email = rawEmail.replace(/\+[^@]*@/, "@");
        if (email) {
          const { sha256Hex } = await import("@/shared/platform/rate-limit-db.server");
          const mailbox = await hitRateLimit(
            "magic-link-mailbox",
            await sha256Hex(email),
            { limit: 3, windowSec: 600 },
            { failClosed: true },
          );
          if (!mailbox.ok) return json({ status: true }, 200);
        }
      }
    }
    const provider = (await providerFromBody(request, relativePath)) ?? providerFromPath(relativePath);
    // Zero-trust admin portal: social/OAuth sign-in is refused server-side.
    const { appMode, socialLoginAllowed } = await import("@/shared/lib/app-mode");
    if (provider && !socialLoginAllowed(appMode())) {
      return Response.json(
        { code: "social_login_disabled", message: "Sociale logins zijn uitgeschakeld op het beheerportaal." },
        { status: 403, headers: { "cache-control": "no-store" } },
      );
    }
    if (provider && !isProviderConfigured(provider)) {
      return providerNotConfigured(provider, missingProviderKeys(provider));
    }

    // Configuration failures must precede mail, database-backed challenges and
    // passkeys. Never pretend that retrying a challenge can restore configuration.
    const { hasDatabase } = await import("@/shared/platform/neon");
    const readiness = authConfigurationReadiness(hasDatabase(), Boolean(resolveAuthSecret()));
    if (!readiness.ready) return Response.json(
      { code: readiness.code, message: AUTH_UNAVAILABLE_TEXT.nl },
      { status: 503, headers: { "cache-control": "no-store" } },
    );

    if (provider === "gitlab" && SOCIAL_BODY_PATHS.has(relativePath)) {
      const { gitlabRedirectUri } = await import("@/lib/better-auth.server");
      console.info(`[auth] gitlab redirect_uri=${gitlabRedirectUri()}`);
    }

    const auth = createRoutAuth(request);
    const hasCookie = /better-auth|session/i.test(request.headers.get("cookie") ?? "");
    const needsSession = REGISTER_PATHS.has(relativePath) || relativePath === "/two-factor/disable" || Boolean(lockoutFactor);
    const live = hasCookie && needsSession ? await auth.api.getSession({ headers: request.headers }).catch(() => null) : null;
    const liveUser = (live as { user?: { id?: unknown } } | null)?.user;
    const sessionUserId = typeof liveUser?.id === "string" ? liveUser.id : null;
    // Hard lockout (db/0335): reserve one of 5 attempts in Postgres
    // BEFORE the code reaches Better Auth, so parallel guesses cannot
    // race a check-then-record counter. Subject is the pending
    // challenge's account, or the session user for session-bound
    // verification. No challenge and no session: refused below.
    // Refusals use the same generic 429 shape as the sketch layer.
    let lockoutCtx: import("@/lib/auth/lockout.server").LockoutContext | null = null;
    if (lockoutFactor) {
      const lockout = await import("@/lib/auth/lockout.server");
      const secret = resolveAuthSecret()?.secret ?? "";
      lockoutCtx = await lockout.resolveChallengeContext(request, lockoutFactor, secret).catch(() => null);
      if (!lockoutCtx && sessionUserId) lockoutCtx = lockout.sessionContext(lockoutFactor, sessionUserId);
      if (!lockoutCtx) {
        // No live challenge and no session: the code cannot be judged
        // for anyone. Refuse here with the uniform invalid-code shape
        // instead of passing a burned/forged challenge to Better Auth
        // (which would refuse it too, but later and distinguishably).
        return json({ code: "INVALID_CODE", message: "Ongeldige code." }, 401);
      }
      const reserve = await lockout.reserveAttempt(lockoutCtx);
      if (!reserve.allowed) {
        const { tooManyRequests } = await import("@/shared/lib/rate-limit-rules");
        return tooManyRequests(Math.max(1, reserve.retryAfter));
      }
    }
    // 2FA is mandatory for admins: they can switch it off only after losing the role.
    if (relativePath === "/two-factor/disable" && sessionUserId) {
      const { authUserIsAdmin } = await import("@/lib/auth/second-factor.server");
      if (await authUserIsAdmin(sessionUserId)) {
        const { ADMIN_TWO_FACTOR_REQUIRED } = await import("@/shared/lib/sign-in-policy");
        return json({ code: ADMIN_TWO_FACTOR_REQUIRED, message: "Voor beheerders is tweestapsverificatie verplicht en kan ze niet uit." }, 403);
      }
    }
    // First-passkey enrollment must run signed out, so the ticket/token decides the account.
    if (REGISTER_PATHS.has(relativePath) && sessionUserId && new URL(request.url).searchParams.get("context")) {
      return json({ code: "sign_out_first", message: "Meld je eerst af om een nieuw account of herstel te starten." }, 409);
    }

    // Recovery codes are stored hashed: hash the submitted code before Better Auth compares.
    if (request.method === "POST" && relativePath === "/two-factor/verify-backup-code") {
      const body = (await request.clone().json().catch(() => ({}))) as Record<string, unknown>;
      if (typeof body["code"] === "string") {
        const { resolveAuthSecret } = await import("@/lib/better-auth.server");
        const { hashBackupCode } = await import("@/lib/auth/backup-code-hash");
        const pepper = resolveAuthSecret()?.secret ?? "";
        const headers = new Headers(request.headers);
        headers.delete("content-length");
        request = new Request(request.url, { method: "POST", headers, body: JSON.stringify({ ...body, code: await hashBackupCode(body["code"], pepper) }) });
      }
    }
    if (request.method === "POST" && relativePath === "/two-factor/view-backup-codes") {
      return Response.json({ code: "not_available", message: "Herstelcodes worden alleen gehasht bewaard." }, { status: 410 });
    }

    // Stap 5: verify the hardware attestation ourselves, then hand Better Auth the same
    // registration with fmt "none", so a broken or unknown statement can never block it.
    let attestation: { credentialId: string; verdict: import("@/lib/auth/passkey-attestation.server").AttestationVerdict } | null = null;
    if (request.method === "POST" && relativePath === "/passkey/verify-registration") {
      const body = (await request.clone().json().catch(() => null)) as { response?: import("@simplewebauthn/server").RegistrationResponseJSON } & Record<string, unknown> | null;
      if (body?.response?.response?.attestationObject && typeof body.response.id === "string") {
        const { verdictWithinBudget } = await import("@/lib/auth/passkey-attestation-record.server");
        const { stripAttestation } = await import("@/lib/auth/passkey-attestation.server");
        const verdict = await verdictWithinBudget(body.response);
        const stripped = await stripAttestation(body.response);
        if (stripped) {
          attestation = { credentialId: body.response.id, verdict };
          const headers = new Headers(request.headers);
          headers.delete("content-length");
          request = new Request(request.url, { method: "POST", headers, body: JSON.stringify({ ...body, response: stripped }) });
        }
      }
    }

    // OAuth callbacks run in a capture scope: when Better Auth refuses a new member with
    // `signup_disabled`, the verified provider profile becomes a signed onboarding ticket
    // (pending_passkey_setup) and the member continues to age + passkey, never to an error.
    const isCallback = request.method === "GET" && /\/callback\/[a-z0-9-]+$/.test(relativePath);
    let res: Response;
    if (isCallback) {
      const { runSocialCallback } = await import("@/lib/auth/social-onboarding-capture.server");
      const { result, profile } = await runSocialCallback(() => auth.handler(request));
      res = result;
      const handoff = await socialOnboardingHandoff(res, request, profile);
      if (handoff) return handoff;
    } else {
      res = await auth.handler(request);
    }
    if (lockoutCtx) {
      // Judge the reservation by the verifier's answer, awaited so the
      // 5th failure has invalidated the challenge and armed the
      // cooldown before this response leaves. 401 = wrong code;
      // anything else non-200 never judged the code, so the
      // reservation is handed back instead of burning budget.
      const lockout = await import("@/lib/auth/lockout.server");
      if (res.ok) await lockout.recordSuccess(lockoutCtx);
      else if (res.status === 401) await lockout.recordFailure(lockoutCtx);
      else await lockout.releaseAttempt(lockoutCtx);
    }
    if (relativePath === "/passkey/verify-registration" && res.ok) {
      const { readOnboardingCookie, clearOnboardingCookie } = await import("@/lib/auth/social-onboarding");
      if (readOnboardingCookie(request.headers.get("cookie"))) {
        const headers = new Headers(res.headers);
        headers.append("set-cookie", clearOnboardingCookie());
        res = new Response(res.body, { status: res.status, statusText: res.statusText, headers });
      }
    }
    if (relativePath === "/passkey/generate-register-options" && res.ok) {
      // Ask for the authenticator's attestation; only this field changes, the challenge stays.
      const options = await res.json() as Record<string, unknown>;
      return Response.json({ ...options, attestation: "direct" }, { status: res.status, headers: res.headers });
    }
    if (attestation && res.ok) {
      try {
        const { sql } = await import("@/shared/platform/neon");
        const owner = sessionUserId ?? ((await sql`select "userId" as uid from neon_auth.passkey where "credentialID" = ${attestation.credentialId} limit 1`) as { uid: string }[])[0]?.uid ?? null;
        if (owner) {
          const { recordVerdict } = await import("@/lib/auth/passkey-attestation-record.server");
          const outcome = await recordVerdict(owner, attestation.credentialId, attestation.verdict);
          console.info("[attestation]", { outcome, attested: attestation.verdict.attested, reason: attestation.verdict.attested ? null : attestation.verdict.reason });
        }
      } catch (err) {
        console.error("[attestation] persist skipped", err instanceof Error ? err.name : "error");
      }
    }
    if (relativePath === "/passkey/generate-authenticate-options" && res.ok) {
      // Ensure the browser requests biometric/PIN verification; the verified hook also checks UV.
      const options = await res.json() as Record<string, unknown>;
      return Response.json({ ...options, userVerification: "required" }, { status: res.status, headers: res.headers });
    }
    if (res.status >= 400 && !/callback/.test(relativePath)) {
      // Better Auth reports most failures as an error response, not a throw:
      // log the exact payload server-side instead of only a bare status code.
      try {
        console.error("[BetterAuth Error]:", { status: res.status, ...traceContext(request, relativePath) });
      } catch {
        /* a body-read failure must never break the response */
      }
    }
    if (/callback/.test(relativePath)) {
      // Better Auth reports state/cookie problems as a redirect with ?error=.
      const loc = res.headers.get("location") ?? "";
      const errParam = loc ? new URL(loc, request.url).searchParams.get("error") : null;
      if (res.status >= 400 || errParam) {
        // Dubbele/verlopen callback (bv. dubbelklik bij de provider): als de
        // eerste poging de sessie al aanmaakte, stil doorsturen i.p.v. foutpagina.
        // Linking errors (account taken, e-mail mismatch) must reach the
        // settings page — never be swallowed as a "duplicate callback".
        const stale = !errParam || STALE_CALLBACK_ERRORS.has(errParam);
        if (stale) try {
          const session = await createRoutAuth(request).api.getSession({ headers: request.headers });
          if (session?.user) {
            console.info("[auth] duplicate OAuth callback ignored; session already active", { error: errParam, path: relativePath });
            return new Response(null, { status: 302, headers: { location: "/auth/continue", "cache-control": "no-store" } });
          }
        } catch {
          /* fall through to the normal error */
        }
        console.error("[auth] OAuth callback rejected:", { status: res.status, error: errParam, ...traceContext(request, relativePath) });
      }
    }
    return res;
  } catch (err) {
    logServerError("auth-handler", err);
    const raw = err instanceof Error ? err.message : String(err);
    console.error("[auth] handler failed:", {
      name: err instanceof Error ? err.name : typeof err,
      ...traceContext(request),
    });
    const code = /interactive_transactions_unsupported|runtime_role_unsafe/.test(raw)
      ? "database_safety_blocked"
      : /PROVIDER_NOT_FOUND|provider[^\n]*(not found|not configured|not enabled|unknown provider)/i.test(raw)
      ? "provider_not_configured"
      : /SECRET/.test(raw)
        ? "missing_secret"
        : /DATABASE_URL/.test(raw)
          ? "missing_database"
          : /websocket|ECONN|ENOTFOUND|ETIMEDOUT|\bconnect\b|\bpool\b/i.test(raw)
            ? "db_connect"
            : /relation|column|does not exist/i.test(raw)
              ? "db_error"
              : "auth_error";
    if (code === "provider_not_configured") {
      console.warn("[auth] provider not configured (thrown by handler)");
    }
    const message = {
      database_safety_blocked: "Inloggen is tijdelijk niet beschikbaar: de veilige databaseverbinding is nog niet gereed.",
      missing_secret: "Inloggen is niet ingesteld: BETTER_AUTH_SECRET ontbreekt op de server.",
      missing_database: "Inloggen is niet ingesteld: DATABASE_URL ontbreekt op de server.",
      db_connect: "De database is niet bereikbaar vanaf de server. Probeer later opnieuw.",
      db_error: "Inloggen faalt door een databaseprobleem (tabellen). Probeer later opnieuw.",
      auth_error: "Inloggen faalt aan serverzijde. Probeer later opnieuw.",
      provider_not_configured: PROVIDER_NOT_CONFIGURED_MESSAGE,
    }[code];
    const status = code === "provider_not_configured" ? 400 : code === "database_safety_blocked" ? 503 : 500;
    return Response.json({ code, message }, { status, headers: { "cache-control": "no-store" } });
  }
}

export const Route = createFileRoute("/api_/auth/$")({
  server: {
    handlers: {
      GET: handleAuthRequest,
      POST: handleAuthRequest,
      HEAD: handleAuthRequest,
    },
  },
});
