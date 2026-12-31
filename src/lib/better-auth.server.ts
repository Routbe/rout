import { betterAuth } from "better-auth";
import { genericOAuth } from "better-auth/plugins/generic-oauth";
import { twoFactor } from "better-auth/plugins/two-factor";
import { magicLink } from "better-auth/plugins/magic-link";
import { magicLinkTwoFactor } from "@/lib/auth/magic-link-two-factor";
import { symmetricDecrypt } from "better-auth/crypto";
import { hashedBackupCodeStore } from "@/lib/auth/backup-code-hash";
import { passkey } from "@better-auth/passkey";
import { github as githubProvider, gitlab as gitlabProvider, google as googleProvider } from "better-auth/social-providers";
import { capturingProvider } from "@/lib/auth/social-onboarding-capture.server";
import { GatewayPool, databaseTransport, hasDatabase } from "@/shared/platform/neon";
import { betterAuthDatabase } from "@/lib/neon-kysely.server";
import { APP_DOMAINS } from "@/shared/lib/app-domains";
import { canonicalAppUrl, isApprovedHost } from "@/lib/app-url";
import { EXPLICIT_ACCOUNT_LINKING } from "@/lib/identity/link-rules";
import { SESSION_FRESH_AGE_SEC, SESSION_MAX_AGE_SEC, SESSION_REFRESH_AFTER_SEC, TRUST_DEVICE_MAX_AGE_SEC } from "@/lib/auth/session-policy";
import { AUTH_COOKIE_ATTRIBUTES, configuredAuthOrigin , chooseAuthBaseUrl } from "@/lib/auth-origin";
import { logServerError } from "@/shared/platform/safe-errors";
import { fediverseSession } from "@/lib/auth/fediverse-session";
import { recoveryLoginSession } from "@/lib/auth/recovery-login-session";
import { opaquePasswordAuth } from "@/lib/auth/opaque-password-plugin";
import { fetchNativeUserInfo, nativeOidcEndpoints } from "@/lib/oauth/native-endpoints";
import { resolveAppleClientSecret } from "@/lib/auth/apple-client-secret.server";

/**
 * Self-hosted Better Auth — ROUT's own identity layer (System A).
 *
 * Sign-in: passkey (WebAuthn/FIDO2), one-time e-mail link or an OPAQUE password
 * (RFC 9807, opaque-password-plugin.ts: the password never reaches the server).
 * Better Auth's own e-mail + password is off. With 2FA switched on, password and
 * e-mail-link sign-ins need a second step (authenticator app, SMS, recovery code
 * or passkey); admins must have 2FA on. Configured social providers also sign in
 * existing members on the public portal. New accounts only through the signed
 * sign-up ticket (consent/age) plus a first passkey or an OPAQUE password.
 * Data lives in the `neon_auth` schema.
 *
 * Providers are only enabled when their credentials are present, so a missing
 * key disables that button instead of crashing sign-in.
 *
 * Cookies: strictly functional (session + OAuth state/CSRF), always
 * HttpOnly + Secure + SameSite=Lax. No trackers, no third-party cookies.
 */

function env(name: string): string | undefined {
  const value = process.env[name];
  return value && value.trim() ? value.trim() : undefined;
}

/** Alternative names people commonly use on Vercel (Auth.js style). */
const ALIASES: Record<string, string[]> = {
  GOOGLE_CLIENT_ID: ["GOOGLE_OAUTH_CLIENT_ID", "AUTH_GOOGLE_ID", "GOOGLE_ID"],
  GOOGLE_CLIENT_SECRET: ["GOOGLE_OAUTH_CLIENT_SECRET", "AUTH_GOOGLE_SECRET", "GOOGLE_SECRET"],
  GITHUB_CLIENT_ID: ["GITHUB_OAUTH_CLIENT_ID", "AUTH_GITHUB_ID", "GITHUB_ID"],
  GITHUB_CLIENT_SECRET: ["GITHUB_OAUTH_CLIENT_SECRET", "AUTH_GITHUB_SECRET", "GITHUB_SECRET"],
  GITLAB_CLIENT_ID: ["GITLAB_OAUTH_CLIENT_ID", "AUTH_GITLAB_ID", "GITLAB_ID"],
  GITLAB_CLIENT_SECRET: ["GITLAB_OAUTH_CLIENT_SECRET", "AUTH_GITLAB_SECRET", "GITLAB_SECRET"],
  APPLE_CLIENT_ID: ["APPLE_OAUTH_CLIENT_ID", "AUTH_APPLE_ID", "APPLE_ID"],
  APPLE_CLIENT_SECRET: ["APPLE_OAUTH_CLIENT_SECRET", "AUTH_APPLE_SECRET", "APPLE_SECRET"],
  BETTER_AUTH_SECRET: ["AUTH_SECRET"],
};

function envAny(name: string): string | undefined {
  return env(name) ?? (ALIASES[name] ?? []).map(env).find(Boolean);
}

/**
 * Better Auth requires a dedicated signing secret, never database credentials.
 */
export function resolveAuthSecret(): { secret: string; derived: boolean } | null {
  const direct = envAny("BETTER_AUTH_SECRET");
  if (direct && direct.length >= 32) return { secret: direct, derived: false };
  return null;
}

function pair(id: string, secret: string) {
  const clientId = envAny(id);
  const clientSecret = envAny(secret);
  return clientId && clientSecret ? { clientId, clientSecret } : null;
}

/**
 * Apple pair: the client secret is minted from the .p8 triple when
 * provisioned (APPLE_SIGNIN_TEAM_ID/KEY_ID/PRIVATE_KEY_P8), else the
 * static APPLE_CLIENT_SECRET as before. See apple-client-secret.server.ts.
 */
function applePair() {
  const clientId = envAny("APPLE_CLIENT_ID");
  if (!clientId) return null;
  const clientSecret = resolveAppleClientSecret({
    APPLE_CLIENT_ID: clientId,
    APPLE_CLIENT_SECRET: envAny("APPLE_CLIENT_SECRET"),
    APPLE_SIGNIN_TEAM_ID: env("APPLE_SIGNIN_TEAM_ID"),
    APPLE_SIGNIN_KEY_ID: env("APPLE_SIGNIN_KEY_ID"),
    APPLE_SIGNIN_PRIVATE_KEY_P8: env("APPLE_SIGNIN_PRIVATE_KEY_P8"),
  });
  return clientSecret ? { clientId, clientSecret } : null;
}

/** First-party publieke PKCE-client voor de native "ROUT ID"-login (db/78). */
export const NATIVE_OIDC_CLIENT_ID = "rout_native_self";

/** oidc is geconfigureerd als álle OIDC_* er zijn, of géén enkele (native fallback). */
function oidcConfigured(): boolean {
  const keys = ["OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_DISCOVERY_URL"];
  const present = keys.filter((k) => Boolean(envAny(k)));
  return present.length === 0 || present.length === keys.length;
}

/** Origin the browser is actually using (proxy-aware: x-forwarded-host/proto). */
function requestOrigin(request?: Request): string | null {
  if (!request) return null;
  const forwarded = request.headers.get("x-forwarded-host")?.split(",")[0]?.trim();
  const host = forwarded || request.headers.get("host") || new URL(request.url).host;
  if (!host) return null;
  const local = /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(host);
  const fwdProto = request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase();
  const proto = fwdProto === "http" || fwdProto === "https" ? fwdProto : local ? "http" : "https";
  // Behind Vercel's proxy the hop may report http; a non-local host is always https.
  return `${local ? proto : "https"}://${host}`;
}

/** The base URL OAuth callbacks are built on: the approved request host first, else configured, else canonical. */
function baseUrlFor(request?: Request): string {
  const origin = requestOrigin(request);
  return chooseAuthBaseUrl(origin, Boolean(origin && isApprovedHost(new URL(origin).host)), configuredAuthOrigin(process.env), canonicalAppUrl());
}

export { baseUrlFor as authBaseUrlFor };

/** Canonical https origin (no trailing slash) the OAuth providers are registered on. */
export function canonicalAuthOrigin(): string {
  const raw = (configuredAuthOrigin(process.env) ?? canonicalAppUrl()).trim();
  const base = raw.replace(/\/+$/, "").replace(/\/api\/auth$/, "");
  const url = new URL(/^https?:\/\//.test(base) ? base : `https://${base}`);
  const local = /^(localhost|127\.0\.0\.1)$/.test(url.hostname);
  return `${local ? url.protocol.replace(":", "") : "https"}://${url.host}`;
}

/** Exact GitLab redirect_uri: GITLAB_REDIRECT_URI override, else <canonical>/api/auth/callback/gitlab. */
export function gitlabRedirectUri(): string {
  const override = env("GITLAB_REDIRECT_URI")?.trim().replace(/\/+$/, "");
  if (override) return override.replace(/^http:\/\/(?!localhost|127\.0\.0\.1)/, "https://");
  return `${canonicalAuthOrigin()}/api/auth/callback/gitlab`;
}

function gitlabIssuer(): string {
  return (env("GITLAB_ISSUER")?.trim() || "https://gitlab.com").replace(/\/+$/, "");
}

/** On the admin portal, sign-in mails go only to admin addresses (silently, no enumeration). */
async function mayReceiveSignInMail(email: string): Promise<boolean> {
  const { isAdminMode } = await import("@/shared/lib/app-mode");
  if (!isAdminMode()) return true;
  const { canUseAdminEmail } = await import("@/lib/auth/owner-admin.server");
  return canUseAdminEmail(email);
}

/**
 * Binds this browser's tour draft to exactly this sign-in link (single-use nonce in
 * the callback URL, see tour-draft-link.ts) and returns the link to send. Never
 * stores anything under the bare e-mail address: whoever requests a link for an
 * address they do not own can therefore not plant a draft on that account.
 */
async function linkTourDraft(request: Request | undefined, email: string, url: string): Promise<string> {
  try {
    const raw = (request?.headers.get("cookie") ?? "").split(";").map((c) => c.trim()).find((c) => c.startsWith("rout_tour_draft="));
    const token = raw ? decodeURIComponent(raw.slice("rout_tour_draft=".length)) : "";
    if (!/^[0-9a-f]{64}$/.test(token)) return url;
    const { readTourDraftByToken, upsertTourDraftForLink } = await import("@/lib/tour-draft.server");
    const draft = await readTourDraftByToken(token);
    if (!draft) return url;
    const { newTourLinkNonce, withTourLinkNonce } = await import("@/lib/tour-draft-link");
    const nonce = newTourLinkNonce();
    await upsertTourDraftForLink(email, nonce, draft);
    return withTourLinkNonce(url, nonce);
  } catch (err) {
    logServerError("auth-draft-link", err);
    return url;
  }
}

export function createRoutAuth(request?: Request) {
  // Both transports share the same guarded adapter, including auth and ALTCHA.
  if (!hasDatabase()) {
    console.error("[auth] no runtime database configured.");
    throw new Error("DATABASE_URL ontbreekt: geen databaseverbinding ingesteld.");
  }
  const resolved = resolveAuthSecret();
  if (!resolved) throw new Error("BETTER_AUTH_SECRET ontbreekt.");
  const secret = resolved.secret;

  const socialProviders: Record<string, unknown> = {};
  const google = pair("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET");
  // disableSignUp stays on: a new member is handed to the passkey onboarding instead
  // (social-onboarding.ts); capturingProvider only notes the verified userinfo for that hand-off.
  if (google) socialProviders["google"] = capturingProvider(googleProvider as never, { ...google, prompt: "select_account", disableSignUp: true });
  const github = pair("GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET");
  if (github) socialProviders["github"] = capturingProvider(githubProvider as never, { ...github, disableSignUp: true });
  const gitlab = pair("GITLAB_CLIENT_ID", "GITLAB_CLIENT_SECRET");
  if (gitlab) {
    // Pinned so GitLab (Group Application) always sees the exact registered URI,
    // whatever host the visitor used. read_user is added by Better Auth itself.
    socialProviders["gitlab"] = capturingProvider(gitlabProvider as never, {
      ...gitlab,
      disableSignUp: true,
      issuer: gitlabIssuer(),
      redirectURI: gitlabRedirectUri(),
      scope: ["openid", "profile", "email"],
    });
  }
  const apple = applePair();
  if (apple) socialProviders["apple"] = { ...apple, disableSignUp: true, appBundleIdentifier: env("APPLE_APP_BUNDLE_IDENTIFIER") };

  // Explicit linking remains unchanged; public sign-in cannot create accounts implicitly.
  const plugins: unknown[] = [
    fediverseSession(),
    recoveryLoginSession(),
    // Password sign-in/sign-up only through OPAQUE + Hashcash (Stap 3, db/0270).
    opaquePasswordAuth(),
    magicLink({
      expiresIn: 60 * 15,
      // New accounts only through the passkey sign-up (consent + age checks).
      disableSignUp: true,
      sendMagicLink: async ({ email, url: issued }: { email: string; url: string }) => {
        // Deferred past the response: whether this address may receive
        // sign-in mail (admin portal) or how long the mail provider
        // takes must not be measurable in the response time. Without
        // platform lifetime support runDeferred awaits instead.
        const { runDeferred } = await import("@/lib/background-task.server");
        await runDeferred(async () => {
          if (!(await mayReceiveSignInMail(email))) return;
          const drafted = await linkTourDraft(request, email, issued);
          // Browser binding: tag the mailed URL for the browser that
          // requested it (ml_binding cookie, set by the gateway on
          // POST /sign-in/magic-link). Without the cookie the link
          // cannot redeem by click — scanner detonation and forwarded
          // links die at the gateway without consuming the token —
          // while the code in the same mail stays the cross-device
          // path. See magic-link-binding.server.ts.
          const { bindMagicLinkUrl, mlBindingNonceFromRequest } =
            await import("@/lib/auth/magic-link-binding.server");
          const url = request
            ? bindMagicLinkUrl(secret, drafted, mlBindingNonceFromRequest(request))
            : drafted;
          const { sendLocalizedEmail, localeFromRequest } = await import("@/lib/email.server");
          const { issueLoginCode } = await import("@/lib/login-code.server");
          const code = await issueLoginCode(email, url);
          await sendLocalizedEmail({ to: email, intent: "magic-link", locale: localeFromRequest(request), payload: { link: url, code: code ?? undefined } });
        });
      },
    }),
  ];

  const genericConfigs: unknown[] = [];
  // "ROUT ID" (voorheen Keycloak): zonder externe OIDC_*-configuratie valt deze
  // provider terug op onze EIGEN sovereign OIDC-provider (publieke PKCE-client
  // `rout_native_self`, geen externe sleutels nodig). Met OIDC_* ingesteld
  // wijst hij naar die externe Keycloak-compatible provider.
  const oidc = pair("OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET");
  const discoveryUrl = env("OIDC_DISCOVERY_URL");
  if (oidc && discoveryUrl) {
    genericConfigs.push({ providerId: "oidc", discoveryUrl, ...oidc, scopes: ["openid", "email", "profile"], pkce: true, disableSignUp: true });
  } else if (!oidc && !discoveryUrl) {
    // Our own issuer: endpoints come from the same source as the discovery
    // document, so sign-in never fetches its own discovery over HTTP (which
    // failed on cold or protected hosts and skipped the provider).
    const ep = nativeOidcEndpoints();
    genericConfigs.push({
      providerId: "oidc",
      disableSignUp: true,
      clientId: NATIVE_OIDC_CLIENT_ID,
      authorizationUrl: ep.authorizationUrl,
      tokenUrl: ep.tokenUrl,
      userInfoUrl: ep.userInfoUrl,
      endSessionEndpoint: ep.endSessionUrl,
      scopes: ["openid", "email", "profile"],
      pkce: true,
      // Identity only from userinfo with the access token; `sub` stays the account subject.
      getUserInfo: (tokens: { accessToken?: string }) => fetchNativeUserInfo(ep.userInfoUrl, tokens.accessToken),
    });
  }

  // Infomaniak (Zwitserland) — native OIDC, geen tussenpartij.
  const infomaniak = pair("INFOMANIAK_CLIENT_ID", "INFOMANIAK_CLIENT_SECRET");
  if (infomaniak) {
    genericConfigs.push({
      providerId: "infomaniak",
      disableSignUp: true,
      ...infomaniak,
      authorizationUrl: "https://login.infomaniak.com/authorize",
      tokenUrl: "https://login.infomaniak.com/token",
      userInfoUrl: "https://login.infomaniak.com/oauth2/userinfo",
      scopes: ["openid", "email", "profile"],
      pkce: true,
      // Identity comes only from Infomaniak's userinfo endpoint (server-to-server,
      // authenticated with the access token). The id_token is never decoded here:
      // its signature is not verified, so its claims cannot be trusted.
      getUserInfo: async (tokens: { idToken?: string; accessToken?: string }) => {
        if (!tokens.accessToken) return null;
        let p: Record<string, unknown>;
        try {
          const r = await fetch("https://login.infomaniak.com/oauth2/userinfo", {
            headers: { authorization: `Bearer ${tokens.accessToken}` },
          });
          if (!r.ok) return null;
          p = (await r.json()) as Record<string, unknown>;
        } catch {
          return null;
        }
        const id = p["sub"] ?? p["id"];
        if (!id || typeof p["email"] !== "string") return null;
        return {
          id: String(id),
          email: (p["email"] as string).toLowerCase(),
          name: (p["name"] as string) ?? (p["display_name"] as string) ?? undefined,
          image: (p["picture"] as string) ?? undefined,
          emailVerified: p["email_verified"] === true,
        };
      },
      mapProfileToUser: (p: Record<string, unknown>) => ({
        email: typeof p["email"] === "string" ? (p["email"] as string).toLowerCase() : undefined,
        name: (p["name"] as string) ?? (p["display_name"] as string) ?? undefined,
        image: (p["picture"] as string) ?? undefined,
        // Alleen expliciet bevestigde adressen gelden als geverifieerd.
        emailVerified: p["email_verified"] === true,
      }),
    });
  }
  if (genericConfigs.length) plugins.push(genericOAuth({ config: genericConfigs as never }));

  const origin = baseUrlFor(request);

  // Second step: authenticator app (TOTP), SMS code (verified number only) or recovery code.
  // E-mail is never a second factor: the e-mail link is already a first factor.
  plugins.push(
    twoFactor({
      issuer: "ROUT",
      allowPasswordless: true,
      // Explicit trusted-device lifetime (audit S3): 30 days, then 2FA again.
      trustDeviceMaxAge: TRUST_DEVICE_MAX_AGE_SEC,
      // Pinned, never the plugin default (10 / fixed 900 s): the hard
      // budget is the gateway reserve + exponential cooldown in
      // db/0335 (60 s doubling, cap 3600 s); this is defence in depth
      // if a verify ever reaches Better Auth without the gateway.
      // 60 s here so it never overrides the exponential schedule.
      accountLockout: { enabled: true, maxFailedAttempts: 5, durationSeconds: 60 },
      otpOptions: {
        digits: 6,
        period: 5,
        storeOTP: "hashed",
        allowedAttempts: 5,
        sendOTP: async ({ user, otp }: { user: { id: string }; otp: string }) => {
          const { sendSecondFactorSms } = await import("@/lib/auth/second-factor.server");
          if (!(await sendSecondFactorSms(user.id, otp))) console.warn("[2fa] no verified phone or SMS provider; code not sent");
        },
      },
      // 10 one-time recovery codes, stored only as peppered PBKDF2 hashes.
      backupCodeOptions: {
        amount: 10,
        length: 10,
        storeBackupCodes: hashedBackupCodeStore(secret, (data) => symmetricDecrypt({ key: secret, data })),
      },
      schema: { twoFactor: { modelName: "neon_auth.twoFactor" } },
    } as never),
    magicLinkTwoFactor({
      describe: async (authUserId) => (await import("@/lib/auth/second-factor.server")).secondFactorFacts(authUserId),
    }),
    passkey({
      rpID: new URL(origin ?? canonicalAppUrl()).hostname,
      rpName: "ROUT",
      origin: origin ?? canonicalAppUrl(),
      schema: { passkey: { modelName: "neon_auth.passkey" } },
      // Discoverable credential + mandatory biometric/PIN: phishing-resistant, no username needed.
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      registration: {
        // First passkey without a session only with a signed sign-up ticket or an
        // admin-approved recovery token (passkey-enrollment.server.ts).
        requireSession: false,
        resolveUser: async ({ context }: { context?: string | null }) => {
          const { resolveEnrollment } = await import("@/lib/auth/passkey-enrollment.server");
          return resolveEnrollment(secret, context);
        },
        afterVerification: async ({ ctx, context }: { ctx: { context: { internalAdapter: never } }; context?: string | null }) => {
          const { finalizeEnrollment } = await import("@/lib/auth/passkey-enrollment.server");
          return finalizeEnrollment(secret, ctx.context.internalAdapter, context);
        },
      },
      authentication: {
        afterVerification: async ({ verification, clientData, ctx }: { verification: { authenticationInfo: { userVerified: boolean } }; clientData: { id: string }; ctx: { setCookie: (name: string, value: string, attributes: { httpOnly: boolean; secure: boolean; sameSite: "strict"; path: string; maxAge: number }) => void } }) => {
          // A fresh password/email session is never evidence of biometric verification.
          if (!verification.authenticationInfo.userVerified) return;
          const { sql } = await import("@/shared/platform/neon");
          const rows = await sql`select u.id from public.users u join neon_auth.passkey p
            on p."userId"::text = coalesce(u.auth_user_id::text, u.user_metadata->>'neon_auth_id')
            where p."credentialID" = ${clientData.id} limit 1`;
          const userId = rows[0]?.["id"];
          if (typeof userId !== "string") return;
          const { grantStepUp } = await import("@/lib/auth/step-up.server");
          await grantStepUp(userId, "passkey", (name, value) => ctx.setCookie(name, value, { httpOnly: true, secure: true, sameSite: "strict", path: "/", maxAge: 120 }));
        },
      },
    } as never),
  );

  return betterAuth({
    appName: "ROUT",
    baseURL: baseUrlFor(request),
    basePath: "/api/auth",
    secret,
    database: betterAuthDatabase() as never,
    user: { modelName: "neon_auth.user" },
    session: {
      modelName: "neon_auth.session",
      // 7-day idle window, hourly sliding refresh (= token rotation once
      // hardening is on), 30-day absolute cap in the database (S1).
      expiresIn: SESSION_MAX_AGE_SEC,
      updateAge: SESSION_REFRESH_AFTER_SEC,
      // Explicit fresh age (audit S4): sensitive auth operations need a
      // session younger than an hour, never a plugin default.
      freshAge: SESSION_FRESH_AGE_SEC,
    },
    account: {
      modelName: "neon_auth.account",
      accountLinking: EXPLICIT_ACCOUNT_LINKING,
      // Provider access/refresh/id tokens are encrypted at rest, never raw
      // (S2); db/0331 nulls the rows written before this was on.
      encryptOAuthTokens: true,
    },
    verification: {
      modelName: "neon_auth.verification",
      // Magic-link/state identifiers are stored as SHA-256 digests only.
      storeIdentifier: "hashed",
    },
    databaseHooks: {
      user: {
        create: {
          // Registration only through a verified first passkey or an OPAQUE password
          // upload, both behind the signed sign-up ticket (account-creation-scope.ts).
          before: async () => {
            const { isApprovedAccountCreation, PASSKEY_SIGNUP_REQUIRED } = await import("@/lib/auth/account-creation-scope");
            if (!isApprovedAccountCreation()) {
              console.warn("[auth] refused account creation outside the passkey or OPAQUE sign-up");
              const { APIError } = await import("better-auth/api");
              throw new APIError("FORBIDDEN", { code: PASSKEY_SIGNUP_REQUIRED, message: "Nieuwe accounts kunnen alleen met een passkey of een beveiligd wachtwoord worden aangemaakt." });
            }
          },
        },
      },
      session: {
        create: {
          // Zero-IP contract (db/0334): session."ipAddress" is pinned
          // NULL by CHECK, but Better Auth writes "" (not null) when
          // disableIpTracking is on, which failed every session INSERT
          // with SQLSTATE 23514 -> HTTP 500 on magic-link verify and
          // fresh passkey login (2026-12-19). Normalise at the write
          // boundary: ipAddress always null, empty userAgent null.
          // Audit 2026-12-19: the only other 0334 always-null columns
          // are ip_hash on user_sessions/ledgers, written null by app
          // code already (links.server, oidc-identifiers, audit definer).
          before: async (session: { ipAddress?: string | null; userAgent?: string | null }) => ({
            data: {
              ...session,
              ipAddress: null,
              userAgent: session.userAgent?.trim() ? session.userAgent : null,
            },
          }),
          after: async (session: { id: string; userId?: string; userAgent?: string | null }) => {
            if (!session.userId) return;
            const { sql } = await import("@/shared/platform/neon");
            const rows = await sql`select id from public.users where auth_user_id::text=${session.userId} or user_metadata->>'neon_auth_id'=${session.userId} limit 1`;
            const id = rows[0]?.["id"];
            if (typeof id === "string") {
              const { appendEncryptedUserEvent } = await import("@/lib/ledger/ledger.server");
              await appendEncryptedUserEvent(id, { event_type: "sign_in", timestamp: new Date().toISOString() });
            }
            const { later, notifyNewSignIn } = await import("./site-mail.server");
            later(() => notifyNewSignIn(session.userId as string, session.id, session.userAgent ?? null));
          },
        },
      },
    },
    // Plain e-mail + password stays off: a password exists only as an OPAQUE record
    // (opaque-password-plugin.ts), so the server never receives it, not even hashed.
    emailAndPassword: { enabled: false },
    socialProviders: socialProviders as never,
    plugins: plugins as never,
    trustedOrigins: [
      canonicalAppUrl(),
      // Exact first-party https hosts only. No http, no subdomain wildcards:
      // user subdomains carry user content and must never be a trusted
      // auth origin (clickjacking / same-site CSRF chain, audit H4).
      ...APP_DOMAINS.map((d) => `https://${d}`),
      "https://www.rout.be",
      "https://www.dlp.li",
      "https://app.dlp.li",
      "https://rout.dlp.li",
      "http://localhost:8080",
      "http://127.0.0.1:8080",
      ...[configuredAuthOrigin(process.env)].flatMap((u) => {
        try {
          return u ? [new URL(/^https?:\/\//.test(u.trim()) ? u.trim() : `https://${u.trim()}`).origin] : [];
        } catch {
          return [];
        }
      }),
      ...(origin && isApprovedHost(new URL(origin).host) ? [origin] : []),
    ],
    advanced: {
      // __Host- prefix on every session/CSRF cookie: Secure + Path=/ + no
      // Domain, so a user subdomain can never plant or overwrite them.
      // useSecureCookies stays false only to stop Better Auth prepending
      // __Secure- in front of the explicit __Host- names; the Secure
      // attribute itself is forced by AUTH_COOKIE_ATTRIBUTES (production is
      // https behind the proxy even when the internal hop says http).
      useSecureCookies: false,
      cookies: Object.fromEntries(
        [
          "session_token", "session_data", "account_data", "dont_remember",
          "oauth_state", "state", "two_factor", "trust_device", "better-auth-passkey",
        ].map((name) => [name, { name: `__Host-better-auth.${name}` }]),
      ),
      // lax lets the top-level OAuth redirect back carry the state cookie.
      defaultCookieAttributes: AUTH_COOKIE_ATTRIBUTES,
      // Zero-IP: Better Auth must never persist a client address on the
      // session row (neon_auth.session."ipAddress"); db/0334 nulls the
      // historical values and adds a CHECK that keeps the column null.
      // Rate limiting reads the edge headers itself (client-ip.ts) and
      // counts only in volatile sketches, so nothing needs the address
      // stored. disableIpTracking also stops Better Auth deriving one.
      ipAddress: { disableIpTracking: true },
      database: { generateId: () => crypto.randomUUID() },
    },
    telemetry: { enabled: false },
  });
}

/** Which sign-in buttons are actually configured (for the UI). */
export function enabledProviders(): string[] {
  const list: string[] = [];
  if (pair("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET")) list.push("google");
  if (pair("GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET")) list.push("github");
  if (pair("GITLAB_CLIENT_ID", "GITLAB_CLIENT_SECRET")) list.push("gitlab");
  if (applePair()) list.push("apple");
  if (oidcConfigured()) list.push("oidc");
  if (pair("INFOMANIAK_CLIENT_ID", "INFOMANIAK_CLIENT_SECRET")) list.push("infomaniak");
  return list;
}

const PROVIDER_KEYS: Record<string, string[]> = {
  google: ["GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET"],
  github: ["GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET"],
  gitlab: ["GITLAB_CLIENT_ID", "GITLAB_CLIENT_SECRET"],
  apple: ["APPLE_CLIENT_ID", "APPLE_CLIENT_SECRET"],
  oidc: ["OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_DISCOVERY_URL"],
  infomaniak: ["INFOMANIAK_CLIENT_ID", "INFOMANIAK_CLIENT_SECRET"],
};

/** Is a sign-in provider fully configured? Names only — never values. */
export function isProviderConfigured(id: string): boolean {
  if (id === "oidc") return oidcConfigured();
  if (id === "apple") return Boolean(applePair());
  const keys = PROVIDER_KEYS[id];
  if (!keys) return false;
  return keys.every((k) => Boolean(envAny(k)));
}

/** Key NAMES a provider still misses — safe for logs and diagnostics. */
export function missingProviderKeys(id: string): string[] {
  if (id === "oidc") return oidcConfigured() ? [] : PROVIDER_KEYS["oidc"]!.filter((k) => !envAny(k));
  if (id === "apple") {
    if (applePair()) return [];
    // Either the static secret or the full .p8 triple completes Apple;
    // name the shorter path (static) plus the client id when absent.
    return ["APPLE_CLIENT_ID", "APPLE_CLIENT_SECRET"].filter((k) => !envAny(k));
  }
  const keys = PROVIDER_KEYS[id];
  return keys ? keys.filter((k) => !envAny(k)) : ["*"];
}

/** Live checks for the deploy: each sign-in table, with SQLSTATE codes only (never values). */
export async function liveAuthChecks() {
  const step = async (query: string) => {
    try {
      await new GatewayPool().query(query);
      return { ok: true as const, code: null };
    } catch (e) {
      const { code, status } = (e ?? {}) as { code?: unknown; status?: unknown };
      if (typeof code === "string" && /^[A-Z0-9]{5}$/.test(code)) return { ok: false as const, code };
      return { ok: false as const, code: typeof status === "number" ? `http_${status}` : "unknown" };
    }
  };
  const checks = hasDatabase()
    ? {
        authVerification: await step("select 1 from neon_auth.verification limit 1"),
        authSession: await step('select 1 from neon_auth.session limit 1'),
        securityCheckStore: await step("select public.rout_altcha_store_ready()"),
        members: await step("select 1 from public.users limit 1"),
      }
    : null;
  const database = Boolean(checks && Object.values(checks).every((c) => c.ok));
  return {
    database,
    databaseError: checks ? (Object.entries(checks).filter(([, c]) => !c.ok).map(([k, c]) => `${k}:${c.code}`).join(",") || null) : "no_database_configured",
    checks,
    databaseTransport: databaseTransport(),
    emailService: Boolean(env("BREVO_API_KEY")),
  };
}

/** Diagnostic report — names only, never values. */
export function authDiagnostics(request?: Request) {
  const base = baseUrlFor(request);
  const resolved = resolveAuthSecret();
  const core = {
    DATABASE_URL: Boolean(env("DATABASE_URL")),
    DATABASE_CONNECTION: hasDatabase(),
    BETTER_AUTH_SECRET: Boolean(resolved),
    BETTER_AUTH_URL: Boolean(configuredAuthOrigin(process.env)),
  };
  const providers = Object.entries(PROVIDER_KEYS).map(([id, keys]) => {
    const missing = keys.filter((k) => !envAny(k));
    const generic = id === "oidc" || id === "infomaniak";
    return {
      id,
      configured: missing.length === 0,
      missing,
      callbackUrl: `${base}/api/auth/${generic ? "oauth2/callback" : "callback"}/${id}`,
    };
  });
  return { baseUrl: base, secretDerived: resolved?.derived ?? false, core, coreReady: core.DATABASE_CONNECTION && core.BETTER_AUTH_SECRET && core.BETTER_AUTH_URL, providers };
}
