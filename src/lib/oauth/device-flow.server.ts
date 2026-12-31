/**
 * Device Flow (RFC 8628) server side, phase 3. Codes exist in clear
 * exactly once (the device-authorization response / the device's
 * screen); the database holds SHA-256 hashes only (db/0320). Approval
 * happens with the member's own session on /oauth/device; polling
 * mints through the same path as an authorization code, DPoP-bound
 * when the device presents a proof at the token endpoint.
 */
import { sql, withDbContext } from "@/shared/platform/neon";
import {
  DEVICE_CODE_TTL_SECONDS,
  DEVICE_POLL_INTERVAL_SECONDS,
  isDevicePollError,
  normalizeUserCode,
  userCodeFromRandom,
} from "./device-flow";
import {
  OAuthError,
  authenticateTokenClient,
  getClientByClientId,
  issueTokensForDeviceGrant,
  issuer,
  rememberConsent,
  sha256Base64Url,
  type OAuthClient,
} from "./provider.server";

type Row = Record<string, unknown>;

function randomToken(bytes = 32): string {
  const raw = crypto.getRandomValues(new Uint8Array(bytes));
  let binary = "";
  raw.forEach((b) => (binary += String.fromCharCode(b)));
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Resolve a client for the device lane, registering CIMD clients first. */
async function resolveDeviceClient(clientId: string): Promise<OAuthClient | null> {
  const { isCimdClientId } = await import("./agent-lane");
  if (isCimdClientId(clientId)) {
    const { resolveCimdClient, registerDynamicClient } = await import("./cimd.server");
    const dynamic = await resolveCimdClient(clientId).catch(() => null);
    if (!dynamic || !(await registerDynamicClient("cimd", dynamic).catch(() => false))) {
      return null;
    }
  }
  const client = await getClientByClientId(clientId);
  return client && client.status === "active" ? client : null;
}

export type DeviceAuthorization = {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete: string;
  expires_in: number;
  interval: number;
};

/**
 * POST /api/public/oauth/device_authorization (RFC 8628 §3.1-3.2).
 * Class-1 agent scopes only, RFC 8707 resource required — the device
 * lane exists for agents on input-constrained devices, never as a
 * general OIDC shortcut. Confidential clients authenticate
 * (secret/private_key_jwt); public clients are identified by client_id
 * and bound by the member's approval.
 */
export async function createDeviceAuthorization(input: {
  clientId: string;
  clientSecret?: string | null;
  clientAssertion?: string | null;
  clientAssertionType?: string | null;
  scope?: string | null;
  resource?: string | null;
  ip: string | null;
}): Promise<DeviceAuthorization> {
  const client = await resolveDeviceClient(input.clientId);
  if (!client) throw new OAuthError("invalid_client", "Onbekende app.");
  {
    const { fapiGrantDecision } = await import("./fapi-profile");
    const decision = fapiGrantDecision({ client, grant: "device_code" });
    if (!decision.ok) throw new OAuthError(decision.error, decision.description);
  }
  await authenticateTokenClient({
    clientId: input.clientId,
    clientSecret: input.clientSecret ?? null,
    clientAssertion: input.clientAssertion ?? null,
    clientAssertionType: input.clientAssertionType ?? null,
    ip: input.ip,
  });
  const requested = (input.scope ?? "").split(" ").filter(Boolean);
  const { validateRequestedScopes } = await import("./scope-rules");
  const validation = validateRequestedScopes(
    requested.length ? requested : ["openid"],
    client.scopes,
  );
  if (!validation.ok) {
    throw new OAuthError(
      "invalid_scope",
      `Deze app vraagt een recht dat niet mag: ${validation.unknown}.`,
    );
  }
  const { DYNAMIC_CLIENT_SCOPES, validateResource } = await import("./agent-lane");
  const offending = validation.scopes.find((s) => !DYNAMIC_CLIENT_SCOPES.includes(s));
  if (offending) {
    throw new OAuthError(
      "invalid_scope",
      `Device flow is alleen voor klasse-1 agent-scopes: ${offending}.`,
    );
  }
  if (!validation.scopes.some((s) => s !== "openid" && s !== "offline_access")) {
    throw new OAuthError("invalid_scope", "Device flow vraagt minstens één agent-scope.");
  }
  const resourceDecision = validateResource(input.resource ?? null, validation.scopes, issuer());
  if (!resourceDecision.ok)
    throw new OAuthError(resourceDecision.error, resourceDecision.description);

  const deviceCode = randomToken(32);
  const userCode = userCodeFromRandom(crypto.getRandomValues(new Uint8Array(64)));
  const deviceHash = await sha256Base64Url(deviceCode);
  const userHash = await sha256Base64Url(userCode);
  const rows = (await withDbContext(
    { userId: null, workspaceId: null },
    () =>
      sql`select public.rout_oauth_device_create(
      ${deviceHash}, ${userHash},
      ${client.clientId}, ${validation.scopes}, ${resourceDecision.resource},
      ${DEVICE_CODE_TTL_SECONDS}, ${DEVICE_POLL_INTERVAL_SECONDS}) as ok`,
  )) as Row[];
  if (rows[0]?.["ok"] !== true) {
    throw new OAuthError("invalid_request", "Device-autorisatie kon niet worden gestart.");
  }
  const verificationUri = `${issuer()}/oauth/device`;
  return {
    device_code: deviceCode,
    user_code: userCode,
    verification_uri: verificationUri,
    // Complete URI only pre-fills the code; approval still needs the
    // member's session, the warning and an explicit click.
    verification_uri_complete: `${verificationUri}?user_code=${encodeURIComponent(userCode)}`,
    expires_in: DEVICE_CODE_TTL_SECONDS,
    interval: DEVICE_POLL_INTERVAL_SECONDS,
  };
}

export type DevicePrompt = {
  clientName: string;
  logoUrl: string | null;
  homepageUrl: string | null;
  selfReported: boolean;
  scopes: string[];
  resource: string | null;
  expiresAt: string;
};

/** Consent-screen lookup; the caller runs in the member's DB context. */
export async function describeDeviceAuthorization(userCode: string): Promise<DevicePrompt | null> {
  const normalized = normalizeUserCode(userCode);
  if (!normalized) return null;
  const rows =
    (await sql`select * from public.rout_oauth_device_lookup(${await sha256Base64Url(normalized)})`) as Row[];
  const row = rows[0];
  if (!row || row["status"] !== "pending") return null;
  const client = await getClientByClientId(String(row["client_id"]));
  if (!client || client.status !== "active" || client.securityProfile === "fapi2") return null;
  return {
    clientName: client.name,
    logoUrl: client.logoUrl,
    homepageUrl: client.homepageUrl,
    selfReported: client.registrationKind !== "console",
    scopes: (row["scopes"] as string[] | null) ?? [],
    resource: typeof row["resource"] === "string" ? row["resource"] : null,
    expiresAt: new Date(String(row["expires_at"])).toISOString(),
  };
}

/**
 * Approve/deny in the member's context. The database binds the decision
 * to the signed-in member; consent is remembered exactly like the
 * authorize screen so refresh and connected-apps behave identically.
 */
export async function decideDeviceAuthorization(
  userId: string,
  userCode: string,
  approve: boolean,
): Promise<{ ok: boolean; status?: string }> {
  const normalized = normalizeUserCode(userCode);
  if (!normalized) return { ok: false };
  if (approve) {
    const lookup =
      (await sql`select * from public.rout_oauth_device_lookup(${await sha256Base64Url(normalized)})`) as Row[];
    const owner = lookup[0] ? await getClientByClientId(String(lookup[0]["client_id"])) : null;
    if (owner?.securityProfile === "fapi2") return { ok: false };
  }
  const rows =
    (await sql`select * from public.rout_oauth_device_decide(${await sha256Base64Url(normalized)}, ${approve})`) as Row[];
  const row = rows[0];
  if (!row || row["result"] === "invalid") return { ok: false };
  if (approve) {
    await rememberConsent(
      userId,
      String(row["client_id"]),
      (row["scopes"] as string[] | null) ?? [],
    );
  }
  return { ok: true, status: String(row["result"]) };
}

/**
 * Token-endpoint polling (RFC 8628 §3.4-3.5). Client authentication is
 * the registered method; the device_code is the grant. A DPoP proof at
 * this call binds the minted tokens (cnf.jkt, token_type DPoP).
 */
export async function exchangeDeviceCode(input: {
  deviceCode: string;
  clientId: string;
  clientSecret?: string | null;
  clientAssertion?: string | null;
  clientAssertionType?: string | null;
  ip: string | null;
  dpopJkt?: string | null;
}) {
  const client = await authenticateTokenClient({
    clientId: input.clientId,
    clientSecret: input.clientSecret ?? null,
    clientAssertion: input.clientAssertion ?? null,
    clientAssertionType: input.clientAssertionType ?? null,
    ip: input.ip,
  });
  {
    const { fapiGrantDecision } = await import("./fapi-profile");
    const decision = fapiGrantDecision({ client, grant: "device_code" });
    if (!decision.ok) throw new OAuthError(decision.error, decision.description);
  }
  const deviceHash = await sha256Base64Url(input.deviceCode);
  const rows = (await withDbContext(
    { userId: null, workspaceId: null },
    () => sql`select * from public.rout_oauth_device_poll(${deviceHash}, ${client.clientId})`,
  )) as Row[];
  const row = rows[0];
  const result = String(row?.["result"] ?? "invalid_grant");
  if (result !== "ok") {
    throw new OAuthError(
      isDevicePollError(result) ? result : "invalid_grant",
      result === "authorization_pending"
        ? "De gebruiker heeft nog geen toestemming gegeven."
        : result === "slow_down"
          ? `Poll minder snel; wacht minstens ${String(row?.["interval_seconds"] ?? DEVICE_POLL_INTERVAL_SECONDS)} seconden.`
          : result === "access_denied"
            ? "De gebruiker heeft toestemming geweigerd."
            : result === "expired_token"
              ? "De device-code is verlopen; start opnieuw."
              : "Deze device-code is ongeldig of al gebruikt.",
    );
  }
  return issueTokensForDeviceGrant({
    client,
    userId: String(row["user_id"]),
    scopes: (row["scopes"] as string[] | null) ?? [],
    resource: typeof row["resource"] === "string" ? row["resource"] : null,
    authTime: typeof row["auth_time"] === "string" ? row["auth_time"] : null,
    dpopJkt: input.dpopJkt ?? null,
  });
}
