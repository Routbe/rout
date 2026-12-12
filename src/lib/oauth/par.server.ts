/**
 * PAR endpoint logic (RFC 9126): client-authenticated push, peek for the
 * consent screen, atomic one-time claim at decision time.
 */
import { sql, withDbContext } from "@/lib/neon";
import { openPushedParams, sealPushedParams, validatePushedParams, PAR_TTL_SECONDS, type ParPayload } from "./par";

function secret(): string {
  return process.env["BETTER_AUTH_SECRET"] ?? "";
}

export async function createPushedAuthorizationRequest(input: {
  form: URLSearchParams;
  clientSecret: string | null;
  clientAssertion: string | null;
  clientAssertionType: string | null;
  ip: string | null;
}): Promise<{ request_uri: string; expires_in: number }> {
  const { OAuthError, authenticateTokenClient, redirectAllowed, issuer } = await import("./provider.server");
  const validation = validatePushedParams(input.form);
  if (!validation.ok) throw new OAuthError(validation.error, validation.description);
  const params = validation.params;
  // FAPI 2.0: PAR without client authentication is refused. Confidential
  // clients only — `none` (public PKCE) clients cannot push.
  const client = await authenticateTokenClient({
    clientId: params.clientId,
    clientSecret: input.clientSecret,
    clientAssertion: input.clientAssertion,
    clientAssertionType: input.clientAssertionType,
    ip: input.ip,
    confidential: true,
  });
  if (!redirectAllowed(client, params.redirectUri))
    throw new OAuthError("invalid_request", "Het terugkeeradres van deze app klopt niet.");
  const { validateRequestedScopes } = await import("./scope-rules");
  const scopes = validateRequestedScopes(params.scope.split(" ").filter(Boolean), client.scopes);
  if (!scopes.ok) throw new OAuthError("invalid_scope", `Deze app vraagt een recht dat niet mag: ${scopes.unknown}.`);
  const { validateResource } = await import("./agent-lane");
  const resource = validateResource(params.resource, scopes.scopes, issuer());
  if (!resource.ok) throw new OAuthError(resource.error, resource.description);
  const requestUri = await sealPushedParams(
    { ...params, scope: scopes.scopes.join(" "), resource: resource.resource },
    secret(), Math.floor(Date.now() / 1000),
  );
  return { request_uri: requestUri, expires_in: PAR_TTL_SECONDS };
}

/** Peek without consuming: the consent screen may reload within the TTL. */
export async function peekPushedParams(requestUri: string, clientId: string): Promise<ParPayload | null> {
  return openPushedParams(requestUri, clientId, secret(), Math.floor(Date.now() / 1000));
}

/**
 * One-time use (RFC 9126 §2.2 / FAPI): claims the payload jti in the
 * database through the existing assertion-jti claim (namespaced by the
 * `par:` prefix in the hash input). False = already used or expired.
 */
export async function consumePushedParams(requestUri: string, clientId: string): Promise<ParPayload | null> {
  const payload = await peekPushedParams(requestUri, clientId);
  if (!payload) return null;
  const { sha256Base64Url } = await import("./provider.server");
  const jtiHash = await sha256Base64Url(`par:${payload.jti}`);
  const ttl = Math.max(60, payload.exp - Math.floor(Date.now() / 1000) + 60);
  const rows = (await withDbContext({ userId: null, workspaceId: null }, () =>
    sql`select public.rout_oauth_assertion_jti_claim(${clientId}, ${jtiHash}, ${ttl}) as ok`,
  )) as Record<string, unknown>[];
  return rows[0]?.["ok"] === true ? payload : null;
}
