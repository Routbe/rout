/**
 * PAR endpoint logic (RFC 9126): client-authenticated push, peek for the
 * consent screen, atomic one-time claim at decision time.
 *
 * Two push shapes, never merged:
 *  - unsigned parameters (standard confidential clients, unchanged);
 *  - a signed JAR request object as the only authorization parameter
 *    (the FAPI carrier: PAR + JAR). The object is verified against the
 *    registered keys and its jti claimed atomically at push time, so
 *    one signed object yields at most one request_uri. A `fapi2`
 *    client (fapi-profile.ts) may only use this shape.
 */
import { sql, withDbContext } from "@/shared/platform/neon";
import {
  openPushedParams,
  sealPushedParams,
  validatePushedParams,
  validateSignedPushedForm,
  PAR_TTL_SECONDS,
  type ParPayload,
  type PushedParams,
} from "./par";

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
  const signed = input.form.has("request");

  let params: PushedParams;
  let jarClaim: { jti: string; exp: number } | null = null;
  let clientId: string;
  let requestObject: string | null = null;
  if (signed) {
    const validation = validateSignedPushedForm(input.form);
    if (!validation.ok) throw new OAuthError(validation.error, validation.description);
    clientId = validation.clientId;
    requestObject = validation.requestObject;
    // Placeholder until the object is verified after client auth; the
    // effective parameters come from the signed claims only.
    params = {
      clientId,
      redirectUri: "",
      scope: "openid",
      state: null,
      nonce: null,
      codeChallenge: "",
      codeChallengeMethod: "S256",
      prompt: null,
      maxAge: null,
      acrValues: null,
      loginHint: null,
      resource: null,
      dpopJkt: null,
      signedRequestObject: true,
    };
  } else {
    const validation = validatePushedParams(input.form);
    if (!validation.ok) throw new OAuthError(validation.error, validation.description);
    params = validation.params;
    clientId = params.clientId;
  }

  // CIMD: register/refresh the metadata client first, exactly like
  // /authorize. Refresh can never clear an operator-set fapi2 profile
  // (the column is not in the registration upsert, and db/0328 blocks
  // an auth-method downgrade on such a row).
  {
    const { isCimdClientId } = await import("./agent-lane");
    if (isCimdClientId(clientId)) {
      const { resolveCimdClient, registerDynamicClient } = await import("./cimd.server");
      const dynamic = await resolveCimdClient(clientId).catch(() => null);
      if (!dynamic || !(await registerDynamicClient("cimd", dynamic).catch(() => false)))
        throw new OAuthError("invalid_client", "Deze app is onbekend bij ROUT.");
    }
  }

  // FAPI 2.0: PAR without client authentication is refused. Confidential
  // clients only — `none` (public PKCE) clients cannot push. For a
  // fapi2 client this also enforces private_key_jwt + strict aud.
  const client = await authenticateTokenClient({
    clientId,
    clientSecret: input.clientSecret,
    clientAssertion: input.clientAssertion,
    clientAssertionType: input.clientAssertionType,
    ip: input.ip,
    confidential: true,
  });

  const { fapiParDecision } = await import("./fapi-profile");
  const profile = fapiParDecision({ client, signedRequestObject: signed });
  if (!profile.ok) throw new OAuthError(profile.error, profile.description);

  if (signed) {
    const { verifyRequestObject } = await import("./jar");
    const decision = verifyRequestObject({
      requestObject: requestObject!,
      clientId,
      issuer: issuer(),
      jwks: client.jwks,
      nowSeconds: Math.floor(Date.now() / 1000),
    });
    if (!decision.ok) throw new OAuthError("invalid_request", decision.error);
    const { jti, exp, ...jarParams } = decision.params;
    params = { ...jarParams, signedRequestObject: true };
    jarClaim = { jti, exp };
  }

  if (!redirectAllowed(client, params.redirectUri))
    throw new OAuthError("invalid_request", "Het terugkeeradres van deze app klopt niet.");
  const { validateRequestedScopes } = await import("./scope-rules");
  const scopes = validateRequestedScopes(params.scope.split(" ").filter(Boolean), client.scopes);
  if (!scopes.ok) throw new OAuthError("invalid_scope", `Deze app vraagt een recht dat niet mag: ${scopes.unknown}.`);
  const { validateResource } = await import("./agent-lane");
  const resource = validateResource(params.resource, scopes.scopes, issuer());
  if (!resource.ok) throw new OAuthError(resource.error, resource.description);

  if (jarClaim) {
    // One signed object, one push: claim the JAR jti persistently
    // (db/0327) before sealing, fail closed on replay or DB trouble.
    const { claimRequestObjectJti } = await import("./jar.server");
    const claimed = await claimRequestObjectJti({
      clientId,
      jti: jarClaim.jti,
      exp: jarClaim.exp,
    }).catch(() => false);
    if (!claimed)
      throw new OAuthError("invalid_request", "Het signed request object is al gebruikt of verlopen.");
  }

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
