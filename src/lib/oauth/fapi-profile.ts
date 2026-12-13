/**
 * Per-client FAPI 2.0 enforcement profile (db/0328, gaps G1-G5 in
 * docs/security/FAPI2-GAP-ANALYSIS.md).
 *
 * ROUT also serves public PKCE clients (CIMD/DCR agent lane) and
 * client_secret console apps, so FAPI cannot be enforced globally
 * without breaking them. Instead a client row carries an
 * operator-assigned `security_profile`: `standard` (today's behaviour,
 * unchanged) or `fapi2`. The profile is never self-service: no console,
 * CIMD or DCR path can set or clear it, and db/0328 blocks the app
 * roles from changing it at all, so a FAPI client cannot downgrade
 * itself back to the plain authorize path.
 *
 * A `fapi2` client must, with no fallback:
 *  - send authorization parameters only as a signed JAR request object
 *    (RFC 9101) inside a client-authenticated PAR push (RFC 9126).
 *    Plain browser parameters, an unsigned PAR push and a browser-
 *    carried JAR object are all refused at /authorize: each of those
 *    is a downgrade path around the other carrier, and the Tamarin
 *    model (formal/fapi2) shows plain authorize falsifies
 *    client authentication for such a client;
 *  - use PKCE S256 (challenge >= 43 chars) on every code flow;
 *  - authenticate only with private_key_jwt (ES256/EdDSA, registered
 *    keys, assertion `aud` exactly the issuer identifier);
 *  - sender-constrain every token with DPoP (RFC 9449). mTLS
 *    (RFC 8705) is not offered by this deployment, so DPoP is the one
 *    binding; a missing proof is a refusal, never a Bearer token.
 * Device flow and client_credentials are not FAPI grants and are
 * refused for these clients outright.
 *
 * This module is pure so every refusal is unit-testable without a
 * database; the server paths wire it in at the choke points
 * (console.functions.ts checkRequest, provider.server.ts
 * authenticateTokenClient / exchangeAuthorizationCode,
 * tokens.server.ts refresh, par.server.ts push).
 */

export type SecurityProfile = "standard" | "fapi2";

/** How the authorization parameters reached /authorize. */
export type AuthorizeCarrier = "plain" | "par" | "jar" | "par-jar";

export type FapiClientShape = {
  securityProfile?: SecurityProfile | string | null;
  tokenEndpointAuthMethod?: string | null;
  jwks?: { keys: unknown[] } | null;
  requirePkce?: boolean | null;
  hasSecret?: boolean | null;
};

export function isFapi2Client(client: FapiClientShape): boolean {
  return client.securityProfile === "fapi2";
}

export type FapiDecision = { ok: true } | { ok: false; error: string; description: string };

const ok: FapiDecision = { ok: true };
const refuse = (description: string): FapiDecision => ({
  ok: false,
  error: "invalid_request",
  description,
});

/**
 * Registration consistency for a FAPI client. db/0328 enforces the same
 * shape with a CHECK constraint; repeating it here means a row that
 * somehow violates it (pre-0328 data, manual edit) fails closed at
 * request time instead of silently weakening the profile.
 */
export function fapiRegistrationDecision(client: FapiClientShape): FapiDecision {
  if (!isFapi2Client(client)) return ok;
  if (client.tokenEndpointAuthMethod !== "private_key_jwt")
    return refuse("Deze FAPI-client moet private_key_jwt gebruiken.");
  if (!client.jwks || client.jwks.keys.length === 0)
    return refuse("Deze FAPI-client heeft geen geregistreerde sleutels.");
  if (client.requirePkce !== true) return refuse("Deze FAPI-client moet PKCE verplicht houden.");
  if (client.hasSecret) return refuse("Deze FAPI-client mag geen clientsecret hebben.");
  return ok;
}

/**
 * The /authorize downgrade gate. `carrier` is server-derived provenance
 * (which carrier actually produced the effective parameters), never a
 * browser-supplied claim. Non-FAPI clients pass untouched.
 */
export function fapiAuthorizeDecision(input: {
  client: FapiClientShape;
  carrier: AuthorizeCarrier;
  codeChallenge: string;
  codeChallengeMethod: string;
}): FapiDecision {
  if (!isFapi2Client(input.client)) return ok;
  const registration = fapiRegistrationDecision(input.client);
  if (!registration.ok) return registration;
  if (input.carrier !== "par-jar")
    return refuse(
      "Deze FAPI-client moet een signed request object (JAR) via PAR pushen; " +
        "plain authorize, een ongetekende PAR of een JAR via de browser wordt geweigerd.",
    );
  if (
    input.codeChallengeMethod !== "S256" ||
    input.codeChallenge.length < 43 ||
    input.codeChallenge.length > 128
  )
    return refuse("Deze FAPI-client moet PKCE met S256 gebruiken.");
  return ok;
}

/** PAR push gate: a FAPI push must carry the signed request object. */
export function fapiParDecision(input: {
  client: FapiClientShape;
  signedRequestObject: boolean;
}): FapiDecision {
  if (!isFapi2Client(input.client)) return ok;
  const registration = fapiRegistrationDecision(input.client);
  if (!registration.ok) return registration;
  if (!input.signedRequestObject)
    return refuse(
      "Deze FAPI-client moet een signed request object (JAR) in de PAR-request meesturen.",
    );
  return ok;
}

/**
 * Token-endpoint gate, checked before any code or refresh token is
 * consumed so a downgrade attempt cannot burn the grant: FAPI tokens
 * are DPoP-bound or they do not exist.
 */
export function fapiTokenDecision(input: {
  client: FapiClientShape;
  dpopJkt: string | null | undefined;
}): FapiDecision {
  if (!isFapi2Client(input.client)) return ok;
  const registration = fapiRegistrationDecision(input.client);
  if (!registration.ok) return registration;
  if (!input.dpopJkt)
    return {
      ok: false,
      error: "invalid_dpop_proof",
      description:
        "Deze FAPI-client moet een DPoP-proof meesturen; Bearer-tokens worden niet uitgegeven.",
    };
  return ok;
}

/** Grants that are not part of the FAPI authorization-code profile. */
export function fapiGrantDecision(input: {
  client: FapiClientShape;
  grant: "authorization_code" | "refresh_token" | "device_code" | "client_credentials";
}): FapiDecision {
  if (!isFapi2Client(input.client)) return ok;
  if (input.grant === "device_code" || input.grant === "client_credentials")
    return {
      ok: false,
      error: "unauthorized_client",
      description: "Deze FAPI-client mag alleen de authorization-code flow gebruiken.",
    };
  return ok;
}
