/**
 * JWT-Secured Authorization Request (RFC 9101) — pure verification.
 *
 * The `request` parameter is a signed JWT whose claims are the
 * authorization parameters. Only clients with registered keys
 * (private_key_jwt) can use it; the registered key decides, never key
 * material inside the object (no jwk/x5c/jku/x5u). FAPI 2.0 Message
 * Signing profile rules: typ `oauth-authz-req+jwt`, aud is the issuer
 * identifier as a string, ES256/EdDSA only.
 */
import { parseJws, verifyJws } from "@/lib/eudi/jose";
import type { ClientJwk } from "./device-flow";

export type JarParams = {
  clientId: string;
  redirectUri: string;
  scope: string;
  state: string | null;
  nonce: string | null;
  codeChallenge: string;
  codeChallengeMethod: string;
  prompt: string | null;
  maxAge: string | null;
  acrValues: string | null;
  loginHint: string | null;
  resource: string | null;
  /** RFC 9449 §10.1: DPoP key thumbprint the code will be bound to. */
  dpopJkt: string | null;
  /** Replay claim identity (never sent to the browser). */
  jti: string;
  /** Request object expiry, epoch seconds (claim retention bound). */
  exp: number;
};

export type JarDecision =
  | { ok: true; params: JarParams }
  | { ok: false; error: string };

const str = (v: unknown, max: number): string | null | undefined =>
  v === undefined || v === null ? null : typeof v === "string" && v.length <= max ? v : undefined;

export function verifyRequestObject(input: {
  requestObject: string;
  clientId: string;
  issuer: string;
  jwks: { keys: ClientJwk[] } | null;
  nowSeconds: number;
}): JarDecision {
  const fail = (error: string): JarDecision => ({ ok: false, error });
  if (!input.jwks || input.jwks.keys.length === 0)
    return fail("Deze app heeft geen geregistreerde sleutels voor een signed request object.");
  let jws;
  try {
    jws = parseJws(input.requestObject, 16384);
  } catch {
    return fail("request is geen compacte JWS.");
  }
  const { header: h, payload: p } = jws;
  if (h["typ"] !== "oauth-authz-req+jwt") return fail("request typ moet oauth-authz-req+jwt zijn.");
  const alg = h["alg"];
  if (alg !== "ES256" && alg !== "EdDSA") return fail("request alg moet ES256 of EdDSA zijn.");
  if ("jwk" in h || "x5c" in h || "jku" in h || "x5u" in h)
    return fail("request mag geen eigen sleutelmateriaal dragen.");
  if ("crit" in h) return fail("request crit-extensies worden niet ondersteund.");
  const kid = h["kid"];
  if (kid !== undefined && typeof kid !== "string") return fail("request kid is ongeldig.");
  const candidates = input.jwks.keys.filter(
    (k) => (alg === "ES256" ? k.kty === "EC" : k.kty === "OKP") && (kid === undefined || k.kid === kid),
  );
  if (candidates.length === 0) return fail("Geen geregistreerde sleutel past bij dit request object.");
  if (!candidates.some((k) => verifyJws(alg, k, jws.signingInput, jws.signature)))
    return fail("request handtekening klopt niet.");
  if (p["iss"] !== input.clientId) return fail("request iss moet de client_id zijn.");
  if (p["aud"] !== input.issuer) return fail("request aud moet de issuer zijn.");
  const exp = p["exp"];
  const iat = p["iat"];
  const nbf = p["nbf"];
  if (typeof exp !== "number" || !Number.isFinite(exp) || exp <= input.nowSeconds)
    return fail("request is verlopen.");
  if (exp - input.nowSeconds > 600) return fail("request exp is meer dan 10 minuten vooruit.");
  if (typeof iat !== "number" || !Number.isFinite(iat) || iat > input.nowSeconds + 60)
    return fail("request iat is verplicht en mag niet in de toekomst liggen.");
  if (exp <= iat || exp - iat > 600) return fail("request levensduur is ongeldig (max. 10 minuten).");
  const jti = p["jti"];
  if (typeof jti !== "string" || jti.length < 8 || jti.length > 128)
    return fail("request jti is verplicht (8-128 tekens).");
  if (nbf !== undefined && (typeof nbf !== "number" || nbf > input.nowSeconds + 60))
    return fail("request is nog niet geldig.");
  if ("request" in p || "request_uri" in p) return fail("request mag geen geneste request/request_uri dragen.");
  // RFC 9449 §10.1 (gap G6): the signed object may bind the code to a
  // DPoP key. Only a well-formed RFC 7638 thumbprint is accepted; a
  // malformed claim fails closed instead of being silently dropped.
  const dpopJkt = p["dpop_jkt"];
  if (dpopJkt !== undefined && dpopJkt !== null &&
      (typeof dpopJkt !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(dpopJkt)))
    return fail("dpop_jkt moet een RFC 7638 SHA-256 thumbprint zijn.");
  if (p["response_type"] !== "code") return fail("Alleen response_type=code wordt ondersteund.");
  if (p["client_id"] !== undefined && p["client_id"] !== input.clientId)
    return fail("request client_id komt niet overeen.");
  if (p["response_mode"] !== undefined && p["response_mode"] !== "query")
    return fail("Alleen response_mode=query wordt in een request object ondersteund.");
  const redirectUri = str(p["redirect_uri"], 2000);
  const codeChallenge = str(p["code_challenge"], 200);
  if (!redirectUri) return fail("redirect_uri is verplicht in een request object.");
  if (!codeChallenge || p["code_challenge_method"] !== "S256" || codeChallenge.length < 43)
    return fail("PKCE met S256 is verplicht in een request object.");
  const scope = str(p["scope"], 200);
  const state = str(p["state"], 300);
  const nonce = str(p["nonce"], 300);
  const prompt = str(p["prompt"], 60);
  const acrValues = str(p["acr_values"], 200);
  const loginHint = str(p["login_hint"], 200);
  const resource = str(p["resource"], 300);
  const maxAgeRaw = p["max_age"];
  const maxAge =
    maxAgeRaw === undefined || maxAgeRaw === null ? null
    : typeof maxAgeRaw === "number" && Number.isInteger(maxAgeRaw) && maxAgeRaw >= 0 ? String(maxAgeRaw)
    : str(maxAgeRaw, 12);
  if ([scope, state, nonce, prompt, acrValues, loginHint, resource, maxAge].some((v) => v === undefined))
    return fail("request bevat een ongeldige parameterwaarde.");
  return {
    ok: true,
    params: {
      clientId: input.clientId,
      redirectUri,
      scope: scope ?? "openid",
      state: state ?? null,
      nonce: nonce ?? null,
      codeChallenge,
      codeChallengeMethod: "S256",
      prompt: prompt ?? null,
      maxAge: maxAge ?? null,
      acrValues: acrValues ?? null,
      loginHint: loginHint ?? null,
      resource: resource ?? null,
      dpopJkt: typeof dpopJkt === "string" ? dpopJkt : null,
      jti,
      exp,
    },
  };
}
