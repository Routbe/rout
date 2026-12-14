/**
 * Pushed Authorization Requests (RFC 9126) — pure validation + sealing.
 *
 * Storage choice (no migration): the `request_uri` is an opaque URN whose
 * payload is the full authorization parameter set, AES-256-GCM sealed with
 * an HKDF key derived from the server secret (same pattern as
 * code-disclosure.server.ts). Tampering or reading is impossible without
 * the secret, expiry and client binding live inside the sealed payload,
 * and one-time use is claimed in the database at decision time through
 * the existing jti-claim function (see par.server.ts). Trade-off versus a
 * table: the URN is long (~600 chars) and cannot be revoked early; the
 * 90-second lifetime bounds both. A table can replace this later without
 * changing the wire format clients see.
 */
export const PAR_TTL_SECONDS = 90;
export const PAR_REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:rout-par-v1.";

export type PushedParams = {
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
  /** True only when the parameters arrived as a verified signed JAR
   *  object inside this push (FAPI carrier); sealed with the payload,
   *  so the browser cannot upgrade an unsigned push by claiming it. */
  signedRequestObject?: boolean;
};

export type ParPayload = PushedParams & { jti: string; exp: number };

export type ParValidation =
  | { ok: true; params: PushedParams }
  | { ok: false; error: string; description: string };

const MAX: Record<string, number> = {
  client_id: 500, redirect_uri: 2000, scope: 200, state: 300, nonce: 300,
  code_challenge: 200, code_challenge_method: 10, prompt: 60, max_age: 12,
  acr_values: 200, login_hint: 200, resource: 300,
};

/**
 * RFC 9126 §2.1 + FAPI 2.0: response_type=code only, redirect_uri and
 * PKCE S256 are mandatory in a pushed request, unknown/oversized values
 * fail closed. `dpop_jkt` (RFC 9449 §10.1 code binding, gap G6) is
 * accepted only as a well-formed RFC 7638 SHA-256 thumbprint and is
 * sealed with the payload, so the browser cannot strip or swap the
 * binding between push and consent; the code row carries it to /token
 * (db/0331). A malformed thumbprint is refused, never ignored.
 */
export function validatePushedParams(form: URLSearchParams): ParValidation {
  const get = (k: string) => form.get(k);
  for (const [k, max] of Object.entries(MAX)) {
    const v = get(k);
    if (v !== null && v.length > max)
      return { ok: false, error: "invalid_request", description: `${k} is te lang.` };
  }
  if (get("request_uri") || get("request"))
    return { ok: false, error: "invalid_request", description: "request/request_uri mag niet in een ongetekende PAR-request." };
  const dpopJkt = get("dpop_jkt");
  if (dpopJkt !== null && !/^[A-Za-z0-9_-]{43}$/.test(dpopJkt))
    return { ok: false, error: "invalid_request", description: "dpop_jkt moet een RFC 7638 SHA-256 thumbprint zijn." };
  const clientId = get("client_id");
  if (!clientId) return { ok: false, error: "invalid_client", description: "client_id ontbreekt." };
  if (get("response_type") !== "code")
    return { ok: false, error: "unsupported_response_type", description: "Alleen response_type=code wordt ondersteund." };
  const redirectUri = get("redirect_uri");
  if (!redirectUri)
    return { ok: false, error: "invalid_request", description: "redirect_uri is verplicht in een PAR-request." };
  const codeChallenge = get("code_challenge") ?? "";
  if (!codeChallenge || get("code_challenge_method") !== "S256" || codeChallenge.length < 43)
    return { ok: false, error: "invalid_request", description: "PKCE met S256 is verplicht in een PAR-request." };
  return {
    ok: true,
    params: {
      clientId,
      redirectUri,
      scope: get("scope") ?? "openid",
      state: get("state"),
      nonce: get("nonce"),
      codeChallenge,
      codeChallengeMethod: "S256",
      prompt: get("prompt"),
      maxAge: get("max_age"),
      acrValues: get("acr_values"),
      loginHint: get("login_hint"),
      resource: get("resource"),
      dpopJkt,
    },
  };
}

export type SignedParValidation =
  | { ok: true; clientId: string; requestObject: string }
  | { ok: false; error: string; description: string };

/**
 * FAPI carrier shape: a PAR push whose only authorization parameter is
 * the signed JAR object. Any plain parameter next to `request` is
 * refused rather than merged, so there is never a question which
 * source won. Client authentication fields are the only companions.
 */
export function validateSignedPushedForm(form: URLSearchParams): SignedParValidation {
  const fail = (description: string): SignedParValidation => ({
    ok: false,
    error: "invalid_request",
    description,
  });
  const requestObject = form.get("request");
  if (!requestObject) return fail("request ontbreekt in een signed PAR-request.");
  if (requestObject.length > 16384) return fail("request is te lang.");
  const clientId = form.get("client_id");
  if (!clientId || clientId.length > 500) return fail("client_id ontbreekt in een signed PAR-request.");
  const allowed = new Set([
    "client_id",
    "request",
    "client_assertion",
    "client_assertion_type",
    "client_secret",
  ]);
  for (const key of new Set(form.keys())) {
    if (form.getAll(key).length !== 1) return fail(`Dubbele parameter in PAR-request: ${key}.`);
    if (!allowed.has(key))
      return fail(`Parameter ${key} mag niet naast een signed request object in een PAR-request.`);
  }
  return { ok: true, clientId, requestObject };
}

const LABEL = "rout-par-v1";
const enc = new TextEncoder();
const dec = new TextDecoder();
const b64u = (b: Uint8Array) => {
  let s = "";
  b.forEach((x) => (s += String.fromCharCode(x)));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const unb64u = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

async function key(secret: string): Promise<CryptoKey> {
  if (!secret || secret.length < 32) throw new Error("par_secret_missing");
  const ikm = await crypto.subtle.importKey("raw", enc.encode(secret), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: enc.encode(LABEL) },
    ikm, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"],
  );
}

export async function sealPushedParams(params: PushedParams, secret: string, nowSeconds: number): Promise<string> {
  const payload: ParPayload = {
    ...params,
    jti: b64u(crypto.getRandomValues(new Uint8Array(18))),
    exp: nowSeconds + PAR_TTL_SECONDS,
  };
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: enc.encode(params.clientId) },
    await key(secret), enc.encode(JSON.stringify(payload)),
  ));
  return `${PAR_REQUEST_URI_PREFIX}${b64u(iv)}.${b64u(ct)}`;
}

/** Opens a request_uri; null on tamper, wrong client, or expiry. Never throws. */
export async function openPushedParams(
  requestUri: string, clientId: string, secret: string, nowSeconds: number,
): Promise<ParPayload | null> {
  if (!requestUri.startsWith(PAR_REQUEST_URI_PREFIX) || requestUri.length > 4096) return null;
  const parts = requestUri.slice(PAR_REQUEST_URI_PREFIX.length).split(".");
  if (parts.length !== 2) return null;
  try {
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: unb64u(parts[0]!) as BufferSource, additionalData: enc.encode(clientId) },
      await key(secret), unb64u(parts[1]!) as BufferSource,
    );
    const o = JSON.parse(dec.decode(pt)) as ParPayload;
    if (o.clientId !== clientId || typeof o.exp !== "number" || o.exp <= nowSeconds) return null;
    if (typeof o.jti !== "string" || !o.jti || typeof o.redirectUri !== "string") return null;
    if (o.signedRequestObject !== undefined && typeof o.signedRequestObject !== "boolean") return null;
    // Payloads sealed before G6 have no dpopJkt field: that is "unbound",
    // exactly what those pushes promised. A present-but-malformed value
    // can only be tampering or a bug: fail closed.
    if (o.dpopJkt === undefined) o.dpopJkt = null;
    if (o.dpopJkt !== null && !/^[A-Za-z0-9_-]{43}$/.test(o.dpopJkt)) return null;
    return o;
  } catch {
    return null;
  }
}
