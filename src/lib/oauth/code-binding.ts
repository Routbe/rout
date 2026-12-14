/**
 * FAPI 2.0 gaps G6/G7/G8 — pure decisions (docs/security/FAPI2-GAP-ANALYSIS.md).
 *
 * G6: Authorization Code Binding to DPoP Key (RFC 9449 §10.1). The
 * client names the DPoP key thumbprint (`dpop_jkt`) in the
 * authorization request (PAR push, signed JAR object, or plain
 * authorize); the issued code carries that binding server-side
 * (db/0332) and the token endpoint accepts the code only together
 * with a DPoP proof from exactly that key. Accepting the parameter
 * and ignoring it would silently drop a sender-constraining promise,
 * so every malformed value fails closed at the carrier that received
 * it, and a bound code presented without/with the wrong proof is
 * refused at /token.
 *
 * G7: `response_type` is enforced server-side, exactly `code`.
 * Implicit/hybrid values (`token`, `id_token`, `code token`, …) and a
 * missing value are refused with `unsupported_response_type` before
 * consent or code issuance, for every carrier. PAR/JAR requests have
 * their response_type validated inside the pushed/signed parameters;
 * the browser value next to a request_uri/request object is never
 * trusted (it is replaced by the carrier value, which is `code`).
 *
 * G8: refresh rotation retry grace. The atomic state machine lives in
 * PostgreSQL (db/0332 `rotate_oauth_refresh_v4`); this module holds
 * the shared constants and the sealed-successor codec so the database
 * never stores a plaintext refresh token: the successor is AES-256-GCM
 * sealed under an HKDF key derived from the server secret (same
 * pattern as par.ts), bound as additional data to client + predecessor token hash,
 * and only unsealed for an idempotent retry inside the grace window.
 */

/** RFC 7638 SHA-256 JWK thumbprint: 32 bytes, base64url, no padding. */
export const DPOP_JKT_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export function isValidDpopJkt(value: unknown): value is string {
  return typeof value === "string" && DPOP_JKT_PATTERN.test(value);
}

export type CodeBindingDecision = { ok: true } | { ok: false; error: string; description: string };

/**
 * Token-endpoint check for a code that may carry a DPoP binding.
 * Unbound codes keep today's behaviour (proof optional, binds the
 * minted tokens when presented; FAPI clients are gated separately by
 * fapiTokenDecision). A bound code demands a proof, and the proof's
 * thumbprint must equal the bound one exactly — no prefix, case or
 * whitespace tolerance.
 */
export function codeBindingDecision(input: {
  boundJkt: string | null | undefined;
  presentedJkt: string | null | undefined;
}): CodeBindingDecision {
  const bound = input.boundJkt ?? null;
  if (bound === null) return { ok: true };
  if (!isValidDpopJkt(bound))
    return {
      ok: false,
      error: "invalid_grant",
      description: "Deze autorisatiecode heeft een ongeldige DPoP-binding.",
    };
  if (!input.presentedJkt)
    return {
      ok: false,
      error: "invalid_dpop_proof",
      description:
        "Deze autorisatiecode is aan een DPoP-sleutel gebonden; stuur een proof van die sleutel.",
    };
  if (input.presentedJkt !== bound)
    return {
      ok: false,
      error: "invalid_dpop_proof",
      description: "De DPoP-proof komt niet van de sleutel waaraan deze code is gebonden.",
    };
  return { ok: true };
}

/**
 * G7: exactly `code`, nothing else. Missing, empty, hybrid
 * (`code token`, `code id_token`), implicit (`token`, `id_token`),
 * `none` and case variants all fail closed. The error code is the
 * OAuth-standard `unsupported_response_type` so clients and the
 * conformance suite see the refusal they expect.
 */
export function responseTypeDecision(value: unknown): CodeBindingDecision {
  if (value === "code") return { ok: true };
  return {
    ok: false,
    error: "unsupported_response_type",
    description: "Alleen response_type=code wordt ondersteund.",
  };
}

/** Refresh retry-grace window (db/0332 enforces the same bound). */
export const REFRESH_GRACE_SECONDS = 30;

const SEAL_LABEL = "rout-refresh-grace-v1";
const enc = new TextEncoder();
const dec = new TextDecoder();
const b64u = (b: Uint8Array) => {
  let s = "";
  b.forEach((x) => (s += String.fromCharCode(x)));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const unb64u = (s: string) =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

async function sealKey(secret: string): Promise<CryptoKey> {
  if (!secret || secret.length < 32) throw new Error("refresh_grace_secret_missing");
  const ikm = await crypto.subtle.importKey("raw", enc.encode(secret), "HKDF", false, [
    "deriveKey",
  ]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: enc.encode(SEAL_LABEL) },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Seals the successor refresh token for the grace window. The
 * additional data binds the ciphertext to one client and predecessor, so a
 * sealed value copied to another row cannot be unsealed there.
 */
export async function sealRefreshSuccessor(
  successor: string,
  binding: { clientId: string; predecessorHash: string },
  secret: string,
): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: enc.encode(`${binding.clientId}\u0000${binding.predecessorHash}`),
      },
      await sealKey(secret),
      enc.encode(successor),
    ),
  );
  return `${b64u(iv)}.${b64u(ct)}`;
}

/** Opens a sealed successor; null on tamper, wrong binding or bad shape. Never throws. */
export async function openRefreshSuccessor(
  sealed: string,
  binding: { clientId: string; predecessorHash: string },
  secret: string,
): Promise<string | null> {
  if (!sealed || sealed.length > 1024) return null;
  const parts = sealed.split(".");
  if (parts.length !== 2) return null;
  try {
    const pt = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: unb64u(parts[0]!) as BufferSource,
        additionalData: enc.encode(`${binding.clientId}\u0000${binding.predecessorHash}`),
      },
      await sealKey(secret),
      unb64u(parts[1]!) as BufferSource,
    );
    const value = dec.decode(pt);
    return value.length >= 20 && value.length <= 512 ? value : null;
  } catch {
    return null;
  }
}
