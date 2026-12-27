/**
 * Envelope encryption for the private signing keys of "Login met ROUT".
 *
 * KEK  = ROUT_PROVIDER_SIGNING_KEK (>= 32 chars). Without it a KEK is derived
 *        from the auth secret so sign-ins keep working, with a warning.
 * DEK  = HMAC-SHA256(KEK, "rout:oidc-signing:v1:" + kid) — one key per kid.
 * Seal = AES-256-GCM(DEK, iv = 12 random bytes, aad = "rout:oidc-signing:v1:" + kid).
 *
 * Swapping a sealed blob onto another kid fails authentication (aad + DEK), and
 * the stored fingerprint tells which KEK sealed a row without revealing it.
 * WebCrypto only, so it runs on workerd and on Vercel alike.
 *
 * Rotation (kid v1 -> v2) is env-gated like the keyring: until
 * ROUT_KEYRING_KR2_SEALING is exactly "1", rewrap is a verified
 * no-op and keys.server.ts does not apply the rotation-window rule,
 * so this code alone changes no behaviour. Activation sets the gate
 * together with ROUT_PROVIDER_SIGNING_KEK=<new> and
 * ROUT_PROVIDER_SIGNING_KEK_PREVIOUS=<old>. Sealing always uses the
 * current KEK; opening falls back to the previous KEK only (never a
 * derived-from-auth-secret value), and `rewrapPrivateJwk` re-seals a
 * row under the current KEK idempotently. Note keys.server.ts also
 * rotates the signing key itself on fingerprint change — rewrap is
 * for keeping a still-active key readable across the KEK window
 * without forcing that rotation earlier than planned.
 */

import { keyringSealingEnabled } from "../crypto/keyring";

const enc = new TextEncoder();
const dec = new TextDecoder();
const LABEL = "rout:oidc-signing:v1:";

export const KEK_ENV = "ROUT_PROVIDER_SIGNING_KEK";
export const KEK_PREVIOUS_ENV = "ROUT_PROVIDER_SIGNING_KEK_PREVIOUS";
export const MIN_KEK_LENGTH = 32;

const b64u = (bytes: Uint8Array): string => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const unb64u = (value: string): Uint8Array =>
  Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

export type KekSource = "env" | "derived";
export type Kek = { material: string; source: KekSource };

let warnedDerived = false;

/** The current key-encryption key; reads process.env on every call. */
export async function currentKek(): Promise<Kek> {
  const own = (process.env[KEK_ENV] ?? "").trim();
  if (own.length >= MIN_KEK_LENGTH) return { material: own, source: "env" };
  const { resolveAuthSecret } = await import("@/lib/better-auth.server");
  const resolved = resolveAuthSecret();
  if (!resolved) throw new Error(`${KEK_ENV} ontbreekt en er is geen auth-secret om op terug te vallen.`);
  if (!warnedDerived) {
    warnedDerived = true;
    console.warn(`[oidc-keys] ${KEK_ENV} is not set; sealing signing keys with a KEK derived from the auth secret.`);
  }
  return { material: `derived:${resolved.secret}`, source: "derived" };
}

async function hmac(keyMaterial: string, message: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", enc.encode(keyMaterial), { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
}

/** Non-secret identifier of a KEK (first 16 bytes of an HMAC, base64url). */
export async function kekFingerprint(kek: Kek): Promise<string> {
  return b64u((await hmac(kek.material, "rout:oidc-signing:fingerprint")).slice(0, 16));
}

async function dataKey(kek: Kek, kid: string): Promise<CryptoKey> {
  const raw = await hmac(kek.material, LABEL + kid);
  return crypto.subtle.importKey("raw", raw as BufferSource, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export type SealedPrivateKey = { sealed: string; iv: string; fingerprint: string };

export async function sealPrivateJwk(kid: string, jwk: JsonWebKey & { kid?: string }, kek: Kek): Promise<SealedPrivateKey> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: enc.encode(LABEL + kid) },
    await dataKey(kek, kid),
    enc.encode(JSON.stringify(jwk)),
  );
  return { sealed: b64u(new Uint8Array(ct)), iv: b64u(iv), fingerprint: await kekFingerprint(kek) };
}

export async function openPrivateJwk(kid: string, sealed: string, iv: string, kek: Kek): Promise<JsonWebKey> {
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: unb64u(iv) as BufferSource, additionalData: enc.encode(LABEL + kid) },
    await dataKey(kek, kid),
    unb64u(sealed) as BufferSource,
  );
  return JSON.parse(dec.decode(pt)) as JsonWebKey;
}

/** Previous KEK (verify/open only), or null when not in a rotation window. */
export function previousKek(): Kek | null {
  const own = (process.env[KEK_PREVIOUS_ENV] ?? "").trim();
  return own.length >= MIN_KEK_LENGTH ? { material: own, source: "env" } : null;
}

/**
 * Open with the current KEK, falling back to the previous KEK during
 * a rotation window. The fallback is exactly one named slot — never
 * try-all, never the derived auth-secret KEK.
 */
export async function openPrivateJwkDual(
  kid: string,
  sealed: string,
  iv: string,
  kek: Kek,
): Promise<JsonWebKey> {
  try {
    return await openPrivateJwk(kid, sealed, iv, kek);
  } catch (error) {
    const prev = previousKek();
    if (!prev || prev.material === kek.material) throw error;
    return openPrivateJwk(kid, sealed, iv, prev);
  }
}

/**
 * Idempotent rewrap: a row already sealed under the current KEK
 * (fingerprint match) is returned unchanged; a previous-KEK row is
 * opened, re-sealed under current and verified by re-opening before
 * the caller persists it (CAS on old sealed value stays the caller's
 * DB step). Throws when neither KEK opens the row — abort the batch.
 */
export async function rewrapPrivateJwk(
  kid: string,
  row: SealedPrivateKey,
  kek: Kek,
): Promise<SealedPrivateKey> {
  if (row.fingerprint === (await kekFingerprint(kek))) return row;
  const jwk = await openPrivateJwkDual(kid, row.sealed, row.iv, kek);
  if (!keyringSealingEnabled()) return row;
  const resealed = await sealPrivateJwk(kid, jwk, kek);
  const verify = await openPrivateJwk(kid, resealed.sealed, resealed.iv, kek);
  if (JSON.stringify(verify) !== JSON.stringify(jwk)) {
    throw new Error("oidc key rewrap verification failed");
  }
  return resealed;
}
