/**
 * Data-encryption-key envelope for the two direct-encryption call sites
 * (PSP secretbox, supporter credential seal) in OpenBao Transit mode.
 *
 * A fresh random 32-byte DEK encrypts the value locally with AES-256-GCM
 * under the caller's AAD, exactly as the legacy env-key path does; only the
 * DEK travels to Transit, wrapped under the purpose's derived key with a
 * context bound to the same AAD. Stored form:
 *
 *   ciphertext = "ob2." || b64url(utf8(transit ciphertext)) || "." || b64(AES-GCM ct)
 *   iv         = b64(12-byte nonce)            (unchanged column)
 *
 * Legacy values carry no prefix and open only in env mode; ob2. values open
 * only in transit mode. Neither deployment can be downgraded by planting
 * the other format (docs/security/OPENBAO-TRANSIT.md).
 */
import type { KekProvider, KekPurpose } from "./kek-provider.server";
import { KekProviderError, isTransitCiphertext } from "./transit-ciphertext";

const enc = new TextEncoder();
const dec = new TextDecoder();

const b64 = (bytes: Uint8Array) => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
};
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64url = (bytes: Uint8Array) => b64(bytes).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const unb64url = (s: string) => unb64(s.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(s.length / 4) * 4, "="));

export const DEK_ENVELOPE_PREFIX = "ob2.";

export function isDekEnvelope(ciphertext: string): boolean {
  return ciphertext.startsWith(DEK_ENVELOPE_PREFIX);
}

async function dekKey(dek: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", dek as BufferSource, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function sealDekEnvelope(
  provider: KekProvider,
  purpose: KekPurpose,
  contextLabel: string,
  aad: string,
  plain: string,
): Promise<{ ciphertext: string; iv: string }> {
  provider.assertAllowed(purpose);
  if (provider.mode !== "openbao-transit") throw new KekProviderError();
  const dek = crypto.getRandomValues(new Uint8Array(32));
  try {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv as BufferSource, additionalData: enc.encode(aad) as BufferSource },
      await dekKey(dek),
      enc.encode(plain) as BufferSource,
    );
    const { ciphertext: wrappedDek } = await provider.wrap(purpose, enc.encode(`${contextLabel}|${aad}`), dek);
    return {
      ciphertext: `${DEK_ENVELOPE_PREFIX}${b64url(enc.encode(wrappedDek))}.${b64(new Uint8Array(ct))}`,
      iv: b64(iv),
    };
  } finally {
    dek.fill(0);
  }
}

export async function openDekEnvelope(
  provider: KekProvider,
  purpose: KekPurpose,
  contextLabel: string,
  aad: string,
  ciphertext: string,
  iv: string,
): Promise<string> {
  provider.assertAllowed(purpose);
  if (provider.mode !== "openbao-transit" || !isDekEnvelope(ciphertext)) throw new KekProviderError();
  const parts = ciphertext.slice(DEK_ENVELOPE_PREFIX.length).split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1] || parts[0].length > 4096 || parts[1].length > 65536) {
    throw new KekProviderError();
  }
  let wrappedDek: string;
  try {
    wrappedDek = dec.decode(unb64url(parts[0]));
  } catch {
    throw new KekProviderError();
  }
  if (!isTransitCiphertext(wrappedDek)) throw new KekProviderError();
  const dek = await provider.unwrap(purpose, enc.encode(`${contextLabel}|${aad}`), wrappedDek);
  try {
    if (dek.length !== 32) throw new KekProviderError();
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: unb64(iv) as BufferSource, additionalData: enc.encode(aad) as BufferSource },
      await dekKey(dek),
      unb64(parts[1]) as BufferSource,
    );
    return dec.decode(pt);
  } finally {
    dek.fill(0);
  }
}

/**
 * Ceremony rewrap of one stored value: legacy env format in, ob2. envelope
 * out, verified by opening the new value before returning it. Plaintext
 * exists only inside this call. Used by scripts/kek-rewrap.ts.
 */
export async function rewrapDekEnvelopeValue(
  provider: KekProvider,
  purpose: KekPurpose,
  contextLabel: string,
  aad: string,
  legacy: { ciphertext: string; iv: string },
  openLegacy: (ciphertext: string, iv: string, aad: string) => Promise<string>,
): Promise<{ ciphertext: string; iv: string }> {
  if (isDekEnvelope(legacy.ciphertext)) throw new KekProviderError();
  const plain = await openLegacy(legacy.ciphertext, legacy.iv, aad);
  const sealed = await sealDekEnvelope(provider, purpose, contextLabel, aad, plain);
  const check = await openDekEnvelope(provider, purpose, contextLabel, aad, sealed.ciphertext, sealed.iv);
  if (check !== plain) throw new KekProviderError();
  return sealed;
}
