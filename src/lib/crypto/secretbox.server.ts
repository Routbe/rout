/**
 * AES-256-GCM encryption for third-party secrets (BYOK PSP keys, OAuth
 * tokens, webhook and calendar credentials).
 *
 * Two key-custody worlds, one fail-closed switch (kek-provider.server.ts):
 * env mode derives the key from PSP_ENCRYPTION_KEY exactly as before
 * (Vercel bridge, byte-identical stored format); openbao-transit mode seals
 * under a fresh DEK wrapped by OpenBao Transit (ob2. envelope, Phase 5).
 * Legacy values open only in env mode, ob2. values only in transit mode,
 * and nothing opens or seals in admin mode — rout-admin holds no PSP key.
 */
import { isDekEnvelope, openDekEnvelope, sealDekEnvelope } from "@/lib/kek/dek-envelope.server";
import { kekProvider, type KekProvider } from "@/lib/kek/kek-provider.server";
import { KekProviderError } from "@/lib/kek/transit-ciphertext";

const enc = new TextEncoder();
const dec = new TextDecoder();

const b64 = (bytes: Uint8Array) => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
};
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

const CONTEXT_LABEL = "rout.psp.v2";

export function encryptionConfigured(provider: KekProvider = kekProvider()): boolean {
  return provider.configured("psp");
}

async function legacyKey(): Promise<CryptoKey> {
  const raw = process.env["PSP_ENCRYPTION_KEY"] ?? "";
  if (raw.length < 32) throw new Error("PSP_ENCRYPTION_KEY ontbreekt");
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(`rout-psp-v1:${raw}`));
  return crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function seal(
  plain: string,
  aad: string,
  deps: { provider?: KekProvider } = {},
): Promise<{ ciphertext: string; iv: string }> {
  const provider = deps.provider ?? kekProvider();
  provider.assertAllowed("psp");
  if (provider.mode === "openbao-transit") return sealDekEnvelope(provider, "psp", CONTEXT_LABEL, aad, plain);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(aad) }, await legacyKey(), enc.encode(plain));
  return { ciphertext: b64(new Uint8Array(ct)), iv: b64(iv) };
}

export async function open(ciphertext: string, iv: string, aad: string, deps: { provider?: KekProvider } = {}): Promise<string> {
  const provider = deps.provider ?? kekProvider();
  provider.assertAllowed("psp");
  if (isDekEnvelope(ciphertext)) return openDekEnvelope(provider, "psp", CONTEXT_LABEL, aad, ciphertext, iv);
  if (provider.mode !== "env") throw new KekProviderError();
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: unb64(iv), additionalData: enc.encode(aad) },
    await legacyKey(),
    unb64(ciphertext),
  );
  return dec.decode(pt);
}
