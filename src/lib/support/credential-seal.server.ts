/**
 * AEAD for supporter credentials at rest, bound to the donation id as
 * additional data, so a ciphertext moved to another row does not open.
 *
 * Env mode (Vercel bridge): AES-256-GCM with a key HKDF'd from
 * ROUT_VAULT_KEK (info rout.support.credential.v1), byte-identical to the
 * format before the KEK provider existed. OpenBao Transit mode (Phase 5):
 * fresh DEK wrapped by Transit (ob2. envelope). Legacy values open only in
 * env mode, ob2. only in transit mode, nothing in admin mode. No KEK
 * provider configured = nothing is stored.
 */
import { isDekEnvelope, openDekEnvelope, sealDekEnvelope } from "@/lib/kek/dek-envelope.server";
import { kekProvider, type KekProvider } from "@/lib/kek/kek-provider.server";
import { KekProviderError } from "@/lib/kek/transit-ciphertext";

const enc = new TextEncoder();
const dec = new TextDecoder();
const b64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

const CONTEXT_LABEL = "rout.support.credential.v2";

export function credentialSealConfigured(provider: KekProvider = kekProvider()): boolean {
  return provider.configured("support-credential");
}

async function legacyKey(): Promise<CryptoKey> {
  const kek = process.env["ROUT_VAULT_KEK"] ?? "";
  if (kek.length < 32) throw new Error("support_seal_unconfigured");
  const base = await crypto.subtle.importKey("raw", enc.encode(kek), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: enc.encode("rout.support"), info: enc.encode("rout.support.credential.v1") },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

const aadFor = (donationId: string) => `rout.support.credential|${donationId}`;

export async function sealCredential(
  donationId: string,
  plain: string,
  deps: { provider?: KekProvider } = {},
): Promise<{ ciphertext: string; iv: string }> {
  const provider = deps.provider ?? kekProvider();
  provider.assertAllowed("support-credential");
  if (provider.mode === "openbao-transit") {
    return sealDekEnvelope(provider, "support-credential", CONTEXT_LABEL, aadFor(donationId), plain);
  }
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: enc.encode(aadFor(donationId)) },
    await legacyKey(),
    enc.encode(plain),
  );
  return { ciphertext: b64(new Uint8Array(ct)), iv: b64(iv) };
}

export async function openCredential(
  donationId: string,
  ciphertext: string,
  iv: string,
  deps: { provider?: KekProvider } = {},
): Promise<string> {
  const provider = deps.provider ?? kekProvider();
  provider.assertAllowed("support-credential");
  if (isDekEnvelope(ciphertext)) {
    return openDekEnvelope(provider, "support-credential", CONTEXT_LABEL, aadFor(donationId), ciphertext, iv);
  }
  if (provider.mode !== "env") throw new KekProviderError();
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: unb64(iv), additionalData: enc.encode(aadFor(donationId)) },
    await legacyKey(),
    unb64(ciphertext),
  );
  return dec.decode(pt);
}
