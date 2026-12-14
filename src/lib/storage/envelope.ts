/**
 * Mandatory envelope encryption for Infomaniak Object Storage (Scaleway
 * exit). Every object written to the Infomaniak provider is encrypted
 * with a fresh per-object AES-256-GCM data key (DEK); the DEK is wrapped
 * by OpenBao Transit and only the wrapped DEK travels as S3 metadata.
 * The storage provider therefore never holds plaintext or a usable key,
 * and a bucket leak alone decrypts nothing.
 *
 * AAD binds the ciphertext to `rout.storage.envelope.v1:<kind>:<key>`:
 * an object copied to another key or bucket kind will not open.
 * Plaintext SHA-256 in metadata lets the migration verify integrity
 * without decrypting. Tampering, a wrong wrapped DEK, or a checksum
 * mismatch all throw; there is no plaintext fallback anywhere.
 */

export interface TransitClient {
  /** Wraps (encrypts) a base64 DEK; returns the Transit ciphertext. */
  wrapDek(dekBase64: string): Promise<string>;
  /** Unwraps a Transit ciphertext back to the base64 DEK. */
  unwrapDek(wrapped: string): Promise<string>;
}

export interface EnvelopeMetadata {
  [key: string]: string;
  "rout-envelope": "v1";
  "rout-wrapped-dek": string;
  "rout-iv": string;
  "rout-sha256": string;
  "rout-content-type": string;
}

const b64url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64url = (s: string) => {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=");
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};
const toB64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const fromB64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as BufferSource));
  return [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
}

const aad = (kind: string, key: string) =>
  new TextEncoder().encode(`rout.storage.envelope.v1:${kind}:${key}`);

export async function encryptObject(
  transit: TransitClient,
  kind: string,
  key: string,
  plaintext: Uint8Array,
  contentType: string,
): Promise<{ ciphertext: Uint8Array; metadata: EnvelopeMetadata }> {
  const dek = new Uint8Array(32);
  crypto.getRandomValues(dek);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  try {
    const cryptoKey = await crypto.subtle.importKey("raw", dek as BufferSource, "AES-GCM", false, ["encrypt"]);
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad(kind, key) as BufferSource },
      cryptoKey, plaintext as BufferSource,
    ));
    const wrapped = await transit.wrapDek(toB64(dek));
    if (!wrapped) throw new Error("OpenBao Transit returned no wrapped DEK");
    return {
      ciphertext,
      metadata: {
        "rout-envelope": "v1",
        "rout-wrapped-dek": b64url(new TextEncoder().encode(wrapped)),
        "rout-iv": b64url(iv),
        "rout-sha256": await sha256Hex(plaintext),
        "rout-content-type": contentType,
      },
    };
  } finally {
    dek.fill(0);
  }
}

export function isEnvelopeMetadata(meta: Record<string, string | null | undefined>): boolean {
  return meta["rout-envelope"] === "v1";
}

export async function decryptObject(
  transit: TransitClient,
  kind: string,
  key: string,
  ciphertext: Uint8Array,
  meta: Record<string, string | null | undefined>,
): Promise<{ plaintext: Uint8Array; contentType: string }> {
  if (!isEnvelopeMetadata(meta)) throw new Error("object is not envelope-encrypted");
  const wrapped = meta["rout-wrapped-dek"];
  const ivB64 = meta["rout-iv"];
  const expectedSha = meta["rout-sha256"];
  if (!wrapped || !ivB64 || !expectedSha) throw new Error("envelope metadata incomplete");
  const dekB64 = await transit.unwrapDek(new TextDecoder().decode(unb64url(wrapped)));
  const dek = fromB64(dekB64);
  if (dek.byteLength !== 32) throw new Error("unwrapped DEK has wrong length");
  try {
    const cryptoKey = await crypto.subtle.importKey("raw", dek as BufferSource, "AES-GCM", false, ["decrypt"]);
    const plaintext = new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: unb64url(ivB64) as BufferSource, additionalData: aad(kind, key) as BufferSource },
      cryptoKey, ciphertext as BufferSource,
    ));
    if ((await sha256Hex(plaintext)) !== expectedSha) throw new Error("plaintext checksum mismatch");
    return { plaintext, contentType: meta["rout-content-type"] ?? "application/octet-stream" };
  } finally {
    dek.fill(0);
  }
}
