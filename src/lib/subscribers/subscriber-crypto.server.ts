/**
 * Encryption for signup-block addresses. Legacy path WebCrypto;
 * kr2 suite s1 sealing is Rust-Key-Broker-only (hardware AES, never
 * pure-JS AES in V8 -- see src/lib/crypto/keyring.ts header).
 *
 * - The key lives outside the database (`SUBSCRIBER_ENCRYPTION_KEY`), so a
 *   database dump alone reveals no address.
 * - Ciphertext is bound to the owner and space (AES-GCM additional data): a
 *   row copied to another profile does not decrypt.
 * - De-duplication uses a keyed HMAC, never a plain hash of the address.
 * - Rotation is kid v1 -> v2 via the keyring (src/lib/crypto/keyring.ts),
 *   env-gated for sealing: until ROUT_KEYRING_KR2_SEALING is exactly "1"
 *   seals stay byte-identical to the pre-keyring code. The dedup
 *   pepper hash is broker-only in every gate state (no runtime
 *   env-HMAC rollback path; rollback is deploy-level, previous
 *   generation), so this code must ship with the broker pepper
 *   slot provisioned or subscriberEmailHash(es) fail closed.
 *   Activation sets the gate together with
 *   SUBSCRIBER_ENCRYPTION_KEY=<new> + SUBSCRIBER_ENCRYPTION_KEY_PREVIOUS=
 *   <old>; legacy untagged rows and pre-s1 kr2 rows keep opening.
 *   Activation additionally requires the Rust Key-Broker kr2 RPC
 *   (PR #347, stacked): ROUT_KEY_BROKER_KR2_SOCKET +
 *   ROUT_KEY_BROKER_EPOCH set and a broker provisioning slot named
 *   SUBSCRIBER_ENCRYPTION_KEY allowlisting purpose
 *   rout-subscriber-aes with AAD prefix "subscriber:". Without a
 *   broker, gate-on `sealSubscriberEmail` throws, s1 opens throw,
 *   and `rewrapSubscriberEmail` returns null for rows needing
 *   reseal, fail-closed, instead of using pure-JS AES. The dedup
 *   hash cannot rewrap (preimage not stored): `subscriberEmailHashes`
 *   returns [v2, v1] candidates for dual-lookup during the window; the
 *   DB join function still takes one hash, so dual-lookup wiring there is
 *   a named gap in docs/security/NEVER-BLIND-16-READINESS.md.
 */
import {
  openWithKeyring,
  pepperedHashCandidates,
  readKeyring,
  rewrapWithKeyring,
  sealWithKeyring,
  type Keyring,
} from "@/lib/crypto/keyring";

const AES_PURPOSE = { label: "rout-subscriber-aes" };
const HASH_LABEL = "rout-subscriber-hash";

export function subscriberKeyConfigured(env: Record<string, string | undefined> = process.env): boolean {
  if ((env["SUBSCRIBER_ENCRYPTION_KEY"] ?? "").trim().length >= 32) return true;
  // Broker-only activation shape: no env material, kr2 gate on
  // plus broker socket/epoch (slot SUBSCRIBER_ENCRYPTION_KEY in
  // the broker provisioning bundle).
  return env["ROUT_KEYRING_KR2_SEALING"] === "1"
    && Boolean(env["ROUT_KEY_BROKER_KR2_SOCKET"]?.trim())
    && Boolean(env["ROUT_KEY_BROKER_EPOCH"]?.trim());
}

function ring(): Keyring {
  const r = readKeyring("SUBSCRIBER_ENCRYPTION_KEY");
  if (!r) throw new Error("subscriber_key_missing");
  return r;
}

const aad = (ownerId: string, space: string) => `subscriber:${ownerId}:${space}`;

export async function sealSubscriberEmail(email: string, ownerId: string, space: string) {
  const sealed = await sealWithKeyring(ring(), AES_PURPOSE, aad(ownerId, space), email);
  return { ciphertext: sealed.ciphertext, iv: sealed.iv };
}

export async function openSubscriberEmail(ciphertext: string, iv: string, ownerId: string, space: string): Promise<string | null> {
  if (!ciphertext || !iv) return null;
  try {
    const opened = await openWithKeyring(ring(), AES_PURPOSE, aad(ownerId, space), ciphertext, iv);
    return opened?.plaintext ?? null;
  } catch {
    return null;
  }
}

/**
 * Idempotent row migration for the rotation batch: returns the value
 * to persist (byte-identical when already current), or null when the
 * row cannot open — abort the batch, never overwrite unverified.
 * Caller persists with compare-and-swap on the old ciphertext.
 */
export async function rewrapSubscriberEmail(
  ciphertext: string,
  iv: string,
  ownerId: string,
  space: string,
): Promise<{ ciphertext: string; iv: string } | null> {
  const rewrapped = await rewrapWithKeyring(ring(), AES_PURPOSE, aad(ownerId, space), ciphertext, iv);
  return rewrapped ? { ciphertext: rewrapped.ciphertext, iv: rewrapped.iv } : null;
}

/** Current-kid dedup hash (the only hash new writes may store). */
export async function subscriberEmailHash(email: string): Promise<string> {
  const candidates = await pepperedHashCandidates(ring(), HASH_LABEL, email.trim().toLowerCase());
  return candidates[0]!.hash;
}

/** [current, previous?] dedup hashes for dual-lookup in the window. */
export async function subscriberEmailHashes(email: string): Promise<string[]> {
  const candidates = await pepperedHashCandidates(ring(), HASH_LABEL, email.trim().toLowerCase());
  return candidates.map((c) => c.hash);
}

/** Random url-safe token for links in mails; only its SHA-256 is stored. */
export async function newSubscriberToken(): Promise<{ token: string; hash: string }> {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const token = btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return { token, hash: await subscriberTokenHash(token) };
}

export async function subscriberTokenHash(token: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
