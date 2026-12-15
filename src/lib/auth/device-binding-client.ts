/**
 * WebCrypto fallback for device-bound sessions, browser side (CEILING-6).
 *
 * The device key is an ECDSA P-256 pair generated with `extractable: false`
 * and stored as a CryptoKey in IndexedDB: page script can ask it to sign,
 * but can never read the private key out, so malware/XSS cannot exfiltrate
 * it to another device. (It can still request signatures while it runs in
 * the page — the same residual DBSC has with a resident attacker; the
 * server-side challenge is short-lived, purpose-bound and single-use.)
 * Only the public JWK leaves the browser.
 *
 * Native DBSC needs no client code: Chrome drives registration/refresh
 * itself from the Secure-Session-Registration header. This module is the
 * path for every other browser, and for Chrome without secure hardware.
 */
import {
  deviceProofMessage,
  parseChallengeClaims,
  type DeviceProofPurpose,
  type DevicePublicJwk,
} from "./device-binding";

const DB_NAME = "rout-device-binding";
const STORE = "keys";
const SLOT = "device-key-v1";

type StoredKey = { privateKey: CryptoKey; publicJwk: DevicePublicJwk };

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function tx<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await openDb();
  try {
    return await new Promise<T>((resolve, reject) => {
      const transaction = db.transaction(STORE, mode);
      const req = fn(transaction.objectStore(STORE));
      transaction.oncomplete = () => resolve(req.result);
      transaction.onabort = () => reject(transaction.error ?? new Error("device key transaction aborted"));
      transaction.onerror = () => reject(transaction.error);
      req.onerror = () => reject(req.error);
    });
  } finally {
    db.close();
  }
}

export function deviceBindingSupported(): boolean {
  return typeof indexedDB !== "undefined" && !!globalThis.crypto?.subtle;
}

async function loadStored(): Promise<StoredKey | null> {
  if (!deviceBindingSupported()) return null;
  const value = (await tx("readonly", (s) => s.get(SLOT))) as StoredKey | undefined;
  if (!value || !(value.privateKey instanceof CryptoKey)) return null;
  // A stored key that somehow became extractable is never used.
  if (value.privateKey.extractable) return null;
  return value;
}

/** Existing device key, or a freshly generated non-extractable one. */
export async function ensureDeviceKey(): Promise<StoredKey> {
  const existing = await loadStored();
  if (existing) return existing;
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false, // extractable: the private key can never leave this browser
    ["sign", "verify"],
  );
  const exported = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const publicJwk: DevicePublicJwk = {
    kty: "EC",
    crv: "P-256",
    x: exported.x!,
    y: exported.y!,
  };
  const stored: StoredKey = { privateKey: pair.privateKey, publicJwk };
  if (stored.privateKey.extractable) throw new Error("refusing extractable device key");
  await tx("readwrite", (s) => s.put(stored, SLOT));
  return stored;
}

export async function forgetDeviceKey(): Promise<void> {
  if (!deviceBindingSupported()) return;
  await tx("readwrite", (s) => s.delete(SLOT));
}

const b64u = (bytes: Uint8Array): string =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

/** Decodes the (server-signed) challenge claims to build the proof message. */
function challengeClaims(token: string) {
  const part = token.split(".")[1];
  if (!part) return null;
  try {
    const b64 = part.replace(/-/g, "+").replace(/_/g, "/");
    const json = JSON.parse(atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4)));
    return parseChallengeClaims(json, Math.floor(Date.now() / 1000));
  } catch {
    return null;
  }
}

async function postJson(path: string, body: unknown): Promise<{ status: number; body: Record<string, unknown> }> {
  const res = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    credentials: "same-origin",
  });
  const parsed = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  return { status: res.status, body: parsed };
}

/**
 * One challenge-response round against /api/v1/auth/device-binding.
 * `enroll` additionally needs the server-side fresh-login/step-up gate;
 * a 401 `step_up_required` answer is surfaced, never retried silently.
 */
export async function deviceProofRound(
  purpose: DeviceProofPurpose,
): Promise<{ ok: boolean; status: number; code: string | null }> {
  const key = await ensureDeviceKey();
  const challenge = await postJson("/api/v1/auth/device-binding", {
    action: "challenge",
    purpose,
    jwk: key.publicJwk,
  });
  const token = challenge.body["challenge"];
  if (challenge.status !== 200 || typeof token !== "string")
    return { ok: false, status: challenge.status, code: String(challenge.body["code"] ?? "challenge_failed") };
  const claims = challengeClaims(token);
  if (!claims || claims.purpose !== purpose) return { ok: false, status: 0, code: "challenge_invalid" };
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key.privateKey,
    new TextEncoder().encode(deviceProofMessage(claims)),
  );
  const answer = await postJson("/api/v1/auth/device-binding", {
    action: purpose === "enroll" ? "enroll" : purpose,
    challenge: token,
    signature: b64u(new Uint8Array(signature)),
    jwk: key.publicJwk,
  });
  return {
    ok: answer.status === 200,
    status: answer.status,
    code: typeof answer.body["code"] === "string" ? answer.body["code"] : null,
  };
}
