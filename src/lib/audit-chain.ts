/**
 * Pure rules for the hash-chained security audit log (db/0127).
 * Mirrors the database trigger formula so chains and checkpoints can be verified locally.
 */
export const GENESIS_HASH = "0".repeat(64);
export const AUDIT_RETENTION_DAYS = 365;

export interface AuditRow {
  id: number;
  eventType: string;
  userId: string | null;
  actorId: string | null;
  ipHash?: string | null;
  userAgentHash?: string | null;
  /** 1 = pre-0305 formula, 2 = every column, length-prefixed (default 1). */
  hashVersion?: number;
  /** Exactly as Postgres renders jsonb::text. */
  payloadText: string;
  prevHash: string;
  currentHash: string;
  /** ISO UTC with milliseconds, e.g. 2026-10-30T16:48:00.000Z */
  createdAt: string;
}

const hex = (buf: ArrayBuffer) =>
  [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

/** v1 formula (db/0127): kept so pre-0305 rows stay verifiable. */
export function chainInput(prevHash: string, r: Omit<AuditRow, "id" | "prevHash" | "currentHash">): string {
  return [prevHash, r.eventType, r.userId ?? "", r.actorId ?? "", r.payloadText, r.createdAt].join("|");
}

/**
 * v2 formula (db/0305): every column, length-prefixed so field boundaries
 * can never be smuggled, null distinct from empty. Lengths are Unicode
 * code points, matching Postgres length() on text.
 */
export function chainInputV2(prevHash: string, r: Omit<AuditRow, "prevHash" | "currentHash">): string {
  const enc = (v: string | null | undefined) =>
    v === null || v === undefined ? "-1:" : `${[...v].length}:${v}`;
  return [
    "rout-audit-v2",
    enc(prevHash),
    enc(String(r.id)),
    enc(r.eventType),
    enc(r.userId),
    enc(r.actorId),
    enc(r.ipHash),
    enc(r.userAgentHash),
    enc(r.payloadText),
    enc(r.createdAt),
  ].join("|");
}

export async function sha256Hex(text: string): Promise<string> {
  return hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}

export async function hmacSha256Hex(secret: string, text: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return hex(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(text)));
}

/** Returns the id of the first broken row, or null when the chain is intact. */
export async function verifyChain(rows: AuditRow[], startHash?: string): Promise<number | null> {
  let prev = startHash ?? rows[0]?.prevHash ?? GENESIS_HASH;
  for (const r of rows) {
    if (r.prevHash !== prev) return r.id;
    const input = (r.hashVersion ?? 1) >= 2 ? chainInputV2(prev, r) : chainInput(prev, r);
    if ((await sha256Hex(input)) !== r.currentHash) return r.id;
    prev = r.currentHash;
  }
  return null;
}

export function checkpointMessage(cp: { day: string; lastId: number; lastHash: string; rowCount: number }): string {
  return `rout-audit-checkpoint:v1|${cp.day}|${cp.lastId}|${cp.lastHash}|${cp.rowCount}`;
}

/* ------------------------------------------------- asymmetric checkpoints */

const b64url = (buf: ArrayBuffer | Uint8Array) => {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  bytes.forEach((b) => (s += String.fromCharCode(b)));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

const unb64url = (text: string) => {
  const b64 = text.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};

/**
 * Signs a checkpoint message with an Ed25519 private key (PKCS#8 DER,
 * base64 or PEM). Unlike the HMAC checkpoint, anyone holding the public
 * key can verify it and the server cannot forge a replacement after the
 * fact without the key — which is what makes external anchoring useful.
 * Returns the signature and the raw public key, both base64url.
 */
export async function signCheckpointEd25519(
  privateKeyPkcs8: string,
  message: string,
): Promise<{ signature: string; publicKey: string }> {
  const der = unb64url(privateKeyPkcs8.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""));
  const key = await crypto.subtle.importKey("pkcs8", der as BufferSource, { name: "Ed25519" }, true, ["sign"]);
  const signature = await crypto.subtle.sign("Ed25519", key, new TextEncoder().encode(message));
  const jwk = await crypto.subtle.exportKey("jwk", key);
  if (!jwk.x) throw new Error("Ed25519 key has no public component");
  return { signature: b64url(signature), publicKey: jwk.x };
}

/** Verifies an Ed25519 checkpoint signature against a raw public key (base64url). */
export async function verifyCheckpointEd25519(
  publicKey: string,
  message: string,
  signature: string,
): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey("raw", unb64url(publicKey) as BufferSource, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify(
      "Ed25519", key, unb64url(signature) as BufferSource, new TextEncoder().encode(message),
    );
  } catch {
    return false;
  }
}
