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
  /** 1 = pre-0308 formula, 2 = every column, length-prefixed (default 1). */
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

/** v1 formula (db/0127): kept so pre-0308 rows stay verifiable. */
export function chainInput(prevHash: string, r: Omit<AuditRow, "id" | "prevHash" | "currentHash">): string {
  return [prevHash, r.eventType, r.userId ?? "", r.actorId ?? "", r.payloadText, r.createdAt].join("|");
}

/**
 * v2 formula (db/0308): every column, length-prefixed so field boundaries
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

/* ------------------------------------------- checkpoint sign/verify policy */

/**
 * Checkpoint signing policy (Ed25519 migration).
 *
 * - When an Ed25519 private key is configured it is the ONLY signer: the
 *   legacy HMAC secret, even when still present in the environment, can
 *   never sign a new checkpoint, and a malformed Ed25519 key fails the
 *   run instead of falling back to HMAC.
 * - HMAC signing survives only as the pre-migration legacy mode (no
 *   Ed25519 key configured) and is refused outright once the operator
 *   sets ROUT_AUDIT_REQUIRE_ED25519=1. After that cutover the old secret
 *   leaves the app environment entirely: it is verify-only custody held
 *   outside the app (see scripts/audit-checkpoint-verify.ts), so an app
 *   compromise cannot forge checkpoints of either kind.
 * - Every Ed25519 checkpoint carries its public key plus a key id
 *   derived from that key (fingerprint, below), so kid and public key
 *   can never disagree. The database stores public_key (db/0308); the
 *   kid is recomputed from it and also emitted with the anchored/logged
 *   checkpoint JSON.
 */
export type CheckpointSignatureAlg = "ed25519" | "hmac-sha256";

export interface SignedCheckpoint {
  signature: string;
  signatureAlg: CheckpointSignatureAlg;
  /** Raw Ed25519 public key, base64url; null for legacy HMAC. */
  publicKey: string | null;
  /** Fingerprint of publicKey (checkpointKeyId); null for legacy HMAC. */
  keyId: string | null;
}

export interface CheckpointFields {
  day: string;
  lastId: number;
  lastHash: string;
  rowCount: number;
}

/**
 * Key id for an Ed25519 checkpoint key: `ed25519:<128-bit fingerprint>`
 * of the raw public key. Derived, never configured, so a checkpoint's
 * kid always names exactly the public key stored beside it. Pinning for
 * verification is still on the full public key, not the kid alone.
 */
export async function checkpointKeyId(publicKey: string): Promise<string> {
  const raw = unb64url(publicKey);
  if (raw.length !== 32) throw new Error("Ed25519 public key must be 32 raw bytes (base64url)");
  const digest = await crypto.subtle.digest("SHA-256", raw as BufferSource);
  return `ed25519:${hex(digest).slice(0, 32)}`;
}

/** Strict flag parse: only "1" enables, only unset/""/"0" disables. */
export function parseRequireEd25519(value: string | undefined): boolean {
  if (value === undefined || value === "" || value === "0") return false;
  if (value === "1") return true;
  throw new Error('ROUT_AUDIT_REQUIRE_ED25519 must be "1", "0" or unset');
}

export async function signCheckpoint(
  message: string,
  keys: {
    ed25519PrivateKey?: string | null;
    legacyHmacSecret?: string | null;
    requireEd25519?: boolean;
  },
): Promise<SignedCheckpoint> {
  const privateKey = keys.ed25519PrivateKey?.trim();
  if (privateKey) {
    let signed: { signature: string; publicKey: string };
    try {
      signed = await signCheckpointEd25519(privateKey, message);
    } catch (err) {
      // No HMAC fallback: a configured-but-broken Ed25519 key must stop
      // checkpointing loudly, never silently downgrade the signature.
      throw new Error("audit checkpoint Ed25519 signing failed; refusing HMAC fallback", { cause: err });
    }
    return {
      signature: signed.signature,
      signatureAlg: "ed25519",
      publicKey: signed.publicKey,
      keyId: await checkpointKeyId(signed.publicKey),
    };
  }
  if (keys.requireEd25519) {
    throw new Error(
      "ROUT_AUDIT_REQUIRE_ED25519=1 but ROUT_AUDIT_SIGNING_PRIVATE_KEY is missing; refusing HMAC checkpoint signing",
    );
  }
  if (keys.legacyHmacSecret) {
    return {
      signature: await hmacSha256Hex(keys.legacyHmacSecret, message),
      signatureAlg: "hmac-sha256",
      publicKey: null,
      keyId: null,
    };
  }
  throw new Error("ROUT_AUDIT_SIGNING_PRIVATE_KEY or ROUT_AUDIT_SIGNING_SECRET missing");
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/**
 * Verifies a stored/anchored checkpoint against operator-held trust
 * material. This is the verify-only side of the migration and is never
 * wired to app environment secrets:
 *
 * - Ed25519 checkpoints verify only against a PINNED public key. The
 *   public key embedded in the checkpoint alone proves nothing (anyone
 *   can mint a keypair and self-sign a forged head), so an unpinned or
 *   mismatched key is refused. A present keyId must match the embedded
 *   public key's fingerprint; pre-kid checkpoints (keyId absent) still
 *   verify against the pin.
 * - Legacy HMAC checkpoints (including pre-db/0308 rows, which read as
 *   hmac-sha256 with no public key) verify only with the old secret
 *   supplied by the verifier from custody outside the app environment.
 *   Without it they are unverifiable here, by design.
 */
export async function verifyCheckpoint(
  cp: CheckpointFields & {
    signature: string;
    signatureAlg: string;
    publicKey?: string | null;
    keyId?: string | null;
  },
  trust: {
    pinnedEd25519PublicKeys?: readonly string[];
    legacyHmacSecret?: string | null;
  },
): Promise<boolean> {
  const message = checkpointMessage(cp);
  if (cp.signatureAlg === "ed25519") {
    if (!cp.publicKey) return false;
    if (!trust.pinnedEd25519PublicKeys?.includes(cp.publicKey)) return false;
    if (cp.keyId != null) {
      try {
        if (cp.keyId !== (await checkpointKeyId(cp.publicKey))) return false;
      } catch {
        return false;
      }
    }
    return verifyCheckpointEd25519(cp.publicKey, message, cp.signature);
  }
  if (cp.signatureAlg === "hmac-sha256") {
    if (cp.publicKey != null || cp.keyId != null) return false;
    if (!trust.legacyHmacSecret) return false;
    if (!/^[0-9a-f]{64}$/.test(cp.signature)) return false;
    return constantTimeEqual(await hmacSha256Hex(trust.legacyHmacSecret, message), cp.signature);
  }
  return false;
}

/* ------------------------------------------------- user-agent hash salt */

/**
 * Salt for the audit user-agent hash, deliberately separate from every
 * checkpoint signing key: the dedicated ROUT_AUDIT_UA_SALT, else a
 * domain-separated derivation of the auth secret, else nothing (the
 * hash is then omitted; a public fallback would make it reversible).
 * ROUT_AUDIT_SIGNING_SECRET is never read here, so removing the legacy
 * HMAC secret from the app environment cannot change or break UA
 * hashing, and the UA salt can never sign a checkpoint.
 */
export async function resolveAuditUserAgentSalt(env: {
  uaSalt?: string | null;
  authSecret?: string | null;
}): Promise<string | null> {
  if (env.uaSalt) return env.uaSalt;
  if (env.authSecret) return hmacSha256Hex(env.authSecret, "rout-audit-visitor-salt-v1");
  return null;
}

/** Truncated keyed UA hash as stored in the audit log, or null. */
export async function hashAuditUserAgent(
  userAgent: string | null | undefined,
  env: { uaSalt?: string | null; authSecret?: string | null },
): Promise<string | null> {
  if (!userAgent) return null;
  const salt = await resolveAuditUserAgentSalt(env);
  if (!salt) return null;
  return (await hmacSha256Hex(salt, userAgent)).slice(0, 32);
}
