/**
 * ZK-database ports (CEILING-4, docs/security/ZK-DATABASE.md).
 *
 * The one design decision everything hangs on: crypto-shredding that also
 * covers backups/WAL requires destroying key material that is NOT in the
 * database backup. A shared purpose KEK (db/0330) cannot do that per user.
 * So each user gets their own OpenBao Transit key (`rout-user-<uuid>`,
 * non-exportable, derived, deletion_allowed, no plaintext backup) wrapping
 * a per-user DEK. Account deletion destroys that Transit key; a restore
 * from any backup then holds only a wrapped DEK and ciphertext that can
 * never open again.
 *
 * Fail-closed: when OpenBao is unavailable or the layer is not configured
 * (legacy mode), every operation refuses. There is deliberately no
 * env-KEK fallback — a fallback would silently break the shredding
 * promise for everything sealed through it.
 */

export class ZkUnavailableError extends Error {
  constructor() {
    super("zkdb_unavailable");
    this.name = "ZkUnavailableError";
  }
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const FIELD_RE = /^[a-z][a-z0-9_]{0,63}$/;
export const TRANSIT_CIPHERTEXT_RE = /^vault:v([1-9][0-9]{0,9}):[A-Za-z0-9+/=_-]{16,4096}$/;

/** Deterministic per-user Transit key name; db/0333 enforces the same rule. */
export function userTransitKeyName(userId: string): string {
  if (!UUID_RE.test(userId)) throw new ZkUnavailableError();
  return `rout-user-${userId}`;
}

export function isUserId(value: string): boolean {
  return UUID_RE.test(value);
}

/**
 * Narrow OpenBao Transit surface the ZK layer needs. The production
 * adapter is transit.server.ts; tests use an in-memory double, whose key
 * destruction is real (derived key material is dropped, so previously
 * wrapped DEKs stop opening — the backup-restore proof).
 */
export interface UserKeyTransitPort {
  /** Create the per-user key (idempotent). Refuses in legacy/admin mode. */
  provisionUserKey(userId: string): Promise<void>;
  /** Wrap the DEK under the user's derived Transit key, context-bound. */
  wrapDek(userId: string, dek: Uint8Array): Promise<{ ciphertext: string; keyVersion: number }>;
  /** Unwrap the DEK. Caller owns and must wipe the returned bytes. */
  unwrapDek(userId: string, wrappedDek: string): Promise<Uint8Array>;
  /**
   * Destroy the user's Transit key (crypto-shredding). Idempotent: an
   * already-destroyed key is success, so a crashed shred can retry.
   * Must verify the key is gone before resolving.
   */
  destroyUserKey(userId: string): Promise<void>;
  /**
   * HMAC-SHA256 under the shared blind-index Transit key. The key never
   * leaves OpenBao; input is the domain-separated normalized value.
   */
  blindIndexHmac(input: Uint8Array): Promise<Uint8Array>;
}

export type ZkKeyStatus = "active" | "shredding" | "shredded";

export interface ZkKeyRow {
  status: ZkKeyStatus;
  wrappedDek: string | null;
  transitKeyName: string;
  transitKeyVersion: number | null;
}

export interface ZkAnchorRow {
  day: string;
  lastId: number;
  lastHash: string;
  disclosureRoot: string;
  entryHash: string;
  tlogIndex: number | null;
}

/** Database surface (db/0333 definers in production; in-memory in tests). */
export interface ZkDbPort {
  registerKey(userId: string, keyName: string, wrappedDek: string, keyVersion: number): Promise<"registered" | "exists">;
  getKey(userId: string): Promise<ZkKeyRow | null>;
  putSealed(userId: string, field: string, ciphertext: string): Promise<boolean>;
  getSealed(userId: string, field: string): Promise<string | null>;
  putBlindIndex(userId: string, field: string, index: Uint8Array, version: number): Promise<boolean>;
  lookupBlindIndex(field: string, index: Uint8Array, version: number): Promise<string | null>;
  shredBegin(userId: string): Promise<{ status: ZkKeyStatus; transitKeyName: string } | null>;
  shredComplete(userId: string): Promise<boolean>;
  disclosureHeads(): Promise<string[]>;
  auditHead(day: string): Promise<{ lastId: number; lastHash: string; rowCount: number }>;
  recordAnchor(row: ZkAnchorRow): Promise<number>;
  latestAnchor(): Promise<ZkAnchorRow | null>;
}
