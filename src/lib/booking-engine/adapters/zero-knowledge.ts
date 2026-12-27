/**
 * The one door between external calendars and our database. Whatever an adapter
 * parses, only {hashed id, start, end, blocking} leaves this function; titles,
 * descriptions, attendees and the raw external id are dropped here.
 */
import type { BusyBlock } from "../types";
import { secretCandidates, type SecretEnv } from "../../dual-secret";

export interface RawExternalEvent {
  externalId: string;
  startUtc: Date;
  endUtc: Date;
  transparent?: boolean; // TRANSP:TRANSPARENT / showAs=free
  cancelled?: boolean;
  [other: string]: unknown; // adapters may carry anything; it never passes
}

/** Two entries for one occurrence disagree; the batch must not be stored. */
export class BusyBlockConflictError extends Error {
  constructor() {
    super("busy_block_conflict");
    this.name = "BusyBlockConflictError";
  }
}

export const BOOKING_HMAC_KEY_NAME = "BOOKING_HMAC_KEY";
const MIN_KEY_LENGTH = 32;

/**
 * The dedicated key for busy-block hashes. BOOKING_HMAC_KEY only, at
 * least 32 characters, and never a fallback to CONTACT_HASH_SALT or any
 * other secret: a missing or short key fails the sync closed instead of
 * hashing calendar ids under a key that serves another purpose.
 *
 * Rotation follows the codebase-wide [CURRENT, PREVIOUS] convention
 * (see dual-secret.ts, as in banking-webhook-auth.ts): new busy blocks
 * are hashed only under BOOKING_HMAC_KEY, while
 * BOOKING_HMAC_KEY_PREVIOUS is a verify-only overlap slot so provider
 * ids minted under the retiring key stay recognisable until every
 * calendar has re-synced under the new key. Absent PREVIOUS, hashing
 * is byte-identical to the single-key behaviour.
 */
export function bookingBusyHmacKey(env: Record<string, string | undefined> = process.env): string {
  const key = env["BOOKING_HMAC_KEY"];
  if (!key || key.length < 32) throw new Error("BOOKING_HMAC_KEY missing or too short");
  return key;
}

async function hmacHex(key: string, value: string): Promise<string> {
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", k, new TextEncoder().encode(value));
  return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, "0")).join("");
}

function providerIdFor(key: string, scope: string, externalId: string, startUtc: Date): Promise<string> {
  return hmacHex(key, `booking-busy:v2:${JSON.stringify([scope, externalId, startUtc.toISOString()])}`);
}

/** Constant-time equality for fixed-length hex ids; no early exit. */
function hexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/**
 * True when `providerId` is the busy-block hash of this occurrence
 * under BOOKING_HMAC_KEY or the BOOKING_HMAC_KEY_PREVIOUS overlap
 * slot. Every candidate is tried, so timing does not reveal which
 * slot matched. Fail-closed, mirroring banking-webhook-auth.ts:
 * a missing or short CURRENT verifies nothing, even when PREVIOUS is
 * set (a deployment carrying only the retiring key is a
 * misconfiguration, not a rotation overlap), and a PREVIOUS shorter
 * than 32 chars is ignored — it could never have minted a busy block,
 * because toBusyBlocks refuses short keys.
 */
export async function verifyBusyBlockProviderId(
  providerId: string,
  scope: string,
  externalId: string,
  startUtc: Date,
  env: SecretEnv = process.env,
): Promise<boolean> {
  if (!/^[0-9a-f]{64}$/.test(providerId)) return false;
  if (!scope || !externalId) return false;
  if (!(startUtc instanceof Date) || Number.isNaN(startUtc.getTime())) return false;
  const current = env[BOOKING_HMAC_KEY_NAME]?.trim();
  if (!current || current.length < MIN_KEY_LENGTH) return false;
  let ok = false;
  for (const candidate of secretCandidates(BOOKING_HMAC_KEY_NAME, env)) {
    if (candidate.length < MIN_KEY_LENGTH) continue;
    if (hexEqual(await providerIdFor(candidate, scope, externalId, startUtc), providerId)) ok = true;
  }
  return ok;
}

/**
 * `scope` (calendar id) is mixed in so equal external ids in two calendars
 * never correlate. The v2 hash domain-separates busy blocks from every
 * other HMAC use and encodes the fields unambiguously; the output stays
 * 64 hex characters, as calendar_events.provider_id requires.
 *
 * Batch dedupe is fail-closed: exact duplicates collapse to one block,
 * but two entries that hash to the same occurrence with a different end
 * or blocking flag throw BusyBlockConflictError, so the caller keeps the
 * previously synced busy set instead of silently dropping one interval
 * (which could free a slot that is actually busy).
 */
export async function toBusyBlocks(raw: RawExternalEvent[], hmacKey: string, scope: string): Promise<BusyBlock[]> {
  if (!hmacKey || hmacKey.length < 32) throw new Error("BOOKING_HMAC_KEY missing or too short");
  if (!scope) throw new BusyBlockConflictError();
  const byProviderId = new Map<string, BusyBlock>();
  for (const e of raw) {
    if (e.cancelled) continue;
    if (!(e.startUtc instanceof Date) || !(e.endUtc instanceof Date)) continue;
    if (!(e.endUtc > e.startUtc)) continue;
    if (!e.externalId) throw new BusyBlockConflictError();
    const providerId = await providerIdFor(hmacKey, scope, e.externalId, e.startUtc);
    const block: BusyBlock = {
      providerId,
      startUtc: new Date(e.startUtc.getTime()),
      endUtc: new Date(e.endUtc.getTime()),
      isBlocking: !e.transparent,
    };
    const seen = byProviderId.get(providerId);
    if (seen) {
      if (seen.endUtc.getTime() !== block.endUtc.getTime() || seen.isBlocking !== block.isBlocking) {
        throw new BusyBlockConflictError();
      }
      continue;
    }
    byProviderId.set(providerId, block);
  }
  return [...byProviderId.values()];
}
