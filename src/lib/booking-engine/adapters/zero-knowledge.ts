/**
 * The one door between external calendars and our database. Whatever an adapter
 * parses, only {hashed id, start, end, blocking} leaves this function; titles,
 * descriptions, attendees and the raw external id are dropped here.
 */
import type { BusyBlock } from "../types";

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

/**
 * The dedicated key for busy-block hashes. BOOKING_HMAC_KEY only, at
 * least 32 characters, and never a fallback to CONTACT_HASH_SALT or any
 * other secret: a missing or short key fails the sync closed instead of
 * hashing calendar ids under a key that serves another purpose.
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
    const providerId = await hmacHex(
      hmacKey,
      `booking-busy:v2:${JSON.stringify([scope, e.externalId, e.startUtc.toISOString()])}`,
    );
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
