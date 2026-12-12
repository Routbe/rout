/**
 * Idempotency-Key rules for agent POSTs (6B phase 1, blueprint §2.3).
 *
 * The client sends one key per logical operation. The server stores only
 * hashes: of the key, of the actor bucket it is scoped to, and of the
 * canonical request body. Same key + same body replays the original result
 * (without one-time secrets, which are never stored); same key + different
 * body is a conflict, never a silent second operation. Pure and browser-safe.
 */

/** UUID recommended; any 16–128 char token of [A-Za-z0-9_-] is accepted so HTTP-only hosts can mint one. */
export const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;

export function parseIdempotencyKey(header: string | null | undefined): string | null {
  const v = header?.trim();
  return v && IDEMPOTENCY_KEY_PATTERN.test(v) ? v : null;
}

/** Stable JSON: object keys sorted recursively, undefined dropped, so semantically equal bodies hash equally. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

/**
 * Hash input for the request fingerprint. The proof-of-work fields are
 * excluded by the caller: a retry may carry a fresh challenge for the same
 * logical operation and must still replay instead of conflicting.
 */
export function idempotencyRequestInput(operation: string, body: unknown): string {
  return `rout-idempotency-request:${operation}:${canonicalJson(body)}`;
}

export function idempotencyKeyInput(key: string): string {
  return `rout-idempotency-key:${key}`;
}

/** Scope input: keys of different actors (network bucket, later client/key) never collide. */
export function idempotencyScopeInput(actorBucket: string): string {
  return `rout-idempotency-scope:${actorBucket}`;
}
