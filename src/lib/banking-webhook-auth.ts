/**
 * Banking webhook shared-secret auth, dual-accept for rotation.
 *
 * The sender presents `Authorization: Bearer <secret>` (or the
 * `x-webhook-secret` header). Until now only BANKING_WEBHOOK_SECRET
 * was accepted, so rotating it was an instant-kill: the moment the
 * env value flipped, every notification the sender still signed with
 * the old value was refused until the sender flipped too, with
 * payment activation depending on sender retries.
 *
 * Rotation is now the codebase-wide [CURRENT, PREVIOUS] convention
 * (see dual-secret.ts):
 *
 *   BANKING_WEBHOOK_SECRET           current — the value the sender
 *                                    should present
 *   BANKING_WEBHOOK_SECRET_PREVIOUS  previous — verify-only overlap
 *                                    slot, remove after the sender
 *                                    flip is proven
 *
 * Fail-closed rules, unchanged from the single-secret behaviour:
 * - CURRENT missing or shorter than 16 chars means "not configured"
 *   (the route answers 503), even if PREVIOUS is set: a deployment
 *   that only carries the retiring secret is a misconfiguration,
 *   not a rotation overlap.
 * - A PREVIOUS shorter than 16 chars is ignored, never accepted:
 *   a weak overlap slot must not become a weak credential.
 * - Every candidate is compared in constant time and all candidates
 *   are tried, so timing does not reveal which slot matched.
 */
import { timingSafeEqual } from "node:crypto";
import { secretCandidates, type SecretEnv } from "./dual-secret";

export const BANKING_WEBHOOK_SECRET_NAME = "BANKING_WEBHOOK_SECRET";
const MIN_SECRET_LENGTH = 16;

function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

/** True when CURRENT is present and long enough to accept webhooks. */
export function bankingWebhookConfigured(env: SecretEnv = process.env): boolean {
  const current = env[BANKING_WEBHOOK_SECRET_NAME]?.trim();
  return !!current && current.length >= MIN_SECRET_LENGTH;
}

/**
 * True when `presented` matches CURRENT or the PREVIOUS overlap slot.
 * Callers must check bankingWebhookConfigured first and fail closed
 * (503) when it is false; this function also returns false then.
 */
export function verifyBankingWebhookSecret(
  presented: string,
  env: SecretEnv = process.env,
): boolean {
  if (!presented || !bankingWebhookConfigured(env)) return false;
  let ok = false;
  for (const candidate of secretCandidates(BANKING_WEBHOOK_SECRET_NAME, env)) {
    if (candidate.length < MIN_SECRET_LENGTH) continue;
    if (safeEqual(presented, candidate)) ok = true;
  }
  return ok;
}
