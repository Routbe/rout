/**
 * Dual-secret rotation: [CURRENT, PREVIOUS].
 *
 * Every HMAC/AES secret that verifies something issued earlier breaks
 * in-flight artefacts the moment it rotates, unless verification
 * accepts the previous value for a bounded overlap. The convention
 * here is uniform across the codebase:
 *
 *   FOO_SECRET           current — the only value that signs/seals
 *   FOO_SECRET_PREVIOUS  previous — verify/open only, never signs
 *
 * Rotation is then three boring steps with no broken window:
 *   1. deploy FOO_SECRET=new, FOO_SECRET_PREVIOUS=old
 *   2. prove the flow on the new secret (old artefacts still verify)
 *   3. drop FOO_SECRET_PREVIOUS in a later generation
 *
 * Signing with PREVIOUS is never offered by this module: there is no
 * API for it, so a caller cannot accidentally keep minting artefacts
 * under the secret being retired. Values are trimmed, empties dropped,
 * duplicates removed (deploying PREVIOUS == CURRENT is a no-op, not a
 * double verification).
 */

export type SecretEnv = Record<string, string | undefined>;

/** The signing secret: `env[name]`, or null when unset/blank. */
export function currentSecret(name: string, env: SecretEnv = process.env): string | null {
  const value = env[name]?.trim();
  return value ? value : null;
}

/**
 * Verification candidates in order: [CURRENT, PREVIOUS], each present
 * at most once. Empty when neither is configured — callers fail closed
 * on that exactly as they did on a missing single secret.
 */
export function secretCandidates(name: string, env: SecretEnv = process.env): string[] {
  const out: string[] = [];
  for (const key of [name, `${name}_PREVIOUS`]) {
    const value = env[key]?.trim();
    if (value && !out.includes(value)) out.push(value);
  }
  return out;
}

/**
 * True when `verify` accepts any candidate. Every candidate is tried
 * even after a match would be possible to short-circuit on, so timing
 * does not reveal which slot matched; `verify` itself must compare in
 * constant time (timingSafeEqual / subtle.verify / AEAD open).
 */
export function verifyWithAnySecret(
  name: string,
  verify: (secret: string) => boolean,
  env: SecretEnv = process.env,
): boolean {
  let ok = false;
  for (const candidate of secretCandidates(name, env)) {
    if (verify(candidate)) ok = true;
  }
  return ok;
}

/** Async form for WebCrypto verification (subtle.verify, AES-GCM open). */
export async function verifyWithAnySecretAsync(
  name: string,
  verify: (secret: string) => Promise<boolean>,
  env: SecretEnv = process.env,
): Promise<boolean> {
  let ok = false;
  for (const candidate of secretCandidates(name, env)) {
    if (await verify(candidate)) ok = true;
  }
  return ok;
}
