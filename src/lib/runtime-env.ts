/**
 * Runtime environment classification, vendor-neutral.
 *
 * A vendor env flag was once used as "this is a dev environment": on a
 * self-hosted production host that flag is unset, so localhost callback
 * origins were trusted in production (identity, KYC, gift cards).
 * Dev origins are now allowed
 * only in an explicitly non-production NODE_ENV and never on self-host.
 */
export function selfhostEnabled(env: Record<string, string | undefined> = process.env): boolean {
  return env["SELFHOST_ENABLED"] === "true";
}

export function devOriginsAllowed(env: Record<string, string | undefined> = process.env): boolean {
  if (selfhostEnabled(env)) return false;
  const nodeEnv = env["NODE_ENV"]?.trim();
  return nodeEnv === "development" || nodeEnv === "test";
}
