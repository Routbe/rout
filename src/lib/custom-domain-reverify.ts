/**
 * Pure rules for periodic custom-domain re-verification (M5).
 *
 * A verified domain that stops proving ownership (TXT gone, DNSSEC no
 * longer validating, or no longer pointing at the edge) stops resolving
 * immediately: it moves to `grace`, which no resolver or TLS-allow check
 * accepts (only `verified` resolves). If the records come back within the
 * grace window the cron restores `verified`; after it, the domain falls
 * back to `pending` and must be verified again from scratch. A resolver
 * outage is not a failure: the caller skips the row untouched, so an
 * outage can neither keep a dead domain alive beyond its next successful
 * check nor take healthy domains down.
 */
export const CUSTOM_DOMAIN_GRACE_MS = 7 * 24 * 60 * 60 * 1000;

export type CustomDomainStatus = "pending" | "pointing" | "verified" | "grace";
export type ReverifyOutcome = "ok" | "failed";

export function nextCustomDomainStatus(
  current: CustomDomainStatus,
  outcome: ReverifyOutcome,
  failingSince: number | null,
  now: number,
): { status: CustomDomainStatus; failingSince: number | null } {
  if (outcome === "ok") return { status: "verified", failingSince: null };
  if (current !== "verified" && current !== "grace") {
    return { status: current, failingSince };
  }
  const since = failingSince ?? now;
  return now - since >= CUSTOM_DOMAIN_GRACE_MS
    ? { status: "pending", failingSince: null }
    : { status: "grace", failingSince: since };
}
