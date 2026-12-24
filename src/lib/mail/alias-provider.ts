/**
 * Alias-provider selection — pure, no I/O, shared by every alias path
 * (src/lib/alias.server.ts and src/lib/email-aliases.server.ts) so the
 * two can never drift into different defaults again.
 *
 * Fail-closed contract (ImprovMX code-default removal):
 *   - MAIL_ALIAS_PROVIDER="improvmx"  -> the legacy ImprovMX API path,
 *     reachable ONLY by this explicit opt-in. The mere presence of
 *     IMPROVMX_API_KEY selects nothing.
 *   - MAIL_ALIAS_PROVIDER="stalwart"  -> the own 6A engine. No ImprovMX
 *     fallback, ever.
 *   - unset / empty / whitespace      -> "disabled": aliases stay
 *     pending/not_configured and no provider is called. This is the
 *     post-exit resting state, not a silent guess at a provider.
 *   - any other value                 -> "invalid": same fail-closed
 *     behaviour as disabled, but distinguishable in health reporting
 *     so a typo is visible instead of looking like a deliberate off.
 */

export type AliasProvider = "improvmx" | "stalwart" | "disabled" | "invalid";

export function resolveAliasProvider(
  env: Record<string, string | undefined> = process.env,
): AliasProvider {
  const v = env["MAIL_ALIAS_PROVIDER"]?.trim().toLowerCase();
  if (v === undefined || v === "") return "disabled";
  if (v === "improvmx") return "improvmx";
  if (v === "stalwart") return "stalwart";
  return "invalid";
}

/** True only when ImprovMX was explicitly selected; a key alone is not consent. */
export function improvmxExplicitlyEnabled(
  env: Record<string, string | undefined> = process.env,
): boolean {
  return resolveAliasProvider(env) === "improvmx";
}
