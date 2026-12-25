/**
 * Alias provider selection, fail-closed.
 *
 * The only alias provider left is the own 6A/Stalwart sidecar, and only by
 * explicit opt-in: MAIL_ALIAS_PROVIDER must be exactly "stalwart". Unset or
 * empty means alias provisioning is disabled (aliases stay `pending`, no
 * provider call is made); any other value — including the retired legacy
 * provider name — is invalid and also makes no provider call. There is no
 * code default and no third-party fallback.
 */
export type AliasProvider = "stalwart" | "disabled" | "invalid";

export function selectAliasProvider(
  value: string | undefined,
): AliasProvider {
  const v = value?.trim().toLowerCase();
  if (v === undefined || v === "") return "disabled";
  if (v === "stalwart") return "stalwart";
  return "invalid";
}
