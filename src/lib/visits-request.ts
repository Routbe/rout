import { trustedClientIp } from "@/shared/platform/client-ip";

/** Edge-set addresses only; visitors may write their own forwarding headers. */
export function analyticsClientIp(header: (name: string) => string | null | undefined): string | null {
  return trustedClientIp({ get: (name) => header(name) ?? null });
}
