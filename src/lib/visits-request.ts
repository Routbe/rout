/** Edge-set addresses only; visitors may write their own X-Forwarded-For header. */
export function analyticsClientIp(header: (name: string) => string | null | undefined): string | null {
  return header("cf-connecting-ip") ?? header("x-real-ip") ?? null;
}
