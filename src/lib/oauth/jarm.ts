/**
 * JWT Secured Authorization Response Mode (JARM, OpenID Foundation) —
 * pure claim building. The authorization response (code or error) travels
 * as a signed JWT in the `response` query parameter instead of plain
 * parameters, so the client can verify issuer, audience and integrity
 * before trusting it. Signing lives in jarm.server.ts (ES256, same keys
 * as ID tokens).
 */
export const JARM_TTL_SECONDS = 600;

export function isJarmMode(mode: string | null | undefined): boolean {
  return mode === "jwt" || mode === "query.jwt";
}

export function isSupportedResponseMode(mode: string | null | undefined): boolean {
  return mode === null || mode === undefined || mode === "query" || isJarmMode(mode);
}

export function buildJarmClaims(input: {
  issuer: string;
  clientId: string;
  params: Record<string, string>;
  state: string | null | undefined;
  nowSeconds: number;
}): Record<string, unknown> {
  const { iss: _iss, state: _state, ...rest } = input.params;
  return {
    iss: input.issuer,
    aud: input.clientId,
    exp: input.nowSeconds + JARM_TTL_SECONDS,
    iat: input.nowSeconds,
    ...rest,
    ...(input.state ? { state: input.state } : {}),
  };
}
