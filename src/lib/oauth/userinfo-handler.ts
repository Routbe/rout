/**
 * OIDC userinfo-afhandeling, los van de route zodat de toegangsregels testbaar zijn.
 * Zonder geldig bearer-token: 401. Scope ontbreekt: 403. Interne fout: 503
 * met een generieke melding — de ruwe (database)fout verlaat de server nooit.
 */
import { trustedClientIp } from "@/shared/platform/client-ip";
import { GENERIC_TEMPORARY_ERROR, logServerError } from "@/shared/platform/safe-errors";

export type UserInfoDeps = {
  verifyAccessToken: (token: string) => Promise<{
    sub: string;
    userId: string;
    scopes: string[];
    clientId: string | null;
    acr: string | null;
    dpopJkt?: string | null;
  }>;
  /** RFC 9449 proof check (htm/htu/iat/jti/ath) for cnf.jkt-bound tokens. Absent = bound tokens refused. */
  verifyDpop?: (request: Request, accessToken: string) => Promise<{ ok: boolean; jkt?: string }>;
  generateUserInfoResponse: (
    userId: string,
    clientId: string,
    scopes: string[],
    ctx: { sub: string; acr: string | null; ip: string | null },
  ) => Promise<unknown>;
  isOAuthError: (error: unknown) => error is Error & { code?: string };
  isScopeForbidden: (error: unknown) => error is Error & { code: string };
};

const HEADERS = { "access-control-allow-origin": "*", "cache-control": "no-store" };

export async function handleUserInfo(request: Request, deps: UserInfoDeps): Promise<Response> {
  const auth = request.headers.get("authorization") ?? "";
  const presented = /^(?:Bearer|DPoP)\s+(.+)$/i.exec(auth)?.[1]?.trim();
  if (!presented) {
    return Response.json(
      { error: "invalid_token", error_description: "Bearer-token ontbreekt." },
      { status: 401, headers: { ...HEADERS, "www-authenticate": 'Bearer error="invalid_token"' } },
    );
  }

  let identity: Awaited<ReturnType<UserInfoDeps["verifyAccessToken"]>>;
  try {
    identity = await deps.verifyAccessToken(presented);
  } catch (error) {
    if (deps.isOAuthError(error)) {
      // Eigen, vaste meldingen (bv. "Token is ingetrokken.") zijn veilig om te tonen.
      return Response.json(
        { error: "invalid_token", error_description: error.message },
        { status: 401, headers: { ...HEADERS, "www-authenticate": 'Bearer error="invalid_token"' } },
      );
    }
    logServerError("oauth.userinfo", error);
    return Response.json(
      { error: "temporarily_unavailable", error_description: GENERIC_TEMPORARY_ERROR },
      { status: 503, headers: HEADERS },
    );
  }

  // RFC 9449: a cnf.jkt-bound token never works as a plain Bearer here
  // either; it needs a fresh proof from the bound key (ath included).
  if (identity.dpopJkt) {
    const proof = deps.verifyDpop ? await deps.verifyDpop(request, presented).catch(() => null) : null;
    if (!proof?.ok || proof.jkt !== identity.dpopJkt) {
      return Response.json(
        { error: "invalid_token", error_description: "Dit token is DPoP-gebonden; stuur een verse DPoP-proof van dezelfde sleutel." },
        { status: 401, headers: { ...HEADERS, "www-authenticate": 'DPoP error="invalid_dpop_proof", algs="ES256 Ed25519"' } },
      );
    }
  }

  try {
    const ip = trustedClientIp(request.headers);
    const body = await deps.generateUserInfoResponse(identity.userId, identity.clientId ?? "", identity.scopes, {
      sub: identity.sub,
      acr: identity.acr,
      ip,
    });
    return Response.json(body, { headers: HEADERS });
  } catch (error) {
    if (deps.isScopeForbidden(error)) {
      return Response.json(
        { error: "insufficient_scope", error_description: error.code },
        { status: 403, headers: HEADERS },
      );
    }
    logServerError("oauth.userinfo", error);
    return Response.json(
      { error: "temporarily_unavailable", error_description: GENERIC_TEMPORARY_ERROR },
      { status: 503, headers: HEADERS },
    );
  }
}
