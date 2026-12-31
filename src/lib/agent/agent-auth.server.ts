import { agentError } from "./responses";
import type { AgentScope } from "./agent-scopes";
import type { AgentResourcePath } from "@/lib/oauth/agent-lane";

export type AgentContext = { userId: string; clientId: string; scopes: string[] };

/**
 * Zero-trust gate for every agent request. Two credential kinds, both
 * verified on each call and both stopped by the member's global agent
 * kill-switch (db/0322): an OAuth access token (signature, issuer, expiry,
 * revocation, app active, consent), or a personal access token
 * (`rout_pat_…`) the member issued themselves — scoped, mandatory expiry
 * (max a year), rotatable, revocable. Legacy `rout_sk_` keys and machine
 * tokens never pass.
 */
export async function authenticateAgent(
  request: Request,
  required: AgentScope | AgentScope[],
  // The protected resource this handler serves, stated by the matched
  // route/handler itself (server-side code, never a client header): the
  // /api/agent/* routes pass "/api/agent", the MCP tools/call dispatcher
  // passes "/api/mcp" when it delegates to those handlers. A client
  // header such as x-rout-via must never select the expected audience:
  // an MCP-bound token presented directly to /api/agent/* with a spoofed
  // header is still refused (RFC 8707, fail-closed).
  resourcePath: AgentResourcePath,
): Promise<AgentContext | Response> {
  const requiredScopes = Array.isArray(required) ? required : [required];
  const { guardRequest } = await import("@/lib/api-guard.server");
  const limited = guardRequest(request, `agent:${requiredScopes[0]}`, 60, 60_000);
  if (limited) return agentError(429, "rate_limited", "Too many agent requests. Retry after the Retry-After interval.");

  const header = request.headers.get("authorization") ?? "";
  const token = /^(?:Bearer|DPoP)\s+(.+)$/i.exec(header)?.[1]?.trim();
  if (!token) {
    const { wwwAuthenticate } = await import("@/lib/oauth/agent-lane");
    const res = agentError(401, "invalid_token", "Send a ROUT OAuth access token as `Authorization: Bearer <token>`.");
    res.headers.set("www-authenticate", wwwAuthenticate(publicOrigin(request), requiredScopes.join(" "), resourcePath));
    return res;
  }

  const { isPat } = await import("@/lib/api-keys.server");
  if (isPat(token)) return authenticatePat(token, requiredScopes);

  const { verifyAccessToken, OAuthError } = await import("@/lib/oauth/provider.server");
  let verified: Awaited<ReturnType<typeof verifyAccessToken>>;
  try {
    verified = await verifyAccessToken(token);
  } catch (error) {
    if (error instanceof OAuthError) {
      return agentError(401, "invalid_token", "The access token is invalid, expired or revoked. Run the OAuth flow again.");
    }
    console.error("[agent-auth]", error);
    return agentError(500, "server_error", "Token verification is temporarily unavailable.");
  }
  // RFC 8707 audience binding: an MCP-bound token never works on the
  // agent API and vice versa; legacy tokens without a resource audience
  // are refused (zero active users at the phase-2 cut).
  const { audienceAllows } = await import("@/lib/oauth/agent-lane");
  const { issuer } = await import("@/lib/oauth/provider.server");
  const expectedResource = `${issuer()}${resourcePath}`;
  if (!audienceAllows(verified.audiences, expectedResource)) {
    const { wwwAuthenticate } = await import("@/lib/oauth/agent-lane");
    const res = agentError(
      401,
      "invalid_token",
      `This token is not bound to ${expectedResource}. Request a new token with that resource parameter.`,
    );
    res.headers.set("www-authenticate", wwwAuthenticate(publicOrigin(request), requiredScopes.join(" "), resourcePath));
    return res;
  }
  // RFC 9449: a cnf.jkt-bound token is useless without a fresh proof
  // from that key (htm/htu/ath checked, jti single-use). Bearer-only
  // presentation of a bound token is refused, never downgraded.
  if (verified.dpopJkt) {
    const { oauthDpop } = await import("./sandbox-dpop.server");
    const proof = await oauthDpop(request, token, ["/api/mcp"]);
    if (!proof.ok || proof.jkt !== verified.dpopJkt) {
      const res = agentError(401, "invalid_token", "This token is DPoP-bound. Send a fresh DPoP proof from the bound key (ath = SHA-256 of the access token).");
      res.headers.set("www-authenticate", 'DPoP error="invalid_dpop_proof", algs="ES256 Ed25519"');
      return res;
    }
  }
  if (!verified.clientId || !requiredScopes.some((s) => verified.scopes.includes(s))) {
    return agentError(403, "insufficient_scope", `This token lacks the \`${requiredScopes.join("` or `")}\` scope.`, {
      required_scope: requiredScopes[0],
    });
  }
  if (await agentAccessDisabled(verified.userId)) {
    return agentError(403, "agent_disabled", "Agent access is switched off for this account.");
  }
  return { userId: verified.userId, clientId: verified.clientId, scopes: verified.scopes };
}

/** Public origin for links handed back to agents. */
export function publicOrigin(request: Request): string {
  const configured = process.env["PUBLIC_ORIGIN"]?.trim();
  if (configured) {
    try {
      const url = new URL(configured);
      if (url.protocol === "https:") return url.origin;
    } catch {
      // fall through
    }
  }
  return new URL(request.url).origin;
}

/** Signed, 15-minute action link for a step only the human can take. */
export async function humanActionLink(request: Request, target: string): Promise<{ url: string; expiresAt: string }> {
  const { resolveAuthSecret } = await import("@/lib/better-auth.server");
  const secret = resolveAuthSecret()?.secret;
  if (!secret) throw new Error("action_ticket_secret_missing");
  const { signActionTicket } = await import("./action-ticket");
  const { ticket, expiresAt } = await signActionTicket(secret, target, Math.floor(Date.now() / 1000));
  return { url: `${publicOrigin(request)}/act?t=${encodeURIComponent(ticket)}`, expiresAt };
}

/** Kill-switch check for the OAuth path; fail closed when the DB is unreachable. */
async function agentAccessDisabled(userId: string): Promise<boolean> {
  try {
    const { sql, withDbContext } = await import("@/shared/platform/neon");
    const rows = (await withDbContext({ userId: null, workspaceId: null }, () =>
      sql`select public.rout_agent_access_disabled(${userId}::uuid) as disabled`)) as {
      disabled: boolean;
    }[];
    return rows[0]?.disabled !== false;
  } catch (error) {
    console.error("[agent-auth] kill-switch check failed", error);
    return true;
  }
}

/**
 * PAT path: format + CRC32 checksum first (no DB hit for typos), then one
 * definer call that checks hash/expiry/revocation/kill-switch atomically
 * and counts the use. Every failure is the same invalid_token.
 */
async function authenticatePat(token: string, required: AgentScope[]): Promise<AgentContext | Response> {
  const { parseApiKey, hashApiKey } = await import("@/lib/api-keys.server");
  const parsed = parseApiKey(token);
  if (!parsed) return agentError(401, "invalid_token", "The personal access token is invalid, expired or revoked.");
  let rows: { user_id: string; workspace_id: string | null; scopes: string[] }[];
  try {
    const { sql, withDbContext } = await import("@/shared/platform/neon");
    const secretHash = await hashApiKey(parsed.secret);
    rows = (await withDbContext({ userId: null, workspaceId: null }, () =>
      sql`select * from public.rout_pat_authenticate(${parsed.keyId}, ${secretHash})`)) as typeof rows;
  } catch (error) {
    console.error("[agent-auth] PAT check failed", error);
    return agentError(500, "server_error", "Token verification is temporarily unavailable.");
  }
  const row = rows[0];
  if (!row) return agentError(401, "invalid_token", "The personal access token is invalid, expired or revoked.");
  if (!required.some((scope) => row.scopes.includes(scope))) {
    return agentError(403, "insufficient_scope", `This token lacks the \`${required.join("` or `")}\` scope.`, { required_scope: required[0] });
  }
  return { userId: row.user_id, clientId: `pat:${parsed.keyId}`, scopes: row.scopes };
}
