import { sql, withDbContext } from "@/shared/platform/neon";
import { authenticateTokenClient, OAuthError, issuer, sha256Base64Url, signJwt, verifyAccessToken, identityClaims } from "./provider.server";

export async function exchangeRefreshToken(input: { token: string; clientId: string; clientSecret: string | null; clientAssertion?: string | null; clientAssertionType?: string | null; ip: string | null; requestedScope?: string | null; resource?: string | null; dpopJkt?: string | null }) {
  const client = await authenticateTokenClient({ clientId: input.clientId, clientSecret: input.clientSecret, clientAssertion: input.clientAssertion ?? null, clientAssertionType: input.clientAssertionType ?? null, ip: input.ip });
  // FAPI: no DPoP proof, no refresh — checked before rotation so the
  // downgrade attempt cannot burn the presented refresh token.
  {
    const { fapiTokenDecision } = await import("./fapi-profile");
    const decision = fapiTokenDecision({ client, dpopJkt: input.dpopJkt ?? null });
    if (!decision.ok) throw new OAuthError(decision.error, decision.description);
  }
  // G8: atomic rotation with a narrow idempotency retry-grace
  // (db/0332 rotate_oauth_refresh_v4). The successor candidate is
  // sealed (AES-GCM, code-binding.ts) before the call; the database
  // stores only its hash plus the ciphertext on the predecessor row
  // for REFRESH_GRACE_SECONDS. A retry with the same token, same
  // client and same DPoP key inside that window — while the successor
  // is still unused — returns the SAME successor instead of rotating
  // again or revoking the family (lost-response retry, FAPI 2.0).
  // Reuse after the window, or after the successor was used, revokes
  // the whole family immediately inside the same transaction. The
  // DPoP-binding and resource checks happen inside v4 BEFORE any
  // mutation, so a wrong-key attempt cannot burn the token.
  // Pre-0332 deploy: v4 does not exist (42883) and the v3 path below
  // keeps exactly today's behaviour (no grace) until the migration
  // is applied; nothing is silently weakened by the fallback.
  const predecessorHash = await sha256Base64Url(input.token);
  let next = crypto.randomUUID() + crypto.randomUUID();
  const { sealRefreshSuccessor, openRefreshSuccessor, REFRESH_GRACE_SECONDS } =
    await import("./code-binding");
  const secret = process.env["BETTER_AUTH_SECRET"] ?? "";
  let rows: Record<string, unknown>[];
  try {
    // No usable server secret = no grace ciphertext; rotation itself
    // must not break (the retry then follows the reuse path, as today).
    const sealed =
      secret.length >= 32
        ? await sealRefreshSuccessor(next, { clientId: client.clientId, predecessorHash }, secret)
        : null;
    rows = await sql`select * from public.rotate_oauth_refresh_v4(${predecessorHash},${client.clientId},${await sha256Base64Url(next)},${sealed},${input.dpopJkt ?? null},${input.resource ?? null},${REFRESH_GRACE_SECONDS})`;
  } catch (e) {
    if ((e as { code?: unknown })?.code !== "42883") throw e;
    rows = await sql`select * from public.rotate_oauth_refresh_v3(${predecessorHash},${client.clientId},${await sha256Base64Url(next)})`;
  }
  const row = rows[0];
  if (row?.["result"] === "grace") {
    // Idempotent retry: hand back the successor minted by the first
    // rotation. The candidate generated above is discarded; no new
    // rotation happened and the grace window was not extended.
    const sealed = typeof row["successor_sealed"] === "string" ? row["successor_sealed"] : null;
    const successor = sealed
      ? await openRefreshSuccessor(sealed, { clientId: client.clientId, predecessorHash }, secret)
      : null;
    if (!successor || (await sha256Base64Url(successor)) !== row["successor_hash"])
      throw new OAuthError("invalid_grant", "Refresh token is ongeldig of hergebruikt.");
    next = successor;
  } else if (row?.["result"] === "invalid_target") {
    throw new OAuthError("invalid_target", "De resource komt niet overeen met de oorspronkelijke grant.");
  } else if (!row || row["result"] !== "ok") {
    throw new OAuthError("invalid_grant", "Refresh token is ongeldig of hergebruikt.");
  }
  // RFC 8707: a resource repeated at refresh must match the bound one.
  // (v4 already enforced this pre-rotation; repeated here for the v3
  // fallback path and as a belt-and-braces check on the returned row.)
  if (input.resource && input.resource !== (typeof row["resource"] === "string" ? row["resource"] : null)) {
    throw new OAuthError("invalid_target", "De resource komt niet overeen met de oorspronkelijke grant.");
  }
  // RFC 9449: a DPoP-bound grant refreshes only with a proof from the
  // same key; an unbound grant may become bound at this refresh.
  const boundJkt = typeof row["dpop_jkt"] === "string" ? row["dpop_jkt"] : null;
  if (boundJkt && input.dpopJkt !== boundJkt) {
    throw new OAuthError("invalid_grant", "Deze grant is DPoP-gebonden; stuur een proof van dezelfde sleutel.");
  }
  const dpopJkt = boundJkt ?? input.dpopJkt ?? null;
  // The rest acts for this member (owner-scoped claims and tokens); the token
  // endpoint itself has no session.
  return withDbContext({ userId: String(row["user_id"]), workspaceId: null }, async () => {
  const now = Math.floor(Date.now()/1000);
  // OIDC: a refresh request may narrow the scope set, never widen it or name
  // scopes outside the whitelist — anything else is invalid_scope (Cluster C).
  const { resolveRefreshScopes } = await import("./scope-rules");
  const requested = input.requestedScope?.split(" ").filter(Boolean) ?? null;
  const resolved = resolveRefreshScopes(requested, row["scopes"] as string[]);
  if (!resolved.ok) throw new OAuthError("invalid_scope", `Deze scope is niet toegekend: ${resolved.unknown}.`);
  const scopes = resolved.scopes;
  // Agent grants are ephemeral: at most one hour per access token.
  const { agentTokenTtl } = await import("@/lib/agent/agent-scopes");
  const { clampTokenTtl, idTokenTtl } = await import("./token-ttl");
  const ttl = agentTokenTtl(clampTokenTtl(client.accessTokenTtl), scopes);
  // Re-derive the subject: rows from before the vault may hold a legacy value (even a raw id).
  const { resolveScopedSubject } = await import("./subject-vault.server");
  const subject = (await resolveScopedSubject(client, String(row["user_id"]))).sub;
  const token = await signJwt({ iss: issuer(), sub: subject, aud: typeof row["resource"] === "string" && row["resource"] ? [client.clientId, row["resource"]] : client.clientId, iat: now, exp: now+ttl, scope: scopes.join(" "), token_use: "access", jti: crypto.randomUUID(), ...(dpopJkt ? { cnf: { jkt: dpopJkt } } : {}) });
  const claims = await identityClaims(String(row["user_id"]), scopes, { handleSync: client.handleSyncEnabled, clientId: client.clientId });
  const { HANDLE_RESERVATION_CLAIM, HANDLE_RESERVATION_SCOPE } = await import("./handle-reservation");
  if (scopes.includes(HANDLE_RESERVATION_SCOPE)) {
    const { handleReservationClaim } = await import("./handle-reservation.server");
    claims[HANDLE_RESERVATION_CLAIM] = await handleReservationClaim(String(row["user_id"]), client.clientId, subject);
  }
  const idToken = await signJwt({ iss: issuer(), sub: subject, aud: client.clientId, iat: now, exp: now+idTokenTtl(ttl), token_use: "id",
    ...(row["auth_time"] ? { auth_time: Math.floor(new Date(String(row["auth_time"])).getTime()/1000) } : {}), ...(row["acr"] ? { acr: row["acr"] } : {}), ...claims });
  // The family lock and status check are repeated when persisting the access token.
  const batch = await sql.transaction([
    sql`select pg_advisory_xact_lock(hashtextextended(${String(row["family_id"])},0))`,
    sql`insert into public.oauth_access_tokens(token_hash,client_id,user_id,subject,scopes,family_id,expires_at)
      select ${await sha256Base64Url(token)},${client.clientId},${row["user_id"]},${subject},${scopes},${row["family_id"]},${new Date((now+ttl)*1000).toISOString()}
      where not exists(select 1 from public.oauth_refresh_tokens r where r.family_id=${row["family_id"]} and r.revoked_at is not null)
      returning token_hash`,
  ]);
  if (!batch[1]?.length) throw new OAuthError("invalid_grant", "Refreshfamilie is ingetrokken.");
  if (dpopJkt && !boundJkt) {
    await sql`update public.oauth_refresh_tokens set dpop_jkt = ${dpopJkt}
      where token_hash = ${await sha256Base64Url(next)} and client_id = ${client.clientId}`;
  }
  return { access_token: token, id_token: idToken, refresh_token: next, token_type: dpopJkt ? "DPoP" : "Bearer", expires_in: ttl, scope: scopes.join(" ") };
  });
}

export async function revokeOAuthToken(token: string, clientId: string) {
  const hash = await sha256Base64Url(token);
  // No member context at the revocation endpoint: one database step (db/0228).
  await sql`select public.rout_oauth_token_revoke(${hash}, ${clientId})`;
}

export async function introspectOAuthToken(token: string, clientId: string) {
  try {
    const verified = await verifyAccessToken(token);
    if (verified.clientId !== clientId) return { active: false };
    // Revoked, expired or consent-withdrawn tokens are never reported active.
    const rows = await sql`select * from public.rout_oauth_access_token_introspect(${await sha256Base64Url(token)}, ${clientId})`;
    const row = rows[0];
    if (!row) return { active: false };
    return { active: true, client_id: clientId, sub: verified.sub, scope: verified.scopes.join(" "), token_type: verified.dpopJkt ? "DPoP" : "Bearer", ...(verified.dpopJkt ? { cnf: { jkt: verified.dpopJkt } } : {}), iss: issuer(),
      exp: Math.floor(new Date(String(row["expires_at"])).getTime()/1000), iat: Math.floor(new Date(String(row["created_at"])).getTime()/1000) };
  } catch {
    const rows = await sql`select * from public.rout_oauth_refresh_token_introspect(${await sha256Base64Url(token)}, ${clientId})`;
    const row = rows[0];
    if (!row) return { active: false };
    const { scopedSubjectForClientId } = await import("./subject-vault.server");
    const sub = await scopedSubjectForClientId(String(row["user_id"]), clientId);
    return { active: true, client_id: clientId, sub, scope: (row["scopes"] as string[]).join(" "), token_type: "refresh_token", exp: Math.floor(new Date(String(row["expires_at"])).getTime()/1000) };
  }
}