/**
 * JAR replay claim (RFC 9101 / FAPI 2.0 Message Signing): one request
 * object, one authorization response.
 *
 * The claim is a single atomic INSERT in PostgreSQL
 * (`public.rout_oauth_jar_jti_claim`, db/0327) on the unique
 * (client_id, jti_hash) primary key — persistent across nodes and
 * restarts, never an in-memory set that a second instance or a deploy
 * would forget. Only the SHA-256 hash of the jti is stored, namespaced
 * with `jar:` so it can never collide with a client-assertion or PAR
 * claim. Retention is the request object's own `exp` plus clock skew;
 * the claim function opportunistically deletes expired rows.
 *
 * Called exactly once per object: at decision time (decide/silent)
 * for a browser-carried JAR, at push time for a signed PAR request
 * (one object, one request_uri). Display paths (resolve/describe)
 * only peek: they issue nothing, so they must not burn the object.
 */
import { sql, withDbContext } from "@/shared/platform/neon";

export async function claimRequestObjectJti(input: {
  clientId: string;
  jti: string;
  exp: number;
}): Promise<boolean> {
  const { sha256Base64Url } = await import("./provider.server");
  const jtiHash = await sha256Base64Url(`jar:${input.jti}`);
  // Keep the claim until the object can no longer verify, plus skew.
  const expiresAt = new Date((input.exp + 60) * 1000).toISOString();
  const rows = (await withDbContext({ userId: null, workspaceId: null }, () =>
    sql`select public.rout_oauth_jar_jti_claim(${input.clientId}, ${jtiHash}, ${expiresAt}::timestamptz) as ok`,
  )) as Record<string, unknown>[];
  return rows[0]?.["ok"] === true;
}
