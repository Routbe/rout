/**
 * Token-hash + rotation layer between Better Auth and `neon_auth.session`
 * (S1/S2, docs/security/SESSION-BINDING-AUDIT.md).
 *
 * Every Better Auth query reaches Postgres through the Kysely gateway dialect
 * (neon-kysely.server.ts); this module rewrites the compiled queries that
 * touch the session table so the database only ever holds
 * `sha256:<digest>` (session-token-hash.ts), never a usable token:
 *
 * - inserts/lookups/updates/deletes by token hash the presented value first
 *   (a value already in stored form, e.g. from `listSessions`, passes
 *   through so revoke-by-listed-token keeps working);
 * - returned rows map the stored form back to the raw token only when this
 *   very query presented that raw token, so the cookie Better Auth mints
 *   from an insert/refresh row carries the raw token while a session list
 *   only ever shows hashes;
 * - with rotation on (db/0331 + ROUT_SESSION_HARDENING=1) a refresh update
 *   also rotates the token: the previous hash stays in `prev_token_hash`
 *   for a short grace window (in-flight requests from parallel tabs), and
 *   presenting it after the grace window is token reuse — the whole
 *   session is revoked. A stolen cookie therefore dies at the victim's
 *   next refresh, and parallel use by thief and victim trips the reuse
 *   detector instead of sliding for weeks.
 *
 * Fail closed: a query against the session table whose shape this layer
 * does not recognise throws instead of passing a possibly raw token
 * through. A Better Auth upgrade that changes its SQL breaks sign-in
 * loudly in tests, never silently leaks tokens.
 */
import { hashSessionToken, isStoredSessionToken, newRawSessionToken } from "./session-token-hash";

export const SESSION_TOKEN_ROTATION_GRACE_SEC = 300;

const TABLE = '"neon_auth"."session"';
const TOKEN_EQ_RE = /"neon_auth"\."session"\."token" = \$(\d+)/g;
const TOKEN_IN_RE = /"neon_auth"\."session"\."token" in \(([^)]*)\)/g;
const STRIP_COLUMNS = ["prev_token_hash", "token_rotated_at", "absolute_expires_at"] as const;

export type SessionQueryPlan = {
  sql: string;
  parameters: unknown[];
  /** Maps result rows back for Better Auth; may flag token reuse. */
  mapRows: (rows: Record<string, unknown>[]) => {
    rows: Record<string, unknown>[];
    reuseSessionId: string | null;
  };
};

export class UnrecognisedSessionQueryError extends Error {
  constructor(sql: string) {
    super(
      `unrecognised_session_query: refusing to run untransformed session SQL: ${sql.slice(0, 160)}`,
    );
  }
}

function paramIndex(sql: string, parameters: unknown[], oneBased: string): number {
  const index = Number(oneBased) - 1;
  if (index < 0 || index >= parameters.length) throw new UnrecognisedSessionQueryError(sql);
  return index;
}

/**
 * Rewrites one compiled Better Auth query. Returns null when the query does
 * not touch the session table (the overwhelming majority).
 */
export async function planSessionQuery(
  sql: string,
  parameters: readonly unknown[],
  options: { rotation: boolean; nowMs?: number },
): Promise<SessionQueryPlan | null> {
  if (!sql.includes(TABLE)) return null;
  const params = [...parameters];
  const verb = /^\s*(insert|update|delete|select)\b/i.exec(sql)?.[1]?.toLowerCase();
  if (!verb) throw new UnrecognisedSessionQueryError(sql);

  // stored form -> raw token, for every raw token this query presented.
  const rawByStored = new Map<string, string>();
  const presentedStored = new Set<string>();
  const hashParam = async (index: number) => {
    const value = params[index];
    if (typeof value !== "string" || value.length === 0)
      throw new UnrecognisedSessionQueryError(sql);
    if (isStoredSessionToken(value)) {
      presentedStored.add(value);
      return value;
    }
    const stored = await hashSessionToken(value);
    rawByStored.set(stored, value);
    presentedStored.add(stored);
    params[index] = stored;
    return stored;
  };

  let outSql = sql;
  let tokenRefs = 0;

  if (verb === "insert") {
    const cols = new RegExp(
      `insert into ${TABLE.replace(/\./g, "\\.")} \\(([^)]*)\\) values \\(([^)]*)\\)`,
    ).exec(sql);
    if (!cols) throw new UnrecognisedSessionQueryError(sql);
    const columns = cols[1]!.split(",").map((c) => c.trim().replace(/^"|"$/g, ""));
    const placeholders = cols[2]!.split(",").map((p) => p.trim());
    const tokenAt = columns.indexOf("token");
    if (tokenAt < 0 || placeholders.length !== columns.length)
      throw new UnrecognisedSessionQueryError(sql);
    const placeholder = /^\$(\d+)$/.exec(placeholders[tokenAt]!);
    if (!placeholder) throw new UnrecognisedSessionQueryError(sql);
    await hashParam(paramIndex(sql, params, placeholder[1]!));
    tokenRefs += 1;
  }

  // `... "token" = $n` (lookup, update, delete) and `... "token" in (...)`.
  for (const match of sql.matchAll(TOKEN_EQ_RE)) {
    await hashParam(paramIndex(sql, params, match[1]!));
    tokenRefs += 1;
  }
  for (const match of sql.matchAll(TOKEN_IN_RE)) {
    for (const part of match[1]!.split(",")) {
      const placeholder = /^\$(\d+)$/.exec(part.trim());
      if (!placeholder) throw new UnrecognisedSessionQueryError(sql);
      await hashParam(paramIndex(sql, params, placeholder[1]!));
      tokenRefs += 1;
    }
  }
  // An update that sets the token itself (Better Auth never does today).
  if (verb === "update") {
    const setToken = /(?:^|,)\s*"token" = \$(\d+)/.exec(sql.split(/ where /i)[0]!);
    if (setToken) {
      await hashParam(paramIndex(sql, params, setToken[1]!));
      tokenRefs += 1;
    }
  }

  if (tokenRefs === 0) {
    // Session queries without a token reference are legitimate only as
    // list-by-user / delete-by-user / expiry cleanup. Anything else is a
    // shape we have not reviewed: refuse it.
    const reviewed = /"neon_auth"\."session"\."(userId|id|expiresAt)"/.test(sql);
    if (!reviewed) throw new UnrecognisedSessionQueryError(sql);
  }

  const rotation = options.rotation;
  const isRefreshUpdate =
    verb === "update" && /"expiresAt" = \$\d+/.test(sql.split(/ where /i)[0]!);
  if (rotation && tokenRefs > 0 && verb !== "insert") {
    // Match the previous token too. Selects match it at any age so reuse
    // after the grace window is detected (and revoked) instead of looking
    // like an unknown token; writes only match inside the grace window.
    outSql = outSql.replace(TOKEN_EQ_RE, (_m, n: string) =>
      verb === "select"
        ? `("neon_auth"."session"."token" = $${n} or "neon_auth"."session"."prev_token_hash" = $${n})`
        : `("neon_auth"."session"."token" = $${n} or ("neon_auth"."session"."prev_token_hash" = $${n} and "neon_auth"."session"."token_rotated_at" > pg_catalog.now() - pg_catalog.make_interval(secs => ${SESSION_TOKEN_ROTATION_GRACE_SEC})))`,
    );
  }
  if (rotation && isRefreshUpdate) {
    // Rotate in the same statement that slides the expiry: the cookie
    // Better Auth re-issues from the returning row carries the new raw
    // token (mapped back below), the database keeps only its hash.
    const freshRaw = newRawSessionToken();
    const freshStored = await hashSessionToken(freshRaw);
    rawByStored.set(freshStored, freshRaw);
    params.push(freshStored);
    const freshParam = params.length;
    outSql = outSql.replace(
      / where /i,
      `, "prev_token_hash" = "token", "token" = $${freshParam}, "token_rotated_at" = pg_catalog.now() where `,
    );
  }

  const nowMs = options.nowMs ?? Date.now();
  const mapRows = (rows: Record<string, unknown>[]) => {
    let reuseSessionId: string | null = null;
    const mapped = rows.map((row) => {
      if (!row || typeof row !== "object") return row;
      const out: Record<string, unknown> = { ...row };
      const prev = out["prev_token_hash"];
      const rotatedAt = out["token_rotated_at"];
      for (const column of STRIP_COLUMNS) delete out[column];
      const token = out["token"];
      if (typeof token !== "string") return out;
      const raw = rawByStored.get(token);
      if (raw) {
        out["token"] = raw;
        return out;
      }
      // Matched through prev_token_hash: this request presented the
      // rotated-out token.
      if (rotation && typeof prev === "string" && presentedStored.has(prev) && token !== prev) {
        const rotatedMs =
          rotatedAt instanceof Date ? rotatedAt.getTime() : Date.parse(String(rotatedAt ?? ""));
        const withinGrace =
          Number.isFinite(rotatedMs) &&
          nowMs - rotatedMs <= SESSION_TOKEN_ROTATION_GRACE_SEC * 1000;
        if (withinGrace) {
          // Keep this in-flight request on the token it presented; its own
          // refresh will rotate again and re-issue the cookie.
          out["token"] = rawByStored.get(prev) ?? prev;
        } else {
          reuseSessionId = typeof out["id"] === "string" ? out["id"] : null;
          out["token"] = prev;
        }
      }
      return out;
    });
    return { rows: reuseSessionId ? [] : mapped, reuseSessionId };
  };

  return { sql: outSql, parameters: params, mapRows };
}

/** True when session hardening (rotation + context binding) is switched on. */
export function sessionHardeningEnabled(
  env: Record<string, string | undefined> = process.env,
): boolean {
  return env["ROUT_SESSION_HARDENING"] === "1";
}
