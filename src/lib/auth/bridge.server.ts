import type { SessionUser } from "@/lib/auth/session.server";
import { sql, withDbContext } from "@/shared/platform/neon";
import { cleanContextId } from "@/shared/platform/db-context";
import { ownsAuthIdentity, IDENTITY_EMAIL_CONFLICT } from "@/lib/identity/link-rules";

/**
 * Better Auth (self-hosted, System A) → `public.users` bridge.
 *
 * Better Auth owns credentials and the session cookie (tables in the
 * `neon_auth` schema of our own Postgres). Every identity is mapped onto the
 * existing `public.users` row so all foreign keys keep resolving. The
 * metadata key `neon_auth_id` is kept for backwards compatibility: it holds
 * the Better Auth user id.
 */

export type RoutIdentity = {
  id: string;
  email: string;
  name: string | null;
  image: string | null;
  emailVerified: boolean;
  /** The sign-in session behind this request (S1 binding anchor input). */
  session?: {
    id: string;
    createdAtMs: number;
    ipAddress: string | null;
    userAgent: string | null;
  } | null;
};

/** Reads the Better Auth session for the in-flight request; null when signed out. */
export async function getAuthIdentity(): Promise<RoutIdentity | null> {
  try {
    const { currentRequest } = await import("@/lib/request-context");
    const request = currentRequest();
    if (!request) return null;
    const { createRoutAuth } = await import("@/lib/better-auth.server");
    const result = await createRoutAuth(request).api.getSession({ headers: request.headers });
    const user = result?.user as Record<string, unknown> | undefined;
    const id = typeof user?.["id"] === "string" ? (user["id"] as string) : null;
    const email = typeof user?.["email"] === "string" ? (user["email"] as string) : null;
    if (!id || !email) return null;
    const session = result?.session as Record<string, unknown> | undefined;
    const createdAtMs = session?.["createdAt"]
      ? new Date(session["createdAt"] as string).getTime()
      : NaN;
    return {
      id,
      email,
      name: (user?.["name"] as string | null) ?? null,
      image: (user?.["image"] as string | null) ?? null,
      emailVerified: Boolean(user?.["emailVerified"]),
      session:
        typeof session?.["id"] === "string" && Number.isFinite(createdAtMs)
          ? {
              id: session["id"] as string,
              createdAtMs,
              ipAddress: (session["ipAddress"] as string | null) || null,
              userAgent: (session["userAgent"] as string | null) || null,
            }
          : null,
    };
  } catch {
    return null;
  }
}

type Row = Record<string, unknown>;

/**
 * Bridges a Better Auth identity onto `public.users`.
 *
 * Existing members keep their original row (matched on the normalised e-mail),
 * so no foreign key ever changes. First-time members get a row created here.
 */
export async function bridgeIdentity(identity: RoutIdentity): Promise<SessionUser | null> {
  const authId = cleanContextId(identity.id);
  if (!authId) return null;
  const email = identity.email.trim().toLowerCase();
  // public.users is row-scoped (id = rout_current_user_id()). Find an existing
  // member through the reviewed rout_resolve_account capability, then act as
  // that row only; ownership is still checked below before anything changes.
  const resolved = (await withDbContext(
    { userId: authId, workspaceId: null },
    () => sql`select user_id from public.rout_resolve_account(${email})`,
  )) as Row[];
  const memberId = cleanContextId(resolved[0]?.["user_id"]) ?? authId;
  return withDbContext({ userId: memberId, workspaceId: null }, () =>
    bridgeAs(identity, authId, memberId, email),
  );
}

async function bridgeAs(
  identity: RoutIdentity,
  authId: string,
  memberId: string,
  email: string,
): Promise<SessionUser | null> {
  const { toSessionUser } = await import("@/lib/auth/session.server");
  const existing = (await sql`
    select id, email, email_confirmed_at, user_metadata, app_metadata, created_at,
           last_sign_in_at, is_disabled,
           (last_sign_in_at is null
             or last_sign_in_at <= now() - interval '1 hour') as sign_in_stale
      from public.users
     where id = ${memberId}
     limit 1
  `) as Row[];

  let row = existing[0] ?? null;

  if (row) {
    if (row["is_disabled"]) return null;
    const meta = (row["user_metadata"] as Record<string, unknown> | null) ?? {};
    // Email is metadata, never authority, even when a provider verified it.
    if (!ownsAuthIdentity(row["id"], meta["neon_auth_id"], identity.id)) {
      throw new Error(IDENTITY_EMAIL_CONFLICT);
    }
    if (meta["neon_auth_id"] !== identity.id) {
      await sql`
        update public.users
           set user_metadata = coalesce(user_metadata, '{}'::jsonb)
                             || ${JSON.stringify({ neon_auth_id: identity.id })}::jsonb,
               email_confirmed_at = coalesce(email_confirmed_at,
                                             ${identity.emailVerified ? new Date().toISOString() : null}),
               last_sign_in_at = now(),
               auth_user_id = coalesce(auth_user_id, ${identity.id}::uuid)
         where id = ${row["id"] as string}
      `;
    } else if (row["sign_in_stale"] === true) {
      // At most one write per hour per member, judged on the database clock, so
      // every server instance agrees; the WHERE stops concurrent requests writing twice.
      await sql`
        update public.users set last_sign_in_at = now()
         where id = ${row["id"] as string}
           and (last_sign_in_at is null or last_sign_in_at <= now() - interval '1 hour')
      `;
    }
    delete row["sign_in_stale"];
  } else {
    // A first-time member row is created only for an identity that already owns a
    // passkey (passkey sign-up) or an OPAQUE password record (password sign-up, db/0270).
    const passkeys = (await sql`
      select 1 from neon_auth.passkey where "userId"::text = ${authId} limit 1
    `) as Row[];
    if (!passkeys.length && !(await hasOpaquePassword(authId))) {
      console.warn(
        "[auth] refused member creation for an identity without a passkey or OPAQUE password",
      );
      return null;
    }
    const metadata = {
      neon_auth_id: identity.id,
      full_name: identity.name,
      avatar_url: identity.image,
    };
    const inserted = (await sql`
      insert into public.users (id, email, user_metadata, email_confirmed_at,
                                last_sign_in_at, auth_user_id)
      values (${authId}, ${identity.email}, ${JSON.stringify(metadata)}::jsonb,
              ${identity.emailVerified ? new Date().toISOString() : null}, now(), ${authId}::uuid)
      on conflict (email_normalized) do nothing
      returning id, email, email_confirmed_at, user_metadata, app_metadata, created_at,
                last_sign_in_at
    `) as Row[];
    row = inserted[0] ?? null;
    if (!row) throw new Error(IDENTITY_EMAIL_CONFLICT);
    if (row && identity.emailVerified) {
      const { ensureOwnerAdmin } = await import("@/lib/auth/owner-admin.server");
      await ensureOwnerAdmin(row["id"] as string, email);
    }
  }

  if (!row) return null;
  return toSessionUser(row);
}

async function hasOpaquePassword(authId: string): Promise<boolean> {
  try {
    const { vaultPort } = await import("@/lib/vault/vault-port.server");
    const port = vaultPort();
    return (await port.pakeAvailable()) && (await port.pakeRegistered(authId));
  } catch {
    return false;
  }
}

/** Full resolve: Better Auth session → the matching `public.users` record. */
export async function getBridgedUser(): Promise<SessionUser | null> {
  const identity = await getAuthIdentity();
  if (!identity) return null;
  // S1: a session past its absolute cap is over, whatever the sliding
  // expiry says (the database trigger clamps too; this also covers the
  // window before db/0331 tightens the trigger to 30 days).
  const { sessionPastAbsoluteCap } = await import("./session-policy");
  if (!identity.session || sessionPastAbsoluteCap(identity.session.createdAtMs, Date.now()))
    return null;
  const user = await bridgeIdentity(identity);
  if (!user) return null;
  // S1 context binding (flag-gated until db/0331 is live, fail closed when
  // on): hard drift without a fresh step-up proof refuses the session.
  try {
    const { currentRequest } = await import("@/lib/request-context");
    const request = currentRequest();
    if (!request) return null;
    const { enforceSessionBinding } = await import("./session-binding.server");
    const allowed = await enforceSessionBinding(identity.session, user.id, request);
    if (!allowed) return null;
  } catch (err) {
    const { sessionHardeningEnabled } = await import("./session-token-adapter");
    if (sessionHardeningEnabled()) {
      console.error(
        "[session] binding check failed closed",
        err instanceof Error ? err.name : "error",
      );
      return null;
    }
  }
  return user;
}
