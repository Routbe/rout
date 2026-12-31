/**
 * Server-only logic for multi-domain e-mail aliases (`handle@rout.be`,
 * `handle@dlp.li`).
 *
 * The rows in `public.email_aliases` are the source of truth. There is no
 * third-party routing provider left to sync to: until the own 6A sidecar
 * grows a multi-domain contract, a saved alias is stored honestly as
 * `pending` instead of claiming `active` at a provider that no longer
 * receives the domain's mail. Reserved system names fail closed.
 */
import { sql } from "@/shared/platform/neon";
import { APP_DOMAINS, aliasAddress, cleanHandle, type AppDomain } from "@/shared/lib/app-domains";
import { isReservedSlug } from "@/shared/lib/reserved-slugs";

type Row = Record<string, unknown>;

export type AliasRow = {
  domain: AppDomain;
  address: string;
  forward_to: string;
  status: string;
  sync_error: string | null;
};

export type AliasState = {
  handle: string | null;
  eligible: boolean;
  forwardTo: string | null;
  forwardVerified: boolean;
  domains: AppDomain[];
  aliases: AliasRow[];
};

/**
 * No provider sync exists for member alias domains yet (see header): the
 * row is `pending`, never fake-`active`, and no network call is made.
 */
async function syncAlias(
  handle: string,
): Promise<{ status: "active" | "pending" | "failed"; error: string | null }> {
  if (isReservedSlug(handle)) return { status: "failed", error: "reserved_alias" };
  return { status: "pending", error: null };
}

async function readProfile(userId: string) {
  const rows = (await sql`
    select username, verified, is_early_believer, is_paid, forwarding_email_verified
      from public.profiles
     where id = ${userId}
     limit 1
  `) as Row[];
  const { readMyPrivateProfile } = await import("@/lib/profile-private.server");
  const profile = rows[0] ? { ...rows[0], forwarding_email: (await readMyPrivateProfile(userId))?.forwarding_email ?? null } : undefined;
  const eligible = Boolean(
    profile?.["verified"] || profile?.["is_early_believer"] || profile?.["is_paid"],
  );
  return {
    handle: (profile?.["username"] as string | null) ?? null,
    eligible,
    forwardTo: (profile?.["forwarding_email"] as string | null) ?? null,
    forwardVerified: Boolean(profile?.["forwarding_email_verified"]),
  };
}

export async function readAliasState(userId: string): Promise<AliasState> {
  const profile = await readProfile(userId);
  const data = (await sql`
    select domain, forward_to, status, sync_error
      from public.email_aliases
     where user_id = ${userId}
  `) as Row[];

  const rows = data as unknown as {
    domain: AppDomain;
    forward_to: string;
    status: string;
    sync_error: string | null;
  }[];

  const aliases: AliasRow[] = rows.map((row) => ({
    domain: row.domain,
    address: aliasAddress(profile.handle ?? "handle", row.domain),
    forward_to: row.forward_to,
    status: row.status,
    sync_error: row.sync_error,
  }));

  return { ...profile, domains: aliases.map((a) => a.domain), aliases };
}

export type SaveResult =
  | { ok: true; state: AliasState }
  | {
      ok: false;
      reason: "no_handle" | "not_entitled" | "no_forward" | "unconfirmed_forward" | "failed";
      detail?: string;
    };

/**
 * Reconciles the member's alias selection: creates rows for newly picked
 * domains, drops the ones they unchecked, and repoints every remaining alias
 * at the confirmed forwarding inbox.
 */
export async function saveAliasDomains(userId: string, selected: AppDomain[]): Promise<SaveResult> {
  const profile = await readProfile(userId);
  if (!profile.handle) return { ok: false, reason: "no_handle" };
  if (!profile.eligible) return { ok: false, reason: "not_entitled" };

  const handle = cleanHandle(profile.handle);
  const wanted = APP_DOMAINS.filter((d) => selected.includes(d));

  if (wanted.length > 0) {
    if (!profile.forwardTo) return { ok: false, reason: "no_forward" };
    if (!profile.forwardVerified) return { ok: false, reason: "unconfirmed_forward" };
  }

  const dropped = APP_DOMAINS.filter((d) => !wanted.includes(d));
  if (dropped.length > 0) {
    try {
      await sql`
        delete from public.email_aliases
         where user_id = ${userId} and domain = any(${dropped as unknown as string[]})
      `;
    } catch (error) {
      return {
        ok: false,
        reason: "failed",
        detail: error instanceof Error ? error.message : String(error),
      };
    }
  }

  for (const domain of wanted) {
    const sync = await syncAlias(handle);
    try {
      await sql`
        insert into public.email_aliases (user_id, handle, domain, forward_to, status, sync_error, updated_at)
        values (${userId}, ${handle}, ${domain}, ${profile.forwardTo}, ${sync.status}, ${sync.error}, now())
        on conflict (user_id, domain) do update set
          handle = excluded.handle,
          forward_to = excluded.forward_to,
          status = excluded.status,
          sync_error = excluded.sync_error,
          updated_at = now()
      `;
    } catch (error) {
      return {
        ok: false,
        reason: "failed",
        detail: error instanceof Error ? error.message : String(error),
      };
    }
  }

  return { ok: true, state: await readAliasState(userId) };
}
