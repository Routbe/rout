/**
 * Neon-backed data access + DNS lookups for custom-domain verification.
 *
 * DNS lookups run on the edge runtime, so we use EU DNS-over-HTTPS
 * (doh-eu.server: DNS4EU + Quad9, RFC 8484 wire) instead of node:dns
 * (which is not available there). No US resolver sees these queries.
 */
import { sql } from "@/shared/platform/neon";
import { dohQuery } from "@/shared/platform/doh-eu.server";
import { DOMAIN_CNAME_TARGET } from "./domain-targets";

type Row = Record<string, unknown>;

export type DnsAnswer = { records: string[]; dnssec: boolean; status: number };

/**
 * DNS-over-HTTPS lookup with DNSSEC: `dnssec` is the resolver's AD (authenticated data) bit, set only
 * when the whole chain from the root validated. Every domain verification requires it (owner
 * decision 2026-11-17), so a spoofed or unsigned answer can never prove ownership.
 */
export async function queryWithDnssec(name: string, type: "TXT" | "CNAME" | "A" | "AAAA"): Promise<DnsAnswer> {
  const body = await dohQuery(name, type);
  return {
    records: body.records.map((a) => a.data.trim()),
    dnssec: body.ad && body.status === 0,
    status: body.status,
  };
}

export async function query(name: string, type: "TXT" | "CNAME" | "A" | "AAAA"): Promise<string[]> {
  return (await queryWithDnssec(name, type)).records;
}

export interface DnsCheck {
  /** Ownership record present AND DNSSEC-validated. */
  txtFound: boolean;
  /** The record is there but the zone is not DNSSEC-signed (or did not validate). */
  dnssecMissing: boolean;
  cnameFound: boolean;
  txtRecords: string[];
  targetRecords: string[];
}

/**
 * A domain counts as verified when the ownership TXT record is present AND the
 * host points at our edge (CNAME or A record).
 */
export async function checkDomainDns(
  domain: string,
  token: string,
  cnameTarget: string,
  opts: { strict?: boolean } = {},
): Promise<DnsCheck> {
  // Strict mode (cron re-verification, M5): a resolver failure throws, so
  // the caller can skip the row instead of mistaking an outage for a
  // missing record. NXDOMAIN (Status 3) is an authoritative "gone" and
  // counts as a failed check; SERVFAIL etc. throw.
  const guard = async <T extends DnsAnswer>(p: Promise<T>): Promise<T> => {
    const answer = await p;
    if (opts.strict && answer.status !== 0 && answer.status !== 3) {
      throw new Error(`DNS resolver status ${answer.status}`);
    }
    return answer;
  };
  const soft = <T,>(fallback: T) => (err: unknown): T => {
    if (opts.strict) throw err;
    return fallback;
  };
  // Apex domains cannot hold a CNAME; providers flatten ALIAS/ANAME to
  // A/AAAA. No edge address is hardcoded: the edge target's own current
  // A/AAAA set (DNSSEC-validated) is the allowlist, so edge addresses can
  // rotate behind edge.rout.be without customer action. An unsigned or
  // empty edge answer proves nothing (fail closed).
  const [txtAnswer, cnameAnswer, aAnswer, aaaaAnswer, edgeA, edgeAaaa] = await Promise.all([
    guard(queryWithDnssec(`_rout.${domain}`, "TXT")).catch(soft({ records: [] as string[], dnssec: false, status: 0 })),
    guard(queryWithDnssec(domain, "CNAME")).catch(soft({ records: [] as string[], dnssec: false, status: 0 })),
    guard(queryWithDnssec(domain, "A")).catch(soft({ records: [] as string[], dnssec: false, status: 0 })),
    guard(queryWithDnssec(domain, "AAAA")).catch(soft({ records: [] as string[], dnssec: false, status: 0 })),
    guard(queryWithDnssec(cnameTarget, "A")).catch(soft({ records: [] as string[], dnssec: false, status: 0 })),
    guard(queryWithDnssec(cnameTarget, "AAAA")).catch(soft({ records: [] as string[], dnssec: false, status: 0 })),
  ]);
  const cname = cnameAnswer.records;
  const a = [...aAnswer.records, ...aaaaAnswer.records];
  const edgeAddrs = new Set([
    ...(edgeA.dnssec ? edgeA.records : []),
    ...(edgeAaaa.dnssec ? edgeAaaa.records : []),
  ].map((v) => v.toLowerCase()));

  const txt = txtAnswer.records;
  const txtMatch = txt.some((v) => v === token || v === `rout-verify=${token}`);
  const normalize = (v: string) => v.replace(/\.$/, "").toLowerCase();
  const targetRecords = [...cname, ...a];

  return {
    txtFound: txtMatch && txtAnswer.dnssec,
    dnssecMissing: txtMatch && !txtAnswer.dnssec,
    cnameFound:
      cname.some((v) => normalize(v) === normalize(cnameTarget)) ||
      (a.length > 0 && a.every((v) => edgeAddrs.has(v.toLowerCase()))),
    txtRecords: txt,
    targetRecords,
  };
}

export async function insertCustomDomain(userId: string, domain: string) {
  const token = `rout-verify-${crypto.randomUUID().replace(/-/g, "").slice(0, 24)}`;
  try {
    const rows = (await sql`
      insert into public.custom_domains (user_id, domain, verification_token)
      values (${userId}, ${domain}, ${token})
      returning *
    `) as Row[];
    return rows[0];
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (/duplicate key|unique/i.test(message)) {
      throw new Error("That domain is already connected.");
    }
    throw new Error(message);
  }
}

export async function getOwnedDomain(id: string, userId: string): Promise<Row | null> {
  const rows = (await sql`
    select * from public.custom_domains where id = ${id} and user_id = ${userId} limit 1
  `) as Row[];
  return rows[0] ?? null;
}

export async function updateDomainStatus(id: string, status: string, verified: boolean) {
  const verifiedAt = verified ? new Date().toISOString() : null;
  await sql`
    update public.custom_domains
       set status = ${status},
           last_checked_at = now(),
           verified_at = ${verifiedAt},
           updated_at = now()
     where id = ${id}
  `;
}

export async function setDefaultDomainFor(userId: string, id: string) {
  await sql`update public.custom_domains set is_default = false where user_id = ${userId}`;
  await sql`
    update public.custom_domains
       set is_default = true, updated_at = now()
     where id = ${id} and user_id = ${userId}
  `;
}

export async function setDomainShortLinksFor(userId: string, id: string, enabled: boolean) {
  await sql`
    update public.custom_domains
       set short_links_enabled = ${enabled}, updated_at = now()
     where id = ${id} and user_id = ${userId}
  `;
}

export async function deleteDomainFor(userId: string, id: string) {
  await sql`delete from public.custom_domains where id = ${id} and user_id = ${userId}`;
}

export async function listDomainsFor(userId: string) {
  return (await sql`
    select * from public.custom_domains
     where user_id = ${userId}
     order by created_at desc
  `) as Row[];
}

/**
 * Reverse lookup for CNAME hosting: which handle should a request host render?
 *
 * Only verified domains resolve, so an unverified (or removed) domain can
 * never hijack a profile. Returns null for our own hosts and unknown domains.
 */
export async function findHandleForHost(host: string): Promise<string | null> {
  const clean = host.trim().toLowerCase().replace(/:\d+$/, "").replace(/\.$/, "");
  if (!clean || /(^|\.)(rout\.be|rout\.app|localhost)$/.test(clean)) return null;

  const rows = (await sql`
    select p.username
      from public.custom_domains d
      join public.profiles p on p.id = d.user_id
     where d.domain = ${clean}
       and d.status = 'verified'
       and coalesce(p.is_banned, false) = false
       and coalesce(p.is_suspended, false) = false
       and coalesce(p.status, 'active') not in ('frozen', 'banned', 'suspended')
       and coalesce((p.display_prefs->>'publicProfile')::boolean, true)
     limit 1
  `) as Row[];

  const username = rows[0]?.["username"];
  return typeof username === "string" && username ? username : null;
}

/**
 * Zet een geverifieerde domeinnaam als roothandle van dit profiel. De claim is
 * meteen actief zodat `rout.be/<domein>` het profiel toont.
 */
export async function setSubdomainAliasFor(userId: string, handle: string) {
  await sql`
    update public.profiles
       set subdomain_alias = ${handle},
           root_subdomain_status = 'active',
           updated_at = now()
     where id = ${userId}
  `;
}

/** Root redirect config of a verified custom domain + the owner's public handle (db/0128). */
export async function rootRedirectForHost(host: string) {
  const clean = host.trim().toLowerCase().replace(/:\d+$/, "").replace(/\.$/, "");
  const rows = (await sql`
    select d.root_redirect_type::text as type, d.root_redirect_url as url,
           case when coalesce(p.is_banned, false) = false and coalesce(p.is_suspended, false) = false
                 and coalesce(p.status, 'active') not in ('frozen', 'banned', 'suspended')
                 and coalesce((p.display_prefs->>'publicProfile')::boolean, true)
                then p.username end as handle
      from public.custom_domains d
      left join public.profiles p on p.id = d.user_id
     where d.domain = ${clean} and d.status = 'verified'
     limit 1`) as Row[];
  const r = rows[0];
  if (!r) return null;
  return { type: String(r["type"]), url: (r["url"] as string | null) ?? null, handle: (r["handle"] as string | null) ?? null };
}

export async function setRootRedirectFor(userId: string, id: string, type: string, url: string | null) {
  await sql`update public.custom_domains set root_redirect_type = ${type}::public.root_redirect_kind,
    root_redirect_url = ${url}, updated_at = now() where id = ${id} and user_id = ${userId}`;
}

/**
 * Cron re-verification of verified custom domains (M5), oldest-checked
 * first. Fail-closed: a domain that no longer proves ownership moves to
 * `grace` at once (nothing resolves or gets a certificate for `grace`),
 * recovers automatically if the records return within 7 days, and falls
 * back to `pending` after that. Resolver outages skip the row untouched
 * (last_checked_at stays old, so it is retried first next run) — an outage
 * never counts as proof, and never as failure either.
 */
export async function reverifyCustomDomains(limit = 50) {
  const { nextCustomDomainStatus } = await import("./custom-domain-reverify");
  const rows = (await sql`
    select id, domain, verification_token, status, failing_since
      from public.custom_domains
     where status in ('verified', 'grace')
     order by last_checked_at nulls first
     limit ${limit}`) as Row[];
  let deactivated = 0;
  let grace = 0;
  let skipped = 0;
  for (const r of rows) {
    let check: DnsCheck;
    try {
      check = await checkDomainDns(
        String(r["domain"]),
        String(r["verification_token"]),
        DOMAIN_CNAME_TARGET,
        { strict: true },
      );
    } catch {
      skipped++;
      continue;
    }
    const ok = check.txtFound && check.cnameFound;
    const since = r["failing_since"] ? new Date(String(r["failing_since"])).getTime() : null;
    const next = nextCustomDomainStatus(
      r["status"] as "verified" | "grace",
      ok ? "ok" : "failed",
      since,
      Date.now(),
    );
    if (next.status === "pending") deactivated++;
    if (next.status === "grace") grace++;
    const deactivatedNow = next.status === "pending";
    await sql`
      update public.custom_domains
         set status = ${next.status},
             failing_since = ${next.failingSince ? new Date(next.failingSince).toISOString() : null},
             verified_at = case when ${deactivatedNow} then null else verified_at end,
             is_default = case when ${deactivatedNow} then false else is_default end,
             last_checked_at = now(),
             updated_at = now()
       where id = ${String(r["id"])}`;
  }
  return { checked: rows.length - skipped, grace, deactivated, skipped };
}
