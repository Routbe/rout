-- 0310: reserve mail reporting names in handle_registry.
--
-- Follow-up on 0305 (security audit H3): the mail authentication reporting
-- names were still claimable. A claimed handle automatically becomes
-- handle@rout.be / handle@dlp.li, so `dmarc` (DMARC aggregate/forensic
-- report mailbox), `tlsrpt` and `tls-rpt` (SMTP TLS Reporting mailbox,
-- with and without hyphen), `mta-sts` (MTA-STS policy host/mailbox) and
-- `bimi` (BIMI brand-indicator mailbox/host) must never be claimable by a
-- member, or alias provisioning could collide with the system reporting
-- addresses. Together with the names 0305 already seeded (auth, system,
-- bounce, bounces, smtp, mx, mail) this covers the full mail-system set.
-- Hyphenated names are safe here: the handle_registry shape check exempts
-- the system_reserved namespace (db/0298), and `tls-rpt` also matches the
-- shape regex itself, like the already-seeded `mta-sts`/`mailer-daemon`.
-- This seeds the five names from src/lib/reserved-slugs.ts
-- (MAIL_SYSTEM_SLUGS) as system_reserved, idempotently.
-- Forward-only; no existing row is changed or removed. If a member already
-- holds one of these handles, the reserved row coexists (unique per
-- namespace) and new claims are refused by the code-side reserved list;
-- resolving such a legacy claim is a manual operator decision.
--
-- Numbering: 0306-0309 are taken by the session-cap, custom-domain,
-- audit-chain and db-roles migrations merged before this one, and
-- migration prefixes from 0111 on must be unique
-- (scripts/migration-plan.ts), so this migration takes 0310.

insert into public.handle_registry (namespace, handle_normalized, status, user_id, profile_id)
select 'system_reserved', h, 'RESERVED_HOLD', null, pg_catalog.gen_random_uuid()
  from pg_catalog.unnest(array[
    'dmarc',
    'tlsrpt',
    'tls-rpt',
    'mta-sts',
    'bimi'
  ]::text[]) as h
on conflict do nothing;
