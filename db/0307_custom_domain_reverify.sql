-- 0307: periodic custom-domain re-verification (M5).
--
-- Verified custom domains were never re-checked: an expired/transferred
-- domain kept resolving to the old profile (and kept passing TLS-allow)
-- as long as the new owner pointed DNS at the edge. The check-dns cron now
-- re-verifies verified/grace domains; this column tracks since when a
-- domain has been failing. Status 'grace' is new: it does not resolve
-- (every resolver requires status = 'verified'), but the row recovers to
-- 'verified' automatically if the records return within 7 days, after
-- which it falls back to 'pending'.
--
-- Rollback: alter table public.custom_domains drop column failing_since;
-- (rows in 'grace' should first be set back to 'verified' or 'pending'.)

alter table public.custom_domains
  add column if not exists failing_since timestamptz;

create index if not exists custom_domains_reverify_idx
  on public.custom_domains (last_checked_at nulls first)
  where status in ('verified', 'grace');
