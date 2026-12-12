-- 0306: absolute session cap (90 days) + OIDC default token TTL 15 min (M6).
--
-- Sessions slid indefinitely: expiresIn 90 days, refreshed after 24 hours,
-- so a stolen session cookie stayed usable as long as it kept being used.
-- This migration adds an immutable absolute_expires_at to neon_auth.session
-- (createdAt + 90 days, forced by trigger on insert, restored from OLD on
-- every update) and clamps expiresAt to it. The step-up freshness reset of
-- "createdAt" (refreshSessionFreshness) therefore cannot extend a session
-- past the cap; only a fresh sign-in creates a new session.
--
-- Existing sessions are backfilled from their original "createdAt" and
-- clamped immediately: a session older than 90 days ends at migration time
-- and its owner signs in again. That is the intended effect of the cap.
--
-- OIDC: new clients default to a 900 s access-token TTL (was 3600 s).
-- Existing clients keep their stored value; longer lifetimes remain an
-- explicit console opt-in (max 86400 s). ID tokens are capped at 900 s in
-- code regardless of the client setting.
--
-- Rollback: drop trigger rout_session_absolute_cap on neon_auth.session;
-- drop function public.rout_session_absolute_cap();
-- alter table neon_auth.session drop column absolute_expires_at;
-- alter table public.oauth_clients alter column access_token_ttl set default 3600;

alter table neon_auth.session
  add column if not exists absolute_expires_at timestamptz;

update neon_auth.session
   set absolute_expires_at = "createdAt" + interval '90 days'
 where absolute_expires_at is null;

update neon_auth.session
   set "expiresAt" = least("expiresAt", absolute_expires_at)
 where "expiresAt" > absolute_expires_at;

create or replace function public.rout_session_absolute_cap() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
  if tg_op = 'INSERT' then
    -- Never trust a supplied value: the cap is derived from creation time.
    new.absolute_expires_at := coalesce(new."createdAt", now()) + interval '90 days';
  else
    -- Immutable after creation (also against the step-up createdAt reset).
    new.absolute_expires_at := old.absolute_expires_at;
  end if;
  if new."expiresAt" > new.absolute_expires_at then
    new."expiresAt" := least(new."expiresAt", new.absolute_expires_at);
  end if;
  return new;
end $$;

drop trigger if exists rout_session_absolute_cap on neon_auth.session;
create trigger rout_session_absolute_cap
  before insert or update on neon_auth.session
  for each row execute function public.rout_session_absolute_cap();

alter table public.oauth_clients
  alter column access_token_ttl set default 900;
