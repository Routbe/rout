-- 0328: per-client FAPI 2.0 enforcement profile (gaps G1-G5).
--
-- oauth_clients.security_profile: 'standard' (every existing client,
-- behaviour unchanged) or 'fapi2'. The profile is operator-assigned
-- only: no console/CIMD/DCR path writes this column, and the trigger
-- below refuses profile changes from the app roles, so a FAPI client
-- cannot downgrade itself to the plain authorize path. Enabling a
-- client is one operator UPDATE after it is registered with
-- private_key_jwt + inline JWKS, require_pkce and no secret:
--
--   update public.oauth_clients set security_profile = 'fapi2'
--    where client_id = '<client_id>';
--
-- The CHECK constraint makes an inconsistent FAPI row unrepresentable:
-- private_key_jwt only, registered keys present, PKCE required, no
-- client secret to fall back to. A CIMD refresh that tries to drop
-- the keys or switch the auth method on a fapi2 row therefore fails
-- closed instead of silently weakening the client.
--
-- Enforcement itself is in app code (src/lib/oauth/fapi-profile.ts):
-- signed JAR inside client-authenticated PAR only, PKCE S256,
-- private_key_jwt with aud = issuer, DPoP-bound tokens only, no
-- device/client_credentials grants. This migration only adds the
-- profile column and its invariants; it creates no table and no
-- SECURITY DEFINER function, so there are no new grants to state
-- under the db/0309 deny-by-default regime. The trigger function is
-- SECURITY INVOKER with a pinned search_path and EXECUTE revoked
-- from PUBLIC and the app roles (trigger firing needs no grant).
--
-- Voorbereid, NIET toegepast: toepassen op Neon alleen na expliciete
-- akkoord van de eigenaar, met de exacte SQL vooraf getoond. Code
-- deployed before this migration reads a missing column as
-- 'standard', so the expand order is safe either way.

alter table public.oauth_clients
  add column if not exists security_profile text not null default 'standard';

do $$
begin
  if not exists (
    select 1 from pg_catalog.pg_constraint
     where conname = 'oauth_clients_security_profile_check'
       and conrelid = 'public.oauth_clients'::regclass
  ) then
    alter table public.oauth_clients
      add constraint oauth_clients_security_profile_check
      check (security_profile in ('standard', 'fapi2'));
  end if;
  if not exists (
    select 1 from pg_catalog.pg_constraint
     where conname = 'oauth_clients_fapi2_registration_check'
       and conrelid = 'public.oauth_clients'::regclass
  ) then
    alter table public.oauth_clients
      add constraint oauth_clients_fapi2_registration_check
      check (
        security_profile <> 'fapi2'
        or (
          token_endpoint_auth_method = 'private_key_jwt'
          and jwks is not null
          and pg_catalog.jsonb_typeof(jwks -> 'keys') = 'array'
          and pg_catalog.jsonb_array_length(jwks -> 'keys') between 1 and 5
          and require_pkce
          and secret_hash is null
        )
      );
  end if;
end $$;

-- Anti-downgrade: the runtime roles may read the profile (through the
-- existing client-row paths) but never change it. Only the migration
-- owner / operator session can assign or clear 'fapi2'. INSERT is
-- covered too: a console or dynamic registration always starts as
-- 'standard', whatever the app layer was tricked into sending.
create or replace function public.rout_oauth_client_profile_guard()
returns trigger
language plpgsql
security invoker
set search_path to 'pg_catalog', 'pg_temp'
as $function$
begin
  if current_user in ('rout_app', 'rout_auth', 'rout_system') then
    if tg_op = 'INSERT' and new.security_profile <> 'standard' then
      raise exception 'security_profile is operator-assigned only'
        using errcode = '42501';
    end if;
    if tg_op = 'UPDATE' and new.security_profile is distinct from old.security_profile then
      raise exception 'security_profile is operator-assigned only'
        using errcode = '42501';
    end if;
  end if;
  return new;
end $function$;
revoke all on function public.rout_oauth_client_profile_guard() from public, rout_app;

drop trigger if exists oauth_clients_security_profile_guard on public.oauth_clients;
create trigger oauth_clients_security_profile_guard
  before insert or update of security_profile on public.oauth_clients
  for each row execute function public.rout_oauth_client_profile_guard();
