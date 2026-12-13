-- 0320 — 6B fase 3 (start): Device Flow (RFC 8628), DPoP-binding
-- (RFC 9449, cnf.jkt) op OAuth-agenttokens, private_key_jwt-clientauth
-- (RFC 7523). Gestapeld op 0319 (PR #49); nummering na 0319, hernummer
-- bij merge als de stack-volgorde wijzigt (schema-level + snapshot mee).
--
-- Wat hier landt (additief, EXPAND):
-- 1. oauth_clients.token_endpoint_auth_method + jwks: dynamische clients
--    (CIMD/DCR) mogen private_key_jwt kiezen met inline publieke sleutels
--    (ES256/Ed25519, geen private leden); console-clients houden hun
--    secret. jwks_uri wordt bewust nog niet opgehaald (SSRF-oppervlak).
-- 2. rout_oauth_client_register_dynamic_v2: als 0319, plus auth-methode,
--    jwks en een gelockte pairwise sector (CIMD: metadata-host; DCR:
--    client_id) — 0319 liet sector_id leeg, waardoor subjectFor elke
--    dynamische tokenwissel weigerde. Bestaande dynamische rijen worden
--    hieronder op dezelfde manier gebackfilld.
-- 3. oauth_device_authorizations + definers: device_code en user_code
--    alleen als SHA-256-hash, 10 minuten geldig, poll-interval met
--    slow_down-verhoging in de database, eenmalige consumptie atomair.
--    Aanmaken/pollen = systeem-context (token-endpoint, geen sessie);
--    bekijken/beslissen = alleen met member-context, en de beslisser is
--    per constructie de ingelogde member (anti-phishing: geen
--    caller-supplied user_id).
-- 4. oauth_refresh_tokens.dpop_jkt + rotate_oauth_refresh_v3: een
--    DPoP-gebonden grant blijft gebonden over refresh heen.
-- 5. oauth_client_assertion_jti + claim-definer: private_key_jwt-
--    assertions zijn eenmalig (jti per client, database-klok).
-- Rollback: kolommen/tabellen/functies droppen; uitstaande device-codes
-- vervallen dan, tokens met cnf.jkt blijven verifieerbaar zolang de
-- resource-server de claim kent.

alter table public.oauth_clients
  add column if not exists token_endpoint_auth_method text not null default 'none'
    check (token_endpoint_auth_method in
      ('none', 'client_secret_post', 'client_secret_basic', 'private_key_jwt'));
alter table public.oauth_clients
  add column if not exists jwks jsonb
    check (jwks is null or pg_catalog.octet_length(jwks::text) <= 16384);
update public.oauth_clients
   set token_endpoint_auth_method = 'client_secret_post'
 where secret_hash is not null and token_endpoint_auth_method = 'none';
-- Pairwise sector backfill for dynamic clients registered under 0319.
update public.oauth_clients
   set sector_id = case
     when registration_kind = 'cimd'
       then pg_catalog.split_part(pg_catalog.split_part(client_metadata_url, '://', 2), '/', 1)
     else client_id end
 where registration_kind in ('cimd', 'dcr') and sector_id is null;

alter table public.oauth_refresh_tokens
  add column if not exists dpop_jkt text
    check (dpop_jkt is null or pg_catalog.char_length(dpop_jkt) between 20 and 100);

-- ------------------------------------------------- dynamische registratie v2
create or replace function public.rout_oauth_client_register_dynamic_v2(
  p_kind text, p_client_id text, p_name text, p_logo_url text,
  p_homepage_url text, p_redirect_uris text[], p_scopes text[],
  p_metadata_url text, p_auth_method text, p_jwks jsonb)
returns boolean
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare
  v_scopes text[];
  v_uri text;
  v_sector text;
  v_key jsonb;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_oauth_client_register_dynamic_v2: system or admin only' using errcode = '42501';
  end if;
  if p_kind not in ('cimd', 'dcr') then return false; end if;
  if p_client_id is null or pg_catalog.length(p_client_id) not between 8 and 500 then return false; end if;
  if p_kind = 'cimd' and (p_metadata_url is distinct from p_client_id
      or p_client_id not like 'https://%') then return false; end if;
  if p_name is null or pg_catalog.length(pg_catalog.btrim(p_name)) not between 1 and 80 then return false; end if;
  if p_redirect_uris is null or pg_catalog.cardinality(p_redirect_uris) not between 1 and 10 then return false; end if;
  foreach v_uri in array p_redirect_uris loop
    if v_uri !~ '^https://[^[:space:]#]+$'
       and v_uri !~ '^http://(localhost|127\.0\.0\.1|\[::1\])(:[0-9]{1,5})?(/[^[:space:]#]*)?$' then
      return false;
    end if;
  end loop;
  select pg_catalog.array_agg(distinct s) into v_scopes
    from pg_catalog.unnest(coalesce(p_scopes, '{}')) as s
   where s in ('openid', 'offline_access', 'workspace:draft', 'workspace:create', 'profile:draft',
               'assets:write', 'identity:read_public');
  if v_scopes is null or pg_catalog.cardinality(v_scopes) <> pg_catalog.cardinality(coalesce(p_scopes, '{}')) then
    return false;
  end if;
  if not ('openid' = any (v_scopes)) then v_scopes := pg_catalog.array_prepend('openid', v_scopes); end if;
  -- Client auth: public (none, PKCE) or private_key_jwt with inline public
  -- keys only. The database repeats the app-side shape checks so an app
  -- bug cannot register a private key or an unknown method.
  if coalesce(p_auth_method, 'none') not in ('none', 'private_key_jwt') then return false; end if;
  if coalesce(p_auth_method, 'none') = 'private_key_jwt' then
    if p_jwks is null or pg_catalog.jsonb_typeof(p_jwks -> 'keys') <> 'array'
       or pg_catalog.jsonb_array_length(p_jwks -> 'keys') not between 1 and 5
       or pg_catalog.octet_length(p_jwks::text) > 16384 then
      return false;
    end if;
    for v_key in select pg_catalog.jsonb_array_elements(p_jwks -> 'keys') loop
      if v_key ? 'd' then return false; end if;
      if not ((v_key ->> 'kty' = 'EC' and v_key ->> 'crv' = 'P-256'
               and pg_catalog.length(coalesce(v_key ->> 'x', '')) = 43
               and pg_catalog.length(coalesce(v_key ->> 'y', '')) = 43)
           or (v_key ->> 'kty' = 'OKP' and v_key ->> 'crv' = 'Ed25519'
               and pg_catalog.length(coalesce(v_key ->> 'x', '')) = 43)) then
        return false;
      end if;
    end loop;
  elsif p_jwks is not null then
    return false;
  end if;
  v_sector := case when p_kind = 'cimd'
    then pg_catalog.split_part(pg_catalog.split_part(p_metadata_url, '://', 2), '/', 1)
    else p_client_id end;
  insert into public.oauth_clients
    (owner_user_id, workspace_id, client_id, secret_hash, name, logo_url,
     homepage_url, redirect_uris, scopes, status, publishing_status,
     require_pkce, subject_type, registration_kind, client_metadata_url,
     token_endpoint_auth_method, jwks, sector_id)
  values (null, null, p_client_id, null, pg_catalog.btrim(p_name), p_logo_url,
          p_homepage_url, p_redirect_uris, v_scopes, 'active', 'production',
          true, 'pairwise', p_kind, p_metadata_url,
          coalesce(p_auth_method, 'none'), p_jwks, v_sector)
  on conflict (client_id) do update
    set name = excluded.name, logo_url = excluded.logo_url,
        homepage_url = excluded.homepage_url,
        redirect_uris = excluded.redirect_uris, scopes = excluded.scopes,
        token_endpoint_auth_method = excluded.token_endpoint_auth_method,
        jwks = excluded.jwks,
        sector_id = coalesce(public.oauth_clients.sector_id, excluded.sector_id),
        updated_at = now()
    where public.oauth_clients.registration_kind = excluded.registration_kind
      and public.oauth_clients.client_metadata_url is not distinct from excluded.client_metadata_url;
  return found;
end $function$;
revoke all on function public.rout_oauth_client_register_dynamic_v2(text, text, text, text, text, text[], text[], text, text, jsonb) from public;
grant execute on function public.rout_oauth_client_register_dynamic_v2(text, text, text, text, text, text[], text[], text, text, jsonb) to rout_app;

-- ------------------------------------------------------------ device flow
create table if not exists public.oauth_device_authorizations (
  id uuid primary key default pg_catalog.gen_random_uuid(),
  device_code_hash text not null unique
    check (pg_catalog.char_length(device_code_hash) between 20 and 100),
  user_code_hash text not null unique
    check (pg_catalog.char_length(user_code_hash) between 20 and 100),
  client_id text not null check (pg_catalog.char_length(client_id) <= 500),
  scopes text[] not null default '{}',
  resource text check (resource is null or pg_catalog.char_length(resource) <= 300),
  status text not null default 'pending'
    check (status in ('pending', 'approved', 'denied', 'consumed')),
  user_id uuid references public.users(id) on delete cascade,
  auth_time timestamp with time zone,
  interval_seconds integer not null default 5
    check (interval_seconds between 1 and 120),
  last_poll_at timestamp with time zone,
  poll_count integer not null default 0 check (poll_count >= 0),
  expires_at timestamp with time zone not null,
  created_at timestamp with time zone not null default now()
);
create index if not exists oauth_device_authorizations_expiry_idx
  on public.oauth_device_authorizations (expires_at);
create index if not exists oauth_device_authorizations_user_idx
  on public.oauth_device_authorizations (user_id);
alter table public.oauth_device_authorizations enable row level security;
revoke all on table public.oauth_device_authorizations from public, rout_app;

create or replace function public.rout_oauth_device_create(
  p_device_hash text, p_user_hash text, p_client text, p_scopes text[],
  p_resource text, p_ttl_seconds integer, p_interval_seconds integer)
returns boolean
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_oauth_device_create: system or admin only' using errcode = '42501';
  end if;
  if p_device_hash is null or pg_catalog.length(p_device_hash) not between 20 and 100
     or p_user_hash is null or pg_catalog.length(p_user_hash) not between 20 and 100 then
    return false;
  end if;
  -- Class-1 agent scopes only, re-checked in the database.
  if exists (select 1 from pg_catalog.unnest(coalesce(p_scopes, '{}')) as s
              where s not in ('openid', 'offline_access', 'workspace:draft', 'workspace:create',
                              'profile:draft', 'assets:write', 'identity:read_public')) then
    return false;
  end if;
  if not exists (select 1 from public.oauth_clients c
                  where c.client_id = p_client and c.status = 'active'
                    and coalesce(p_scopes, '{}') <@ c.scopes) then
    return false;
  end if;
  insert into public.oauth_device_authorizations
    (device_code_hash, user_code_hash, client_id, scopes, resource,
     interval_seconds, expires_at)
  values (p_device_hash, p_user_hash, p_client, coalesce(p_scopes, '{}'), p_resource,
          least(greatest(coalesce(p_interval_seconds, 5), 1), 120),
          now() + pg_catalog.make_interval(secs => least(greatest(coalesce(p_ttl_seconds, 600), 60), 900)));
  -- Bounded cleanup: expired rows never accumulate unboundedly.
  delete from public.oauth_device_authorizations d
   where d.ctid in (select d2.ctid from public.oauth_device_authorizations d2
                     where d2.expires_at < now() - interval '1 day' limit 200);
  return true;
exception when unique_violation then
  return false;
end $function$;
revoke all on function public.rout_oauth_device_create(text, text, text, text[], text, integer, integer) from public;
grant execute on function public.rout_oauth_device_create(text, text, text, text[], text, integer, integer) to rout_app;

-- Consent-screen lookup: member context required, never returns hashes.
create or replace function public.rout_oauth_device_lookup(p_user_hash text)
returns table(client_id text, scopes text[], resource text, status text,
              expires_at timestamp with time zone, created_at timestamp with time zone)
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
begin
  if public.rout_current_user_id() is null then
    raise exception 'rout_oauth_device_lookup: member context required' using errcode = '42501';
  end if;
  return query
    select d.client_id, d.scopes, d.resource, d.status, d.expires_at, d.created_at
      from public.oauth_device_authorizations d
     where d.user_code_hash = p_user_hash and d.expires_at > now();
end $function$;
revoke all on function public.rout_oauth_device_lookup(text) from public;
grant execute on function public.rout_oauth_device_lookup(text) to rout_app;

-- The approver is the signed-in member by construction; a decision is
-- final (pending -> approved|denied exactly once, before expiry).
create or replace function public.rout_oauth_device_decide(p_user_hash text, p_approve boolean)
returns table(result text, client_id text, scopes text[])
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare
  v_user uuid := public.rout_current_user_id();
  r public.oauth_device_authorizations%rowtype;
begin
  if v_user is null then
    raise exception 'rout_oauth_device_decide: member context required' using errcode = '42501';
  end if;
  update public.oauth_device_authorizations d
     set status = case when p_approve then 'approved' else 'denied' end,
         user_id = case when p_approve then v_user else null end,
         auth_time = case when p_approve then now() else null end
   where d.user_code_hash = p_user_hash and d.status = 'pending' and d.expires_at > now()
  returning d.* into r;
  if not found then
    return query select 'invalid'::text, null::text, null::text[];
    return;
  end if;
  return query select r.status, r.client_id, r.scopes;
end $function$;
revoke all on function public.rout_oauth_device_decide(text, boolean) from public;
grant execute on function public.rout_oauth_device_decide(text, boolean) to rout_app;

-- Token-endpoint polling (RFC 8628 §3.5): authorization_pending,
-- slow_down (interval grows by 5 s in the database), access_denied,
-- expired_token, invalid_grant (unknown/consumed/client mismatch), or
-- ok exactly once (approved -> consumed in the same update).
create or replace function public.rout_oauth_device_poll(p_device_hash text, p_client text)
returns table(result text, user_id uuid, scopes text[], resource text,
              auth_time timestamp with time zone, interval_seconds integer)
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare
  r public.oauth_device_authorizations%rowtype;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_oauth_device_poll: system or admin only' using errcode = '42501';
  end if;
  select * into r from public.oauth_device_authorizations d
   where d.device_code_hash = p_device_hash for update;
  if not found or r.client_id is distinct from p_client then
    return query select 'invalid_grant'::text, null::uuid, null::text[], null::text, null::timestamptz, 5;
    return;
  end if;
  if r.expires_at <= now() then
    return query select 'expired_token'::text, null::uuid, null::text[], null::text, null::timestamptz, r.interval_seconds;
    return;
  end if;
  if r.status = 'denied' then
    return query select 'access_denied'::text, null::uuid, null::text[], null::text, null::timestamptz, r.interval_seconds;
    return;
  end if;
  if r.status = 'consumed' then
    return query select 'invalid_grant'::text, null::uuid, null::text[], null::text, null::timestamptz, r.interval_seconds;
    return;
  end if;
  if r.last_poll_at is not null
     and r.last_poll_at + pg_catalog.make_interval(secs => r.interval_seconds) > now() then
    update public.oauth_device_authorizations d
       set interval_seconds = least(d.interval_seconds + 5, 120),
           last_poll_at = now(), poll_count = d.poll_count + 1
     where d.id = r.id
    returning d.interval_seconds into r.interval_seconds;
    return query select 'slow_down'::text, null::uuid, null::text[], null::text, null::timestamptz, r.interval_seconds;
    return;
  end if;
  update public.oauth_device_authorizations d
     set last_poll_at = now(), poll_count = d.poll_count + 1,
         status = case when d.status = 'approved' then 'consumed' else d.status end
   where d.id = r.id;
  if r.status = 'approved' then
    return query select 'ok'::text, r.user_id, r.scopes, r.resource, r.auth_time, r.interval_seconds;
    return;
  end if;
  return query select 'authorization_pending'::text, null::uuid, null::text[], null::text, null::timestamptz, r.interval_seconds;
end $function$;
revoke all on function public.rout_oauth_device_poll(text, text) from public;
grant execute on function public.rout_oauth_device_poll(text, text) to rout_app;

-- ------------------------------------------------- assertion replay (7523)
create table if not exists public.oauth_client_assertion_jti (
  client_id text not null check (pg_catalog.char_length(client_id) <= 500),
  jti_hash text not null check (pg_catalog.char_length(jti_hash) between 20 and 100),
  expires_at timestamp with time zone not null,
  primary key (client_id, jti_hash)
);
alter table public.oauth_client_assertion_jti enable row level security;
revoke all on table public.oauth_client_assertion_jti from public, rout_app;

create or replace function public.rout_oauth_assertion_jti_claim(
  p_client text, p_jti_hash text, p_ttl_seconds integer)
returns boolean
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare v_rows integer;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_oauth_assertion_jti_claim: system or admin only' using errcode = '42501';
  end if;
  if p_client is null or pg_catalog.length(p_client) > 500
     or p_jti_hash is null or pg_catalog.length(p_jti_hash) not between 20 and 100 then
    return false;
  end if;
  insert into public.oauth_client_assertion_jti (client_id, jti_hash, expires_at)
  values (p_client, p_jti_hash,
          now() + pg_catalog.make_interval(secs => least(greatest(coalesce(p_ttl_seconds, 300), 60), 900)))
  on conflict do nothing;
  get diagnostics v_rows = row_count;
  delete from public.oauth_client_assertion_jti j
   where j.ctid in (select j2.ctid from public.oauth_client_assertion_jti j2
                     where j2.expires_at < now() limit 200);
  return v_rows = 1;
end $function$;
revoke all on function public.rout_oauth_assertion_jti_claim(text, text, integer) from public;
grant execute on function public.rout_oauth_assertion_jti_claim(text, text, integer) to rout_app;

-- ------------------------------------------- refresh rotation with DPoP jkt
create or replace function public.rotate_oauth_refresh_v3(old_hash text, target_client text, new_hash text)
returns table(result text, user_id uuid, subject text, scopes text[], family_id uuid,
              auth_time timestamp with time zone, acr text, resource text, dpop_jkt text)
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare old public.oauth_refresh_tokens%rowtype;
begin
  select * into old from public.oauth_refresh_tokens t where t.token_hash = old_hash and t.client_id = target_client for update;
  if not found then
    return query select 'invalid'::text, null::uuid, null::text, null::text[], null::uuid, null::timestamptz, null::text, null::text, null::text;
    return;
  end if;
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(old.family_id::text, 0));
  if old.used_at is not null then
    update public.oauth_refresh_tokens t set revoked_at = coalesce(t.revoked_at, now()) where t.family_id = old.family_id;
    update public.oauth_access_tokens t set revoked_at = coalesce(t.revoked_at, now()) where t.family_id = old.family_id;
    return query select 'reuse'::text, null::uuid, null::text, null::text[], old.family_id, null::timestamptz, null::text, null::text, null::text;
    return;
  end if;
  if old.revoked_at is not null or old.expires_at <= now()
    or exists (select 1 from public.oauth_refresh_tokens t where t.family_id = old.family_id and t.revoked_at is not null)
    or not exists (select 1 from public.oauth_consents c where c.user_id = old.user_id and c.client_id = target_client and c.revoked_at is null and 'offline_access' = any (c.scopes))
    or not exists (select 1 from public.users u where u.id = old.user_id and not u.is_disabled and u.account_status = 'active')
    or not exists (select 1 from public.oauth_clients c where c.client_id = target_client and c.status = 'active') then
    return query select 'invalid'::text, null::uuid, null::text, null::text[], old.family_id, null::timestamptz, null::text, null::text, null::text;
    return;
  end if;
  update public.oauth_refresh_tokens t set used_at = now() where t.id = old.id;
  insert into public.oauth_refresh_tokens (family_id, token_hash, client_id, user_id, scopes, expires_at, subject, auth_time, acr, resource, dpop_jkt)
  values (old.family_id, new_hash, old.client_id, old.user_id, old.scopes,
          old.expires_at, old.subject, old.auth_time, old.acr, old.resource, old.dpop_jkt);
  return query select 'ok'::text, old.user_id, old.subject, old.scopes, old.family_id, old.auth_time, old.acr, old.resource, old.dpop_jkt;
end $function$;
revoke all on function public.rotate_oauth_refresh_v3(text, text, text) from public;
grant execute on function public.rotate_oauth_refresh_v3(text, text, text) to rout_app;
