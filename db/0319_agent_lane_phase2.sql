-- 0319 — 6B fase 2: OAuth-hoofdingang (RFC 9728 PRM, CIMD + DCR-fallback,
-- RFC 8707 audience-binding, scope-splitsing, server-side budgetten).
-- Blueprint: agent-lane-blueprint.md §3, §6, §10 fase 2; beslissingen
-- §12.2.5/§12.2.6 (12 december 2026). Gestapeld op 0314 (PR #35).
-- Nummering tentatief na de S1-stack 0315–0318; hernummer bij merge als de
-- stack-volgorde wijzigt (schema-level + snapshot mee regenereren).
--
-- Wat hier landt (additief, EXPAND):
-- 1. oauth_auth_codes.resource + oauth_refresh_tokens.resource: de RFC 8707
--    resource-indicator wordt aan de code gebonden en overleeft refresh;
--    het access-token draagt hem als aud naast de client_id. Nieuwe
--    *_v2-definers, oude blijven werken voor code van vóór deze migratie.
-- 2. oauth_clients.registration_kind ('console'|'cimd'|'dcr') +
--    client_metadata_url, en rout_oauth_client_register_dynamic: alleen
--    klasse-1-scopes + openid/offline_access (alleen persistentie van de
--    klasse-1-grant, geen extra datascope), publieke clients (geen secret), PKCE
--    verplicht, redirect-URI's https of http-loopback, systeem/admin-only.
-- 3. oauth_client_metadata_cache: CIMD-documenten met TTL + negatieve
--    cache tegen fetch-amplificatie; alleen via definers bereikbaar.
-- 4. agent_budget_usage + rout_agent_budget_consume: atomaire
--    server-side budgetten per (lid, client, soort, venster).
-- Rollback: kolommen/tabellen/functies droppen; tokens met resource-aud
-- blijven verifieerbaar zolang de code de aud-array accepteert.

alter table public.oauth_auth_codes
  add column if not exists resource text
    check (resource is null or pg_catalog.char_length(resource) <= 300);
alter table public.oauth_refresh_tokens
  add column if not exists resource text
    check (resource is null or pg_catalog.char_length(resource) <= 300);
alter table public.oauth_clients
  add column if not exists registration_kind text not null default 'console'
    check (registration_kind in ('console', 'cimd', 'dcr'));
alter table public.oauth_clients
  add column if not exists client_metadata_url text
    check (client_metadata_url is null or pg_catalog.char_length(client_metadata_url) <= 500);

-- ---------------------------------------------------------------- code v2
create or replace function public.rout_oauth_code_issue_v2(
  p_code_hash text, p_client text, p_redirect text, p_scopes text[],
  p_challenge text, p_nonce text, p_acr text, p_rich boolean,
  p_ttl_seconds integer, p_resource text)
returns boolean
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare v_user uuid := public.rout_current_user_id();
begin
  if v_user is null then raise exception 'forbidden' using errcode = '42501'; end if;
  if p_code_hash is null or pg_catalog.length(p_code_hash) not between 20 and 200 then return false; end if;
  if p_resource is not null and pg_catalog.length(p_resource) > 300 then return false; end if;
  if not exists (select 1 from public.oauth_clients c where c.client_id = p_client and c.status = 'active'
                   and p_redirect = any (c.redirect_uris)) then
    return false;
  end if;
  insert into public.oauth_auth_codes (code_hash, client_id, user_id, redirect_uri, scopes, code_challenge,
    nonce, expires_at, acr, rich_identity, resource)
  values (p_code_hash, p_client, v_user, p_redirect, coalesce(p_scopes, '{}'), coalesce(p_challenge, ''),
    p_nonce, now() + pg_catalog.make_interval(secs => least(greatest(coalesce(p_ttl_seconds, 60), 1), 600)),
    p_acr, coalesce(p_rich, false), p_resource);
  return true;
end $function$;
revoke all on function public.rout_oauth_code_issue_v2(text, text, text, text[], text, text, text, boolean, integer, text) from public;
grant execute on function public.rout_oauth_code_issue_v2(text, text, text, text[], text, text, text, boolean, integer, text) to rout_app;

create or replace function public.rout_oauth_code_consume_v2(
  p_code_hash text, p_client text, p_redirect text, p_verifier text)
returns table(result text, user_id uuid, scopes text[], nonce text, acr text,
              auth_time timestamp with time zone, rich_identity boolean,
              redirect_uri text, has_pkce boolean, resource text)
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare r public.oauth_auth_codes%rowtype;
begin
  update public.oauth_auth_codes c set consumed_at = now()
   where c.code_hash = p_code_hash and c.consumed_at is null and c.expires_at > now()
  returning c.* into r;
  if not found then
    return query select 'invalid'::text, null::uuid, null::text[], null::text, null::text, null::timestamptz, null::boolean, null::text, null::boolean, null::text;
    return;
  end if;
  if r.client_id is distinct from p_client then
    return query select 'client_mismatch'::text, null::uuid, null::text[], null::text, null::text, null::timestamptz, null::boolean, null::text, null::boolean, null::text;
    return;
  end if;
  if r.redirect_uri is distinct from p_redirect then
    return query select 'redirect_mismatch'::text, null::uuid, null::text[], null::text, null::text, null::timestamptz, null::boolean, r.redirect_uri, null::boolean, null::text;
    return;
  end if;
  if coalesce(r.code_challenge, '') <> '' then
    if coalesce(p_verifier, '') = '' then
      return query select 'pkce_missing'::text, null::uuid, null::text[], null::text, null::text, null::timestamptz, null::boolean, null::text, true, null::text;
      return;
    end if;
    if public.rout_oauth_b64url_sha256(p_verifier) <> r.code_challenge then
      return query select 'pkce_failed'::text, null::uuid, null::text[], null::text, null::text, null::timestamptz, null::boolean, null::text, true, null::text;
      return;
    end if;
  end if;
  return query select 'ok'::text, r.user_id, r.scopes, r.nonce, r.acr, r.auth_time, r.rich_identity, r.redirect_uri,
    coalesce(r.code_challenge, '') <> '', r.resource;
end $function$;
revoke all on function public.rout_oauth_code_consume_v2(text, text, text, text) from public;
grant execute on function public.rout_oauth_code_consume_v2(text, text, text, text) to rout_app;

create or replace function public.rotate_oauth_refresh_v2(old_hash text, target_client text, new_hash text)
returns table(result text, user_id uuid, subject text, scopes text[], family_id uuid,
              auth_time timestamp with time zone, acr text, resource text)
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare old public.oauth_refresh_tokens%rowtype;
begin
  select * into old from public.oauth_refresh_tokens t where t.token_hash = old_hash and t.client_id = target_client for update;
  if not found then
    return query select 'invalid'::text, null::uuid, null::text, null::text[], null::uuid, null::timestamptz, null::text, null::text;
    return;
  end if;
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(old.family_id::text, 0));
  if old.used_at is not null then
    update public.oauth_refresh_tokens t set revoked_at = coalesce(t.revoked_at, now()) where t.family_id = old.family_id;
    update public.oauth_access_tokens t set revoked_at = coalesce(t.revoked_at, now()) where t.family_id = old.family_id;
    return query select 'reuse'::text, null::uuid, null::text, null::text[], old.family_id, null::timestamptz, null::text, null::text;
    return;
  end if;
  if old.revoked_at is not null or old.expires_at <= now()
    or exists (select 1 from public.oauth_refresh_tokens t where t.family_id = old.family_id and t.revoked_at is not null)
    or not exists (select 1 from public.oauth_consents c where c.user_id = old.user_id and c.client_id = target_client and c.revoked_at is null and 'offline_access' = any (c.scopes))
    or not exists (select 1 from public.users u where u.id = old.user_id and not u.is_disabled and u.account_status = 'active')
    or not exists (select 1 from public.oauth_clients c where c.client_id = target_client and c.status = 'active') then
    return query select 'invalid'::text, null::uuid, null::text, null::text[], old.family_id, null::timestamptz, null::text, null::text;
    return;
  end if;
  update public.oauth_refresh_tokens t set used_at = now() where t.id = old.id;
  insert into public.oauth_refresh_tokens (family_id, token_hash, client_id, user_id, scopes, expires_at, subject, auth_time, acr, resource)
  values (old.family_id, new_hash, old.client_id, old.user_id, old.scopes,
          old.expires_at, old.subject, old.auth_time, old.acr, old.resource);
  return query select 'ok'::text, old.user_id, old.subject, old.scopes, old.family_id, old.auth_time, old.acr, old.resource;
end $function$;
revoke all on function public.rotate_oauth_refresh_v2(text, text, text) from public;
grant execute on function public.rotate_oauth_refresh_v2(text, text, text) to rout_app;

-- ------------------------------------------------- dynamische registratie
-- CIMD (client_id = https-metadata-URL) en DCR-fallback delen één pad:
-- alleen klasse-1-scopes + openid, geen secret, PKCE verplicht. De app
-- valideert het document/de aanvraag eerst (SSRF, exact redirect-match);
-- de database herhaalt de scope/redirect-grenzen zodat een app-bug geen
-- bredere client kan registreren.
create or replace function public.rout_oauth_client_register_dynamic(
  p_kind text, p_client_id text, p_name text, p_logo_url text,
  p_homepage_url text, p_redirect_uris text[], p_scopes text[],
  p_metadata_url text)
returns boolean
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare
  v_scopes text[];
  v_uri text;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_oauth_client_register_dynamic: system or admin only' using errcode = '42501';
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
  insert into public.oauth_clients
    (owner_user_id, workspace_id, client_id, secret_hash, name, logo_url,
     homepage_url, redirect_uris, scopes, status, publishing_status,
     require_pkce, subject_type, registration_kind, client_metadata_url)
  values (null, null, p_client_id, null, pg_catalog.btrim(p_name), p_logo_url,
          p_homepage_url, p_redirect_uris, v_scopes, 'active', 'production',
          true, 'pairwise', p_kind, p_metadata_url)
  on conflict (client_id) do update
    set name = excluded.name, logo_url = excluded.logo_url,
        homepage_url = excluded.homepage_url,
        redirect_uris = excluded.redirect_uris, scopes = excluded.scopes,
        updated_at = now()
    where public.oauth_clients.registration_kind = excluded.registration_kind
      and public.oauth_clients.client_metadata_url is not distinct from excluded.client_metadata_url;
  return found;
end $function$;
revoke all on function public.rout_oauth_client_register_dynamic(text, text, text, text, text, text[], text[], text) from public;
grant execute on function public.rout_oauth_client_register_dynamic(text, text, text, text, text, text[], text[], text) to rout_app;

-- ------------------------------------------------------------- CIMD-cache
create table if not exists public.oauth_client_metadata_cache (
  url text primary key check (pg_catalog.char_length(url) <= 500),
  doc jsonb,
  negative boolean not null default false,
  fetched_at timestamp with time zone not null default now(),
  expires_at timestamp with time zone not null
);
alter table public.oauth_client_metadata_cache enable row level security;
revoke all on table public.oauth_client_metadata_cache from public, rout_app;

create or replace function public.rout_oauth_cimd_cache_get(p_url text)
returns table(doc jsonb, negative boolean, fresh boolean)
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_oauth_cimd_cache_get: system or admin only' using errcode = '42501';
  end if;
  return query
    select c.doc, c.negative, c.expires_at > now()
      from public.oauth_client_metadata_cache c where c.url = p_url;
end $function$;
revoke all on function public.rout_oauth_cimd_cache_get(text) from public;
grant execute on function public.rout_oauth_cimd_cache_get(text) to rout_app;

create or replace function public.rout_oauth_cimd_cache_put(
  p_url text, p_doc jsonb, p_negative boolean, p_ttl_seconds integer)
returns void
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_oauth_cimd_cache_put: system or admin only' using errcode = '42501';
  end if;
  if p_url is null or pg_catalog.length(p_url) > 500 then return; end if;
  if p_doc is not null and pg_catalog.octet_length(p_doc::text) > 65536 then return; end if;
  insert into public.oauth_client_metadata_cache (url, doc, negative, fetched_at, expires_at)
  values (p_url, p_doc, coalesce(p_negative, false), now(),
          now() + pg_catalog.make_interval(secs => least(greatest(coalesce(p_ttl_seconds, 3600), 60), 86400)))
  on conflict (url) do update
    set doc = excluded.doc, negative = excluded.negative,
        fetched_at = excluded.fetched_at, expires_at = excluded.expires_at;
  -- Bounded cleanup: expired rows never accumulate unboundedly.
  delete from public.oauth_client_metadata_cache c
   where c.ctid in (select c2.ctid from public.oauth_client_metadata_cache c2
                     where c2.expires_at < now() - interval '1 day' limit 200);
end $function$;
revoke all on function public.rout_oauth_cimd_cache_put(text, jsonb, boolean, integer) from public;
grant execute on function public.rout_oauth_cimd_cache_put(text, jsonb, boolean, integer) to rout_app;

-- ---------------------------------------------------------------- budgetten
create table if not exists public.agent_budget_usage (
  user_id uuid not null references public.users(id) on delete cascade,
  client_id text not null check (pg_catalog.char_length(client_id) <= 500),
  kind text not null check (kind ~ '^[a-z_]{1,40}$'),
  window_start timestamp with time zone not null,
  used integer not null default 0 check (used >= 0),
  primary key (user_id, client_id, kind, window_start)
);
create index if not exists agent_budget_usage_user_idx
  on public.agent_budget_usage (user_id);
alter table public.agent_budget_usage enable row level security;
revoke all on table public.agent_budget_usage from public, rout_app;

create or replace function public.rout_agent_budget_consume(
  p_user uuid, p_client text, p_kind text, p_limit integer,
  p_window_seconds integer)
returns table(allowed boolean, used integer, retry_after integer)
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare
  v_start timestamp with time zone;
  v_used integer;
begin
  if public.rout_current_user_id() is not null
     and public.rout_current_user_id() is distinct from p_user
     and not public.rout_caller_is_admin() then
    raise exception 'rout_agent_budget_consume: caller mismatch' using errcode = '42501';
  end if;
  if p_user is null or p_client is null or pg_catalog.length(p_client) > 500
     or p_kind is null or p_kind !~ '^[a-z_]{1,40}$'
     or p_limit is null or p_limit not between 1 and 100000
     or p_window_seconds is null or p_window_seconds not between 60 and 604800 then
    raise exception 'invalid budget' using errcode = '22023';
  end if;
  v_start := pg_catalog.to_timestamp(
    pg_catalog.floor(extract(epoch from now()) / p_window_seconds) * p_window_seconds);
  insert into public.agent_budget_usage as u (user_id, client_id, kind, window_start, used)
  values (p_user, p_client, p_kind, v_start, 1)
  on conflict (user_id, client_id, kind, window_start)
    do update set used = u.used + 1 where u.used < p_limit
  returning u.used into v_used;
  if v_used is null then
    select u.used into v_used from public.agent_budget_usage u
     where u.user_id = p_user and u.client_id = p_client and u.kind = p_kind
       and u.window_start = v_start;
    return query select false, coalesce(v_used, p_limit),
      greatest(1, pg_catalog.ceil(extract(epoch from (v_start + pg_catalog.make_interval(secs => p_window_seconds) - now())))::integer);
    return;
  end if;
  return query select true, v_used, 0;
end $function$;
revoke all on function public.rout_agent_budget_consume(uuid, text, text, integer, integer) from public;
grant execute on function public.rout_agent_budget_consume(uuid, text, text, integer, integer) to rout_app;
