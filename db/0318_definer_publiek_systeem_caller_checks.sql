-- 0318 — S1 vervolg, publiek/systeem overig (klasse K): caller-checks/token-binding
-- (forward-only). Gestapeld op 0317.
--
-- Inventaris: docs/security/definer-inventory.md (klasse H/I/J/K) en
-- docs/security/definer-caller-checks.md (classificatie per functie).
-- Van de functies in dit domein hadden er een aantal al een caller- of
-- token-binding in de body die de inventaris-regex miste
-- (vault_enclave.caller_user_id, auth.uid, rout_workspace_role,
-- tap-/state-/sessie-digests); die blijven ongewijzigd en worden in de
-- test op hun bindingsmarker gepind. Publiek-begrensde functies
-- (anoniem by design, met cap/validatie in de body) blijven eveneens
-- ongewijzigd: een caller-check zou de anonieme flow breken.
--
-- Nieuw hier: een guard bovenaan elke ongebonden schrijvende definer.
-- Semantiek (zelfde patroon als 0313): geen context = systeem-pad
-- (cron/webhook/provider-callback, in de app al geauthenticeerd);
-- context aanwezig = alleen zelf/eigenaar/admin. Zo kan een gewone
-- sessie via een app-laag-IDOR of SQL-injectie in sessie-context geen
-- andermans geld/auth/workspace muteren. Callers die legitiem vanuit
-- een sessie een systeem-actie starten, maken hun context in de app
-- expliciet leeg (withDbContext userId null) in dezelfde PR.
-- Restrisico, eerlijk: een context-loze rout_app-compromittering kan
-- deze functies nog aanroepen; dat sluit pas de rol-splitsing
-- (rout_system-grants + rout_app-revoke, vervolg op 0309/0311).
-- Bodies zijn verder ongewijzigd overgenomen uit de replay-staat op
-- main 44c2a906; alleen de guard bovenaan is nieuw (SQL-functies zijn
-- daarvoor naar plpgsql omgezet met gelijke return-semantiek).
-- Elke CREATE OR REPLACE is existence-guarded zoals 0313.
-- Rollback: vorige bodies herstellen.
-- Nummering: 0318 is tentatief na 0314; hernummer bij merge als de
-- stack-volgorde wijzigt (schema-level + snapshot mee regenereren).

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_didit_usage_bump(integer)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_didit_usage_bump(p_limit integer)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare m date := pg_catalog.date_trunc('month', pg_catalog.now() at time zone 'UTC')::date; v int;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_didit_usage_bump: system or admin only' using errcode = '42501';
  end if;
  if p_limit is null or p_limit not between 1 and 100000 then raise exception 'invalid limit' using errcode = '22023'; end if;
  insert into public.didit_monthly_usage as u (month, success_count) values (m, 1)
  on conflict (month) do update set success_count = u.success_count + 1 where u.success_count < p_limit
  returning u.success_count into v;
  return v is not null;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_didit_usage_release()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_didit_usage_release()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_didit_usage_release: system or admin only' using errcode = '42501';
  end if;
  update public.didit_monthly_usage set success_count = greatest(success_count - 1, 0)
   where month = pg_catalog.date_trunc('month', pg_catalog.now() at time zone 'UTC')::date;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_onboarding_draft_drop(text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_onboarding_draft_drop(p_key text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and p_key not like 'token:%'
     and not public.rout_caller_is_admin()
     and not exists (select 1 from public.users u where u.id = public.rout_current_user_id()
                       and pg_catalog.lower(coalesce(u.email, '')) = p_key)
     and not exists (select 1 from public.users u
                       join neon_auth."user" au on au.id = u.auth_user_id
                      where u.id = public.rout_current_user_id()
                        and pg_catalog.lower(au.email) = p_key) then
    raise exception 'rout_onboarding_draft_drop: caller mismatch' using errcode = '42501';
  end if;
  delete from public.onboarding_drafts d where public.rout_onboarding_key_ok(p_key) and d.email = p_key;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_onboarding_draft_put(text, jsonb)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_onboarding_draft_put(p_key text, p_draft jsonb)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and p_key not like 'token:%'
     and not public.rout_caller_is_admin()
     and not exists (select 1 from public.users u where u.id = public.rout_current_user_id()
                       and pg_catalog.lower(coalesce(u.email, '')) = p_key)
     and not exists (select 1 from public.users u
                       join neon_auth."user" au on au.id = u.auth_user_id
                      where u.id = public.rout_current_user_id()
                        and pg_catalog.lower(au.email) = p_key) then
    raise exception 'rout_onboarding_draft_put: caller mismatch' using errcode = '42501';
  end if;
  if not public.rout_onboarding_key_ok(p_key) or p_draft is null or pg_catalog.octet_length(p_draft::text) > 262144 then
    raise exception 'invalid onboarding draft' using errcode = '22023';
  end if;
  insert into public.onboarding_drafts (email, draft, updated_at) values (p_key, p_draft, pg_catalog.now())
  on conflict (email) do update set draft = excluded.draft, updated_at = pg_catalog.now();
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_purge_expired_ephemeral_vaults()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_purge_expired_ephemeral_vaults()
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare n integer;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_purge_expired_ephemeral_vaults: system or admin only' using errcode = '42501';
  end if;
  with d as (delete from public.ephemeral_vaults v where v.expires_at <= now() returning 1)
  select count(*)::integer from d into n;
  return n;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_security_event_write(uuid, text, text, text, jsonb)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_security_event_write(p_user uuid, p_kind text, p_severity text, p_message text, p_details jsonb)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null
     and public.rout_current_user_id() is distinct from p_user
     and not public.rout_caller_is_admin() then
    raise exception 'rout_security_event_write: caller mismatch' using errcode = '42501';
  end if;
  if p_kind is null or p_kind !~ '^[a-z0-9_]{1,64}$' or p_severity not in ('info', 'warning', 'error', 'critical')
     or p_message is null or pg_catalog.length(p_message) not between 1 and 1000
     or pg_catalog.octet_length(coalesce(p_details, '{}'::jsonb)::text) > 16384 then
    raise exception 'invalid security event' using errcode = '22023';
  end if;
  insert into public.security_events (user_id, kind, severity, message, details)
  values (p_user, p_kind, p_severity, p_message, coalesce(p_details, '{}'::jsonb));
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_subscriber_sync_result(uuid, boolean, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_subscriber_sync_result(p_id uuid, p_ok boolean, p_error text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin()
     and not exists (select 1 from public.profile_subscribers x where x.id = p_id
                       and x.owner_user_id = public.rout_current_user_id()) then
    raise exception 'rout_subscriber_sync_result: caller mismatch' using errcode = '42501';
  end if;
  update public.profile_subscribers
     set brevo_synced_at = case when p_ok then now() else null end,
         brevo_error = case when p_ok then null else left(coalesce(p_error, 'error'), 200) end,
         updated_at = now()
   where id = p_id and status = 'confirmed';
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_weather_cache_lease(text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_weather_cache_lease(p_key text)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_weather_cache_lease: system or admin only' using errcode = '42501';
  end if;
  if p_key is null or p_key !~ '^[0-9a-f]{64}$' then
    raise exception 'invalid weather key' using errcode = '22023';
  end if;
  insert into public.ambient_weather_cache (city_key, refresh_after) values (p_key, pg_catalog.now() + interval '30 minutes')
  on conflict (city_key) do update set refresh_after = excluded.refresh_after
   where public.ambient_weather_cache.refresh_after <= pg_catalog.now();
  return found;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_weather_cache_store(text, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_weather_cache_store(p_key text, p_state text)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_weather_cache_store: system or admin only' using errcode = '42501';
  end if;
  if p_key is null or p_key !~ '^[0-9a-f]{64}$'
     or (p_state is not null and p_state not in ('Clear', 'Rain', 'Snow', 'Thunderstorm', 'Clouds/Fog')) then
    raise exception 'invalid weather state' using errcode = '22023';
  end if;
  update public.ambient_weather_cache c set state = p_state, checked_at = pg_catalog.now() where c.city_key = p_key;
  return found;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_webhook_event_claim(text, text, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_webhook_event_claim(p_id text, p_source text, p_kind text)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare v text;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_webhook_event_claim: system or admin only' using errcode = '42501';
  end if;
  if p_id is null or p_id !~ '^[A-Za-z0-9_:.-]{1,200}$' or p_source not in ('stripe')
     or coalesce(pg_catalog.length(p_kind), 0) > 120 then
    raise exception 'invalid webhook event' using errcode = '22023';
  end if;
  insert into public.webhook_events as w (id, source, kind, status, direction)
  values (p_id, p_source, p_kind, 'processing', 'inbound')
  on conflict (id) do update
     set status = 'processing', attempts = w.attempts + 1, error = null, updated_at = pg_catalog.now()
   where w.status = 'failed'
  returning w.id into v;
  return v is not null;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_webhook_event_finish(text, text, text, text, integer)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_webhook_event_finish(p_id text, p_status text, p_result text, p_error text, p_http_status integer)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_webhook_event_finish: system or admin only' using errcode = '42501';
  end if;
  if p_status not in ('done', 'failed') then raise exception 'invalid webhook status' using errcode = '22023'; end if;
  update public.webhook_events
     set status = p_status, result = pg_catalog.left(p_result, 500), error = pg_catalog.left(p_error, 500),
         http_status = p_http_status, direction = 'inbound',
         completed_at = case when p_status = 'done' then pg_catalog.now() else completed_at end,
         updated_at = pg_catalog.now()
   where id = p_id and status = 'processing';
  return found;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_webhook_event_record(text, text, text, text, integer, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_webhook_event_record(p_id text, p_source text, p_kind text, p_direction text, p_http_status integer, p_status text)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_webhook_event_record: system or admin only' using errcode = '42501';
  end if;
  if p_id is null or p_id !~ '^(outbound|inbound):[A-Za-z0-9_.:-]{1,200}$' or p_source !~ '^[a-z0-9_-]{1,40}$'
     or coalesce(pg_catalog.length(p_kind), 0) > 120 or p_direction not in ('inbound', 'outbound')
     or p_status not in ('processing', 'done', 'failed') then
    raise exception 'invalid webhook event' using errcode = '22023';
  end if;
  insert into public.webhook_events (id, source, kind, direction, http_status, status, completed_at)
  values (p_id, p_source, p_kind, p_direction, p_http_status, p_status,
          case when p_status = 'processing' then null else pg_catalog.now() end)
  on conflict (id) do nothing;
  return found;
end $function$
$mig$;
  end if;
end $mig_guard$;
