-- 0323 — S1 read-only vervolg, domein systeem/geheim/ops (forward-only).
-- Classificatie van alle resterende G/C-definers staat in
-- docs/security/definer-caller-checks.md (sectie 0323); deze migratie
-- raakt alleen de functies die daar als guard-*/fix-public/revoke-app
-- staan. Publiek-bedoelde reads blijven publiek (geen blanket-guard die
-- ingelogde publieke flows breekt), al-gebonden functies worden niet
-- herschreven maar in de test op hun binding gepind.
-- Guard-semantiek als 0313-0321: geen rout.current_user_id-context =
-- systeem-pad, gewone sessie wordt geweigerd (42501), admin altijd.
-- Legitieme server-callers maken hun context expliciet leeg.
-- Restrisico: context-loze rout_app-compromittering kan guard-sys nog
-- aanroepen tot de rol-splitsing-contractstap rout_app-EXECUTE intrekt.
-- Nummering: hernummer bij merge als de stack-volgorde wijzigt
-- (schema-level + snapshot mee regenereren); 0319/0320 zijn #49/#51.

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.contact_submissions_recent_count(text, integer)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.contact_submissions_recent_count(_sender_hash text, _window_minutes integer DEFAULT 10)
 RETURNS integer
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'contact_submissions_recent_count: system or admin only' using errcode = '42501';
  end if;
  return (
select count(*)::int
  from public.contact_submissions
  where _sender_hash is not null
    and sender_hash = _sender_hash
    and created_at > now() - make_interval(mins => greatest(_window_minutes, 1))
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.email_freeze_owner(text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.email_freeze_owner(token_hash text)
 RETURNS uuid
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'email_freeze_owner: system or admin only' using errcode = '42501';
  end if;
  return (
select user_id from public.account_email_changes where freeze_token_hash=token_hash and recovery_until>now() and frozen_at is null limit 1
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_admin_email_eligible(text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_admin_email_eligible(p_email text)
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_admin_email_eligible: system or admin only' using errcode = '42501';
  end if;
  return (
select exists (select 1 from public.users u
                  where lower(u.email) = lower(pg_catalog.btrim(p_email))
                    and public.rout_is_admin_member(u.id))
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_admin_permissions_of(uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_admin_permissions_of(p_user uuid)
 RETURNS text[]
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and public.rout_current_user_id() is distinct from p_user and not public.rout_caller_is_admin() then
    raise exception 'rout_admin_permissions_of: caller mismatch' using errcode = '42501';
  end if;
  return (
select coalesce(array_agg(p.permission order by p.permission), '{}'::text[])
    from public.admin_permissions p where p.user_id = p_user
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_alias_jobs_pending(integer)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_alias_jobs_pending(p_limit integer)
 RETURNS TABLE(id uuid, user_id uuid, action text, payload jsonb, attempts integer, max_attempts integer)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_alias_jobs_pending: system or admin only' using errcode = '42501';
  end if;
  return query
select j.id, j.user_id, j.action, j.payload, j.attempts, j.max_attempts from public.alias_sync_jobs j
   where j.status = 'pending' and p_limit between 1 and 100
   order by j.created_at asc limit p_limit;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_alias_queue_summary()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_alias_queue_summary()
 RETURNS TABLE(status text, count integer)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_alias_queue_summary: system or admin only' using errcode = '42501';
  end if;
  return query
select j.status, pg_catalog.count(*)::int from public.alias_sync_jobs j
   where j.status in ('pending', 'failed', 'done') group by j.status;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_altcha_store_ready()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_altcha_store_ready()
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_altcha_store_ready: system or admin only' using errcode = '42501';
  end if;

  perform 1 from public.altcha_used limit 1;
  return true;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_any_admin()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_any_admin()
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_any_admin: system or admin only' using errcode = '42501';
  end if;
  return (
select exists (select 1 from public.user_roles r where r.role::text = 'admin')
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_audit_head(date)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_audit_head(p_day date)
 RETURNS TABLE(id bigint, current_hash text, n bigint)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_audit_head: system or admin only' using errcode = '42501';
  end if;
  return query
select l.id, l.current_hash,
         (select pg_catalog.count(*) from public.security_audit_logs c where c.created_at < (p_day + 1))
    from public.security_audit_logs l where l.created_at < (p_day + 1)
   order by l.id desc limit 1;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_audit_write_system(text, uuid, text, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_audit_write_system(p_action text, p_target uuid, p_label text, p_notes text)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_audit_write_system: system or admin only' using errcode = '42501';
  end if;

  if p_action is null or p_action not in ('AUTO_PAYMENT_VERIFIED', 'PAYMENT_REVIEW_REQUIRED') then
    return false;
  end if;
  perform public.rout_audit_insert(coalesce(p_target, '00000000-0000-0000-0000-000000000000'::uuid),
    'system@rout.be', p_action, p_target, p_label, p_notes);
  return true;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_didit_usage_count()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_didit_usage_count()
 RETURNS integer
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_didit_usage_count: system or admin only' using errcode = '42501';
  end if;
  return (
select coalesce((select u.success_count from public.didit_monthly_usage u
                    where u.month = pg_catalog.date_trunc('month', pg_catalog.now() at time zone 'UTC')::date), 0)
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_due_sunset_accounts()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_due_sunset_accounts()
 RETURNS TABLE(id uuid, ba text)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_due_sunset_accounts: system or admin only' using errcode = '42501';
  end if;
  return query
select u.id, u.user_metadata->>'neon_auth_id' from public.users u
        where u.account_status = 'migrated_sunset' and u.sunset_at < now() limit 200;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_entitlement_overrides(text, uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_entitlement_overrides(p_scope_type text, p_scope_id uuid)
 RETURNS TABLE(entitlement_key text, value text)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_entitlement_overrides: system or admin only' using errcode = '42501';
  end if;
  return query
select o.entitlement_key, o.value from public.entitlement_overrides o
   where o.scope_type = p_scope_type and o.scope_id = p_scope_id;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_mastodon_app_get(text, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_mastodon_app_get(p_instance text, p_redirect_uri text)
 RETURNS TABLE(client_id text, client_secret text)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_mastodon_app_get: system or admin only' using errcode = '42501';
  end if;
  return query
select r.client_id, r.client_secret from public.mastodon_app_registrations r
   where r.instance = p_instance and r.redirect_uri = p_redirect_uri limit 1;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_oauth_client_get(text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_oauth_client_get(p_client text)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_oauth_client_get: system or admin only' using errcode = '42501';
  end if;
  return (
select (pg_catalog.to_jsonb(c) - 'secret_hash' - 'backchannel_webhook_secret_sealed' - 'backchannel_webhook_secret_iv')
         || pg_catalog.jsonb_build_object('has_secret', c.secret_hash is not null)
    from public.oauth_clients c where c.client_id = p_client limit 1
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_oauth_client_secret_hash(text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_oauth_client_secret_hash(p_client text)
 RETURNS text
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_oauth_client_secret_hash: system or admin only' using errcode = '42501';
  end if;
  return (
select c.secret_hash from public.oauth_clients c where c.client_id = p_client and c.status = 'active' limit 1
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_oauth_consent_active(uuid, text, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_oauth_consent_active(p_user uuid, p_client text, p_scope text)
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and public.rout_current_user_id() is distinct from p_user and not public.rout_caller_is_admin() then
    raise exception 'rout_oauth_consent_active: caller mismatch' using errcode = '42501';
  end if;
  return (
select exists (select 1 from public.oauth_consents g join public.oauth_clients c on c.client_id = g.client_id
                  where g.user_id = p_user and g.client_id = p_client and g.revoked_at is null and c.status = 'active'
                    and (p_scope is null or p_scope = any (g.scopes)))
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_oauth_signing_keys_list()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_oauth_signing_keys_list()
 RETURNS TABLE(kid text, created_at timestamp with time zone, retired_at timestamp with time zone, revoked_at timestamp with time zone, public_jwk jsonb, private_jwk jsonb, private_jwk_sealed text, private_jwk_iv text, kek_fingerprint text)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_oauth_signing_keys_list: system or admin only' using errcode = '42501';
  end if;
  return query
select k.kid, k.created_at, k.retired_at, k.revoked_at, k.public_jwk, k.private_jwk, k.private_jwk_sealed,
         k.private_jwk_iv, k.kek_fingerprint
    from public.oauth_signing_keys k order by k.created_at desc;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_profile_field_keys()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_profile_field_keys()
 RETURNS TABLE(version integer, kid bytea, wrapped_key bytea, kek_id bytea, active boolean)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_profile_field_keys: system or admin only' using errcode = '42501';
  end if;
  return query
select k.version::integer, k.kid, k.wrapped_key, k.kek_id, k.retired_at is null
    from vault_enclave.profile_field_keys k order by k.version desc;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_profile_notify_address(uuid, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_profile_notify_address(p_profile uuid, p_purpose text)
 RETURNS text
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_profile_notify_address: system or admin only' using errcode = '42501';
  end if;
  return (
select coalesce(p.forwarding_email, p.email)
    from public.profiles p
   where p.id = p_profile
     and p_purpose in ('booking_request', 'contact_form')
     and pg_catalog.jsonb_typeof(p.blocks) = 'array'
     and exists (select 1 from pg_catalog.jsonb_array_elements(p.blocks) b
                  where b.value ->> 'kind' = p_purpose and coalesce(b.value ->> 'hidden', 'false') <> 'true')
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_reviewer_admin_id()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_reviewer_admin_id()
 RETURNS uuid
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_reviewer_admin_id: system or admin only' using errcode = '42501';
  end if;
  return (
select r.user_id from public.user_roles r where r.role::text = 'admin' order by r.user_id limit 1
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_subscriber_platform_counts()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_subscriber_platform_counts()
 RETURNS TABLE(total integer, pending integer, confirmed integer, unsubscribed integer, synced integer, failed integer)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_subscriber_platform_counts: system or admin only' using errcode = '42501';
  end if;
  return query
select count(*)::int,
         count(*) filter (where status = 'pending')::int,
         count(*) filter (where status = 'confirmed')::int,
         count(*) filter (where status = 'unsubscribed')::int,
         count(*) filter (where brevo_synced_at is not null)::int,
         count(*) filter (where brevo_error is not null)::int
    from public.profile_subscribers;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_telegram_contact_get(bigint)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_telegram_contact_get(p_chat_id bigint)
 RETURNS text
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_telegram_contact_get: system or admin only' using errcode = '42501';
  end if;
  return (
select s.phone_enc from public.telegram_verify_sessions s
   where s.chat_id = p_chat_id and s.expires_at > pg_catalog.now() limit 1
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_trust_domain_sweep(integer)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_trust_domain_sweep(p_limit integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_trust_domain_sweep: system or admin only' using errcode = '42501';
  end if;
  return (
select coalesce(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object('id', x.id, 'workspaceId', x.workspace_id, 'domain', x.domain,
           'kind', x.kind, 'nonce', x.nonce, 'failingSince', x.failing_since)), '[]'::jsonb)
    from (select a.id, a.workspace_id, a.domain, a.kind, pg_catalog.encode(c.nonce, 'hex') as nonce, a.failing_since
            from public.workspace_trust_attestations a
            join public.workspace_domain_challenges c on c.workspace_id = a.workspace_id and c.domain = a.domain
           where a.layer = 'domain' and a.status = 'active'
           order by a.last_checked_at nulls first
           limit least(greatest(coalesce(p_limit, 50), 1), 200)) x
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_weather_cache_read(text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_weather_cache_read(p_key text)
 RETURNS TABLE(state text, checked_at json)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_weather_cache_read: system or admin only' using errcode = '42501';
  end if;
  return query
select c.state, pg_catalog.to_json(c.checked_at) from public.ambient_weather_cache c
   where p_key ~ '^[0-9a-f]{64}$' and c.city_key = p_key limit 1;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_webhook_delivery_due(integer)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_webhook_delivery_due(p_limit integer)
 RETURNS TABLE(id uuid, event_type text, payload_json jsonb, attempts integer, url text, secret_ciphertext text, secret_iv text, endpoint_id uuid)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_webhook_delivery_due: system or admin only' using errcode = '42501';
  end if;
  return query
select d.id, d.event_type, d.payload_json, d.attempts, e.url, e.secret_ciphertext, e.secret_iv, e.id
    from public.webhook_deliveries d join public.webhook_endpoints e on e.id = d.endpoint_id
   where d.delivered_at is null and d.failed_at is null and d.next_attempt_at <= pg_catalog.now() and e.active
   order by d.next_attempt_at limit least(greatest(coalesce(p_limit, 50), 1), 200);
end
$function$
$mig$;
  end if;
end $mig_guard$;

-- ---------------------------------------------------------------- grants
do $mig_guard$
declare f text;
begin
  foreach f in array array[
    'public.contact_submissions_recent_count(text, integer)',
    'public.email_freeze_owner(text)',
    'public.rout_admin_email_eligible(text)',
    'public.rout_admin_permissions_of(uuid)',
    'public.rout_alias_jobs_pending(integer)',
    'public.rout_alias_queue_summary()',
    'public.rout_altcha_store_ready()',
    'public.rout_any_admin()',
    'public.rout_audit_head(date)',
    'public.rout_audit_write_system(text, uuid, text, text)',
    'public.rout_didit_usage_count()',
    'public.rout_due_sunset_accounts()',
    'public.rout_entitlement_overrides(text, uuid)',
    'public.rout_mastodon_app_get(text, text)',
    'public.rout_oauth_client_get(text)',
    'public.rout_oauth_client_secret_hash(text)',
    'public.rout_oauth_consent_active(uuid, text, text)',
    'public.rout_oauth_signing_keys_list()',
    'public.rout_profile_field_keys()',
    'public.rout_profile_notify_address(uuid, text)',
    'public.rout_reviewer_admin_id()',
    'public.rout_subscriber_platform_counts()',
    'public.rout_telegram_contact_get(bigint)',
    'public.rout_trust_domain_sweep(integer)',
    'public.rout_weather_cache_read(text)',
    'public.rout_webhook_delivery_due(integer)'
  ] loop
    if pg_catalog.to_regprocedure(f) is not null then
      execute pg_catalog.format('revoke execute on function %s from public', f);
      execute pg_catalog.format('grant execute on function %s to rout_app', f);
      if exists (select 1 from pg_catalog.pg_roles where rolname = 'rout_system') then
        execute pg_catalog.format('grant execute on function %s to rout_system', f);
      end if;
    end if;
  end loop;
end $mig_guard$;
