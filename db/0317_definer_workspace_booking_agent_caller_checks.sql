-- 0317 — S1 vervolg, workspace/admin + booking/agent/jobs (klasse J/K): caller-checks/token-binding
-- (forward-only). Gestapeld op 0316.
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
-- Nummering: 0317 is tentatief na 0314; hernummer bij merge als de
-- stack-volgorde wijzigt (schema-level + snapshot mee regenereren).

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_telegram_contact_forget(bigint)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_telegram_contact_forget(p_chat_id bigint)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_telegram_contact_forget: system or admin only' using errcode = '42501';
  end if;
  delete from public.telegram_verify_sessions where chat_id = p_chat_id;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_telegram_contact_remember(bigint, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_telegram_contact_remember(p_chat_id bigint, p_phone_enc text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_telegram_contact_remember: system or admin only' using errcode = '42501';
  end if;
  if p_chat_id is null or p_phone_enc is null or pg_catalog.length(p_phone_enc) not between 1 and 2000 then
    raise exception 'invalid contact' using errcode = '22023';
  end if;
  insert into public.telegram_verify_sessions (chat_id, phone_enc, expires_at)
  values (p_chat_id, p_phone_enc, pg_catalog.now() + interval '15 minutes')
  on conflict (chat_id) do update set phone_enc = excluded.phone_enc, expires_at = excluded.expires_at;
  delete from public.telegram_verify_sessions where expires_at < pg_catalog.now() - interval '1 hour';
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_trust_domain_report(uuid, boolean)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_trust_domain_report(p_id uuid, p_present boolean)
 RETURNS text
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare a public.workspace_trust_attestations%rowtype;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_trust_domain_report: system or admin only' using errcode = '42501';
  end if;
  select * into a from public.workspace_trust_attestations x where x.id = p_id and x.layer = 'domain' and x.status = 'active' for update;
  if not found or p_present is null then return 'ignored'; end if;
  if p_present then
    update public.workspace_trust_attestations x set last_checked_at = now(), failing_since = null where x.id = p_id;
    return 'ok';
  end if;
  if a.failing_since is null then
    update public.workspace_trust_attestations x set last_checked_at = now(), failing_since = now() where x.id = p_id;
    perform public.rout_trust_log(a.workspace_id, p_id, 'domain_check_failed', null, '{}'::jsonb);
    return 'failing';
  end if;
  if now() - a.failing_since < interval '72 hours' then
    update public.workspace_trust_attestations x set last_checked_at = now() where x.id = p_id;
    return 'failing';
  end if;
  update public.workspace_trust_attestations x set status = 'lapsed', ended_at = now(), end_reason = 'record_missing', last_checked_at = now()
   where x.id = p_id;
  update public.workspaces w set domain_verified_at = null where w.id = a.workspace_id and w.domain = a.domain;
  perform public.rout_trust_log(a.workspace_id, p_id, 'domain_lapsed', null, '{}'::jsonb);
  perform public.rout_trust_end_mandates(a.workspace_id, null, 'declared', 'revoked', 'domain_lapsed', null);
  perform public.rout_trust_entity_recompute(a.workspace_id);
  return 'lapsed';
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_alias_job_enqueue(uuid, text, jsonb, integer)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_alias_job_enqueue(p_user uuid, p_action text, p_payload jsonb, p_max_attempts integer)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare v_id uuid;
begin
  if public.rout_current_user_id() is not null
     and public.rout_current_user_id() is distinct from p_user
     and not public.rout_caller_is_admin() then
    raise exception 'rout_alias_job_enqueue: caller mismatch' using errcode = '42501';
  end if;
  if p_user is null or p_action not in ('provision', 'rename', 'pause', 'resume', 'delete', 'freeze')
     or pg_catalog.octet_length(coalesce(p_payload, '{}'::jsonb)::text) > 4096
     or p_max_attempts is null or p_max_attempts not between 1 and 10 then
    raise exception 'invalid alias job' using errcode = '22023';
  end if;
  insert into public.alias_sync_jobs (user_id, action, payload, max_attempts)
  values (p_user, p_action, coalesce(p_payload, '{}'::jsonb), p_max_attempts)
  returning id into v_id;
  return v_id;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_alias_job_finish(uuid, text, integer, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_alias_job_finish(p_id uuid, p_status text, p_attempts integer, p_error text)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin()
     and not exists (select 1 from public.alias_sync_jobs x where x.id = p_id
                       and x.user_id = public.rout_current_user_id()) then
    raise exception 'rout_alias_job_finish: caller mismatch' using errcode = '42501';
  end if;
  if p_status not in ('done', 'failed', 'pending') or p_attempts is null or p_attempts not between 0 and 100
     or coalesce(pg_catalog.length(p_error), 0) > 2000 then
    raise exception 'invalid alias job result' using errcode = '22023';
  end if;
  update public.alias_sync_jobs j
     set status = p_status, attempts = p_attempts, last_error = case when p_status = 'done' then null else p_error end,
         updated_at = pg_catalog.now()
   where j.id = p_id and j.status = 'pending';
  return found;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_alias_job_requeue_user(uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_alias_job_requeue_user(p_user uuid)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null
     and public.rout_current_user_id() is distinct from p_user
     and not public.rout_caller_is_admin() then
    raise exception 'rout_alias_job_requeue_user: caller mismatch' using errcode = '42501';
  end if;
  if not exists (select 1 from public.alias_sync_jobs j where j.user_id = p_user and j.status in ('failed', 'pending')) then
    return false;
  end if;
  update public.alias_sync_jobs j set status = 'pending', attempts = 0, last_error = null, updated_at = pg_catalog.now()
   where j.user_id = p_user and j.status = 'failed';
  return true;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_availability_enqueue(uuid, text, integer, boolean)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_availability_enqueue(p_user uuid, p_reason text, p_delay_seconds integer DEFAULT 0, p_replace_reason boolean DEFAULT true)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null
     and public.rout_current_user_id() is distinct from p_user
     and not public.rout_caller_is_admin() then
    raise exception 'rout_availability_enqueue: caller mismatch' using errcode = '42501';
  end if;
  if p_user is null or p_reason is null or p_reason !~ '^[a-z_]{1,40}$'
     or p_delay_seconds is null or p_delay_seconds not between 0 and 86400 then
    raise exception 'invalid availability job' using errcode = '22023';
  end if;
  insert into public.availability_jobs (user_id, reason, run_after)
  values (p_user, p_reason, pg_catalog.now() + pg_catalog.make_interval(secs => p_delay_seconds))
  on conflict (user_id) do update
    set reason = case when p_replace_reason then excluded.reason else public.availability_jobs.reason end,
        run_after = least(public.availability_jobs.run_after, excluded.run_after);
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_availability_retry(uuid, integer)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_availability_retry(p_user uuid, p_attempts integer)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null
     and public.rout_current_user_id() is distinct from p_user
     and not public.rout_caller_is_admin() then
    raise exception 'rout_availability_retry: caller mismatch' using errcode = '42501';
  end if;
  if p_user is null or p_attempts is null or p_attempts < 0 or p_attempts >= 5 then return false; end if;
  insert into public.availability_jobs (user_id, reason, run_after, attempts)
  values (p_user, 'retry', pg_catalog.now() + pg_catalog.make_interval(mins => (2 ^ p_attempts)::int), p_attempts + 1)
  on conflict (user_id) do nothing;
  return found;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_booking_release_hold(uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_booking_release_hold(p_booking uuid)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare n integer;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin()
     and not exists (select 1 from public.bookings x where x.id = p_booking
                       and x.host_user_id = public.rout_current_user_id()) then
    raise exception 'rout_booking_release_hold: caller mismatch' using errcode = '42501';
  end if;
  with u as (
    update public.bookings set status = 'cancelled', hold_expires_at = null, updated_at = now()
    where id = any(public.rout_booking_group_ids(p_booking)) and status in ('held','pending_payment')
    returning host_user_id),
  j as (
    insert into public.availability_jobs (user_id, reason) select distinct host_user_id, 'hold_released' from u
    on conflict (user_id) do update set run_after = least(public.availability_jobs.run_after, now())
    returning 1)
  select count(*) into n from u;
  return n;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_booking_request_resolve(uuid, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_booking_request_resolve(p_id uuid, p_action text)
 RETURNS TABLE(id uuid, profile_id uuid, guest_name text, guest_email text, preferred_date date, preferred_time text, guest_message text, duration_minutes integer, title text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin()
     and not exists (select 1 from public.booking_requests x where x.id = p_id
                       and x.profile_id = public.rout_current_user_id()) then
    raise exception 'rout_booking_request_resolve: caller mismatch' using errcode = '42501';
  end if;
  if p_action not in ('accept', 'decline') then
    raise exception 'invalid booking action' using errcode = '22023';
  end if;
  return query
    update public.booking_requests r
       set status = case when p_action = 'accept' then 'accepted' else 'declined' end, updated_at = pg_catalog.now()
     where r.id = p_id and r.status = 'pending'
    returning r.id, r.profile_id, r.guest_name, r.guest_email, r.preferred_date, r.preferred_time,
              r.guest_message, r.duration_minutes, r.title;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_booking_set_checkout(uuid, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_booking_set_checkout(p_booking uuid, p_session text)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin()
     and not exists (select 1 from public.bookings x where x.id = p_booking
                       and x.host_user_id = public.rout_current_user_id()) then
    raise exception 'rout_booking_set_checkout: caller mismatch' using errcode = '42501';
  end if;
  update public.bookings set stripe_checkout_session_id = p_session, updated_at = now()
  where id = p_booking and status = 'pending_payment' and stripe_checkout_session_id is null
    and p_session ~ '^cs_[A-Za-z0-9_]{8,250}$';
  if found then return true; end if;
  return null;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_forwarding_send_check(uuid, text, integer, integer, integer)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_forwarding_send_check(p_user uuid, p_recipient text, p_per_10min integer, p_per_day integer, p_per_recipient_day integer)
 RETURNS text
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare v_recipient text := pg_catalog.lower(pg_catalog.btrim(coalesce(p_recipient, ''))); r_recent int; r_daily int; r_rcpt int;
begin
  if public.rout_current_user_id() is not null
     and public.rout_current_user_id() is distinct from p_user
     and not public.rout_caller_is_admin() then
    raise exception 'rout_forwarding_send_check: caller mismatch' using errcode = '42501';
  end if;
  if p_user is null or pg_catalog.length(v_recipient) not between 3 and 320 or pg_catalog.strpos(v_recipient, '@') = 0
     or p_per_10min not between 1 and 100 or p_per_day not between 1 and 100 or p_per_recipient_day not between 1 and 100 then
    raise exception 'invalid forwarding check' using errcode = '22023';
  end if;
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('rout_fwd:' || p_user::text, 0));
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('rout_fwd_rcpt:' || v_recipient, 0));
  select pg_catalog.count(*) filter (where s.sent_at > pg_catalog.now() - interval '10 minutes'),
         pg_catalog.count(*) filter (where s.sent_at > pg_catalog.now() - interval '1 day')
    into r_recent, r_daily
    from public.forwarding_confirmation_sends s where s.user_id = p_user;
  select pg_catalog.count(*) into r_rcpt from public.forwarding_confirmation_sends s
   where pg_catalog.lower(s.recipient) = v_recipient and s.sent_at > pg_catalog.now() - interval '1 day';
  if r_recent >= p_per_10min or r_daily >= p_per_day then return 'rate_limited_user'; end if;
  if r_rcpt >= p_per_recipient_day then return 'rate_limited_recipient'; end if;
  insert into public.forwarding_confirmation_sends (user_id, recipient) values (p_user, v_recipient);
  return null;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_merge_ticket_bind(uuid, uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_merge_ticket_bind(p_ticket uuid, p_secondary uuid)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null
     and public.rout_current_user_id() is distinct from p_secondary
     and not public.rout_caller_is_admin() then
    raise exception 'rout_merge_ticket_bind: caller mismatch' using errcode = '42501';
  end if;
  update public.account_merge_tickets t set preview_user_id = p_secondary
   where t.id = p_ticket and t.used_at is null and t.expires_at > pg_catalog.now() and t.primary_user_id <> p_secondary
     and (t.preview_user_id is null or t.preview_user_id = p_secondary);
  return found;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_webhook_delivery_enqueue(uuid, text, jsonb)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_webhook_delivery_enqueue(p_owner uuid, p_event_type text, p_payload jsonb)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare n int;
begin
  if public.rout_current_user_id() is not null
     and public.rout_current_user_id() is distinct from p_owner
     and not public.rout_caller_is_admin() then
    raise exception 'rout_webhook_delivery_enqueue: caller mismatch' using errcode = '42501';
  end if;
  if p_owner is null or p_event_type is null or p_event_type !~ '^[a-z0-9_.:-]{1,80}$'
     or pg_catalog.octet_length(coalesce(p_payload, '{}'::jsonb)::text) > 65536 then
    raise exception 'invalid webhook delivery' using errcode = '22023';
  end if;
  insert into public.webhook_deliveries (endpoint_id, event_type, payload_json)
  select e.id, p_event_type, coalesce(p_payload, '{}'::jsonb) from public.webhook_endpoints e
   where e.owner_user_id = p_owner and e.active and (p_event_type = any (e.events) or pg_catalog.cardinality(e.events) = 0);
  get diagnostics n = row_count;
  return n;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_webhook_delivery_result(uuid, integer, text, integer)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_webhook_delivery_result(p_id uuid, p_http_status integer, p_outcome text, p_delay_sec integer)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare v int;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin()
     and not exists (select 1 from public.webhook_deliveries d join public.webhook_endpoints e on e.id = d.endpoint_id where d.id = p_id and e.owner_user_id = public.rout_current_user_id()) then
    raise exception 'rout_webhook_delivery_result: caller mismatch' using errcode = '42501';
  end if;
  if p_outcome not in ('delivered', 'retry', 'failed')
     or (p_outcome = 'retry' and (p_delay_sec is null or p_delay_sec not between 1 and 604800)) then
    raise exception 'invalid delivery result' using errcode = '22023';
  end if;
  update public.webhook_deliveries
     set attempts = attempts + 1, last_status = p_http_status,
         delivered_at = case when p_outcome = 'delivered' then pg_catalog.now() else delivered_at end,
         failed_at = case when p_outcome = 'failed' then pg_catalog.now() else failed_at end,
         next_attempt_at = case when p_outcome = 'retry' then pg_catalog.now() + pg_catalog.make_interval(secs => p_delay_sec)
                                else next_attempt_at end
   where id = p_id and delivered_at is null and failed_at is null
  returning attempts into v;
  return v;
end $function$
$mig$;
  end if;
end $mig_guard$;
