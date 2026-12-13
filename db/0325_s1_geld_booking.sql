-- 0325 — S1 read-only vervolg, domein geld/booking/commerce (forward-only).
-- Classificatie van alle resterende G/C-definers staat in
-- docs/security/definer-caller-checks.md (sectie 0325); deze migratie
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
  if pg_catalog.to_regprocedure('public.rout_booking_due_calendars(integer)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_booking_due_calendars(p_limit integer)
 RETURNS TABLE(id uuid, user_id uuid)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_booking_due_calendars: system or admin only' using errcode = '42501';
  end if;
  return query
select c.id, c.user_id from public.connected_calendars c
  where c.adapter in ('ics','caldav') and c.sync_status <> 'disconnected'
    and (c.last_synced_at is null or c.last_synced_at < now() - interval '10 minutes')
  order by c.last_synced_at nulls first limit least(greatest(p_limit, 1), 100);
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_booking_stale_hosts(uuid, interval)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_booking_stale_hosts(p_id uuid, p_max_age interval)
 RETURNS uuid[]
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_booking_stale_hosts: system or admin only' using errcode = '42501';
  end if;
  return (
select coalesce(array_agg(h.user_id order by h.user_id), '{}')
  from public.booking_event_type_hosts h
  where h.event_type_id = p_id and public.rout_booking_type_public(p_id)
    and coalesce((select max(c.computed_at) from public.availability_cache c where c.user_id = h.user_id), '-infinity') < now() - p_max_age
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_psp_tip_credential(uuid, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_psp_tip_credential(p_user uuid, p_provider text)
 RETURNS TABLE(ciphertext text, iv text, publishable_key text)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_psp_tip_credential: system or admin only' using errcode = '42501';
  end if;
  return query
select c.ciphertext, c.iv, c.publishable_key from public.psp_credentials c
   where c.user_id = p_user and c.provider = p_provider and public.rout_psp_public_owner(p_user) limit 1;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_referral_counts(uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_referral_counts(p_inviter uuid)
 RETURNS TABLE(invited integer, verified_invites integer)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and public.rout_current_user_id() is distinct from p_inviter and not public.rout_caller_is_admin() then
    raise exception 'rout_referral_counts: caller mismatch' using errcode = '42501';
  end if;
  return query
select pg_catalog.count(*)::int, (pg_catalog.count(*) filter (where r.verified))::int
    from public.referrals r where r.inviter_id = p_inviter;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_support_pending(text, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_support_pending(p_ogm text, p_ref text)
 RETURNS TABLE(id uuid, privacy_level smallint, rail text, amount_cents integer, attested boolean, handle text)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_support_pending: system or admin only' using errcode = '42501';
  end if;
  return query
select d.id, d.privacy_level, d.rail, d.amount_cents, d.attested, p.username
    from public.supporter_donations d
    left join public.profiles p on p.id = d.user_id
   where d.status = 'pending'
     and ((p_ogm is not null and d.ogm = p_ogm) or (p_ref is not null and d.provider_ref = p_ref))
   limit 1;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_vp_find(text, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_vp_find(p_reference text, p_provider_ref text)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_vp_find: system or admin only' using errcode = '42501';
  end if;
  return (
select public.rout_vp_json(v) from public.verification_payments v
   where (p_reference is not null and v.reference_code = p_reference)
      or (p_provider_ref is not null and v.provider_ref = p_provider_ref)
   order by v.created_at desc limit 1
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_vp_get(uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_vp_get(p_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_vp_get: system or admin only' using errcode = '42501';
  end if;
  return (
select public.rout_vp_json(v) from public.verification_payments v where v.id = p_id
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_vp_paid_sequence(timestamp with time zone)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_vp_paid_sequence(p_at timestamp with time zone)
 RETURNS integer
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_vp_paid_sequence: system or admin only' using errcode = '42501';
  end if;
  return (
select pg_catalog.count(*)::int from public.verification_payments where status = 'paid' and created_at <= p_at
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_vp_request_for_wallet(uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_vp_request_for_wallet(p_id uuid)
 RETURNS TABLE(nonce text, state text, dcql jsonb, status text, expires_at timestamp with time zone)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_vp_request_for_wallet: system or admin only' using errcode = '42501';
  end if;
  return query
select r.nonce, r.state, r.dcql, r.status, r.expires_at from public.oid4vp_requests r where r.id = p_id;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_vp_sepa_candidates(integer)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_vp_sepa_candidates(p_amount integer)
 RETURNS SETOF jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_vp_sepa_candidates: system or admin only' using errcode = '42501';
  end if;
  return query
select public.rout_vp_json(v) from (
    select * from public.verification_payments
     where provider = 'sepa' and status <> 'paid' order by created_at desc limit 50) v
   where v.amount_cents + coalesce(v.donation_cents, 0) = p_amount;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_workspace_owner_pro_for_life(uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_workspace_owner_pro_for_life(p_workspace uuid)
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_workspace_owner_pro_for_life: system or admin only' using errcode = '42501';
  end if;
  return (
select exists (select 1 from public.workspace_members m
                   join public.entitlement_overrides o on o.scope_type = 'user' and o.scope_id = m.user_id
                    and o.entitlement_key = 'PRO_FOR_LIFE' and o.value = 'true'
                  where m.workspace_id = p_workspace and m.role = 'owner')
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_ws_psp_tip_credential(text, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_ws_psp_tip_credential(p_slug text, p_provider text)
 RETURNS TABLE(workspace_id uuid, ciphertext text, iv text, publishable_key text)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_ws_psp_tip_credential: system or admin only' using errcode = '42501';
  end if;
  return query
select c.workspace_id, c.ciphertext, c.iv, c.publishable_key
    from public.rout_public_ws_support(p_slug) p
    join public.workspace_psp_credentials c on c.workspace_id = p.workspace_id and c.provider = p_provider
   where p_provider = any (p.providers)
   limit 1;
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
    'public.rout_booking_due_calendars(integer)',
    'public.rout_booking_stale_hosts(uuid, interval)',
    'public.rout_psp_tip_credential(uuid, text)',
    'public.rout_referral_counts(uuid)',
    'public.rout_support_pending(text, text)',
    'public.rout_vp_find(text, text)',
    'public.rout_vp_get(uuid)',
    'public.rout_vp_paid_sequence(timestamp with time zone)',
    'public.rout_vp_request_for_wallet(uuid)',
    'public.rout_vp_sepa_candidates(integer)',
    'public.rout_workspace_owner_pro_for_life(uuid)',
    'public.rout_ws_psp_tip_credential(text, text)'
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
