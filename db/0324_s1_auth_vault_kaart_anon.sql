-- 0324 — S1 read-only vervolg, domein auth/vault/kaart/anon (forward-only).
-- Classificatie van alle resterende G/C-definers staat in
-- docs/security/definer-caller-checks.md (sectie 0324); deze migratie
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
  if pg_catalog.to_regprocedure('vault_enclave.pake_login_denied(uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION vault_enclave.pake_login_denied(p_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'pake_login_denied: system or admin only' using errcode = '42501';
  end if;

  if exists (select 1 from vault_enclave.pake_handshakes h where h.id = p_id and h.outcome = 'denied') then
    perform vault_enclave.append_audit(null, 'pake_login', 'denied', 'bad_proof', null);
  end if;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('vault_enclave.pake_registered(uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION vault_enclave.pake_registered(p_auth_user_id uuid)
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'pake_registered: system or admin only' using errcode = '42501';
  end if;
  return (
select exists (select 1 from vault_enclave.pake_registrations r where r.auth_user_id = p_auth_user_id)
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('vault_enclave.pake_registration_for_login(bytea)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION vault_enclave.pake_registration_for_login(p_lookup bytea)
 RETURNS TABLE(credential_id bytea, record bytea, setup_kid bytea)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'pake_registration_for_login: system or admin only' using errcode = '42501';
  end if;
  return query
select r.credential_id, r.record, r.setup_kid from vault_enclave.pake_registrations r where r.lookup_digest = p_lookup;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('vault_enclave.pake_setup_active()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION vault_enclave.pake_setup_active()
 RETURNS TABLE(kid bytea, envelope bytea)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'pake_setup_active: system or admin only' using errcode = '42501';
  end if;
  return query
select s.kid, s.envelope from vault_enclave.pake_setups s where s.retired_at is null;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_card_design(text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_card_design(s text)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_card_design: system or admin only' using errcode = '42501';
  end if;
  return (
select cmf from public.card_designs where serial = s
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_card_frozen(text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_card_frozen(s text)
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_card_frozen: system or admin only' using errcode = '42501';
  end if;
  return (
select exists (select 1 from public.card_freezes where serial = s)
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_card_generation(uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_card_generation(u uuid)
 RETURNS integer
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and public.rout_current_user_id() is distinct from u and not public.rout_caller_is_admin() then
    raise exception 'rout_card_generation: caller mismatch' using errcode = '42501';
  end if;
  return (
select coalesce((select generation from public.rout_card_generations where user_id = u), 0)
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_card_status_by_hardware(uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_card_status_by_hardware(hid uuid)
 RETURNS text
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_card_status_by_hardware: system or admin only' using errcode = '42501';
  end if;
  return (
select case when k.status = 'active' and k.public_key is not null
    and k.key_alg in ('Ed25519','P-256') and k.card_serial is not null
    and public.rout_card_status_by_serial(k.card_serial) = 'active'
    then 'active' else 'frozen' end
  from public.physical_keys k where k.hardware_id = hid
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_card_status_by_serial(text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_card_status_by_serial(s text)
 RETURNS text
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_card_status_by_serial: system or admin only' using errcode = '42501';
  end if;
  return (
select case
    when exists(select 1 from public.card_freezes where serial = s and blocked) then 'blocked'
    when exists(select 1 from public.card_freezes where serial = s) then 'frozen'
    when exists(select 1 from public.physical_keys where card_serial = s and status <> 'active') then 'frozen'
    else 'active' end
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_onboarding_draft_get(text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_onboarding_draft_get(p_key text)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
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
    raise exception 'rout_onboarding_draft_get: caller mismatch' using errcode = '42501';
  end if;
  return (
select d.draft from public.onboarding_drafts d where public.rout_onboarding_key_ok(p_key) and d.email = p_key limit 1
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_public_owner_is_minor(uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_public_owner_is_minor(p_user_id uuid)
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_public_owner_is_minor: system or admin only' using errcode = '42501';
  end if;
  return (
select coalesce(s.g < 18, false)
    from (select greatest(
      (select u.age_floor + pg_catalog.date_part('year',
                pg_catalog.age(current_date::timestamp, u.age_floor_at::timestamp))::integer
         from public.users u where u.id = p_user_id),
      (select pg_catalog.max(n.age_floor)::integer from public.verified_identity_nullifiers n
        where n.user_id = p_user_id)) as g) s
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_user_is_minor(uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_user_is_minor(p_user_id uuid)
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_user_is_minor: system or admin only' using errcode = '42501';
  end if;
  return (
select coalesce((select u.age_floor + pg_catalog.date_part('year',
                     pg_catalog.age(current_date::timestamp, u.age_floor_at::timestamp))::integer < 16
                     from public.users u where u.id = p_user_id), false)
  );
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('vault_enclave.sdm_tap_fleet_keys()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION vault_enclave.sdm_tap_fleet_keys()
 RETURNS TABLE(fleet_id uuid, owner_user_id uuid, encrypted_payload bytea)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'sdm_tap_fleet_keys: system or admin only' using errcode = '42501';
  end if;
  return query
select f.fleet_id, f.owner_user_id, t.encrypted_payload
    from vault_enclave.sdm_fleet_keys f
    join vault_enclave.opaque_tokens t on t.token_ref = f.sdm_ref and t.owner_user_id = f.owner_user_id and t.token_type = 'sdm'
   where f.retired_at is null
   order by f.created_at desc
   limit 4;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('vault_enclave.server_key_active()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION vault_enclave.server_key_active()
 RETURNS TABLE(kid bytea, public_key bytea, wrapped_seed bytea, kek_id bytea)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'server_key_active: system or admin only' using errcode = '42501';
  end if;
  return query
select k.kid, k.public_key, k.wrapped_seed, k.kek_id from vault_enclave.server_keys k where k.retired_at is null;
end
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('vault_enclave.server_key_get(bytea)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION vault_enclave.server_key_get(p_kid bytea)
 RETURNS TABLE(kid bytea, public_key bytea, wrapped_seed bytea, kek_id bytea)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'server_key_get: system or admin only' using errcode = '42501';
  end if;
  return query
select k.kid, k.public_key, k.wrapped_seed, k.kek_id from vault_enclave.server_keys k where k.kid = p_kid;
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
    'vault_enclave.pake_login_denied(uuid)',
    'vault_enclave.pake_registered(uuid)',
    'vault_enclave.pake_registration_for_login(bytea)',
    'vault_enclave.pake_setup_active()',
    'public.rout_card_design(text)',
    'public.rout_card_frozen(text)',
    'public.rout_card_generation(uuid)',
    'public.rout_card_status_by_hardware(uuid)',
    'public.rout_card_status_by_serial(text)',
    'public.rout_onboarding_draft_get(text)',
    'public.rout_public_owner_is_minor(uuid)',
    'public.rout_user_is_minor(uuid)',
    'vault_enclave.sdm_tap_fleet_keys()',
    'vault_enclave.server_key_active()',
    'vault_enclave.server_key_get(bytea)'
  ] loop
    if pg_catalog.to_regprocedure(f) is not null then
      execute pg_catalog.format('revoke execute on function %s from public', f);
      execute pg_catalog.format('grant execute on function %s to rout_app', f);
      if exists (select 1 from pg_catalog.pg_roles where rolname = 'rout_system') then
        execute pg_catalog.format('grant execute on function %s to rout_system', f);
      end if;
    end if;
  end loop;
  -- Interne helpers: alleen andere SECURITY DEFINER-functies (owner)
  -- roepen ze aan; de app-rol heeft geen directe EXECUTE nodig.
  foreach f in array array[
    'vault_enclave.anon_ledger_append(text, text, text, bigint, bytea, bytea, bytea, bytea, bytea)',
    'vault_enclave.anon_merge_host(uuid, uuid)',
    'vault_enclave.anon_purge_host(uuid)',
    'vault_enclave.anon_retire_chain(text)',
    'vault_enclave.anon_stepup(uuid, uuid)'
  ] loop
    if pg_catalog.to_regprocedure(f) is not null then
      execute pg_catalog.format('revoke execute on function %s from public', f);
      execute pg_catalog.format('revoke execute on function %s from rout_app', f);
      if exists (select 1 from pg_catalog.pg_roles where rolname = 'rout_system') then
        execute pg_catalog.format('grant execute on function %s to rout_system', f);
      end if;
    end if;
  end loop;
end $mig_guard$;
