-- 0316 — S1 vervolg, auth/sessie (klasse I): caller-checks/token-binding
-- (forward-only). Gestapeld op 0315.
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
-- Nummering: 0316 is tentatief na 0314; hernummer bij merge als de
-- stack-volgorde wijzigt (schema-level + snapshot mee regenereren).

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_hw_record_scan(uuid, boolean)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_hw_record_scan(hid uuid, ok boolean)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin()
     and not exists (select 1 from public.physical_keys k where k.hardware_id = hid and k.user_id = public.rout_current_user_id()) then
    raise exception 'rout_hw_record_scan: caller mismatch' using errcode = '42501';
  end if;
  update public.physical_keys set last_scanned_at = now() where hardware_id = hid and ok;
  insert into public.physical_key_events (hardware_id, user_id, event)
    select hid, k.user_id, case when ok then 'verified' else 'rejected' end from public.physical_keys k where k.hardware_id = hid;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_oauth_debug_log(text, text, text, text, jsonb)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_oauth_debug_log(p_client text, p_endpoint text, p_outcome text, p_error text, p_detail jsonb)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_oauth_debug_log: system or admin only' using errcode = '42501';
  end if;
  if p_endpoint not in ('authorize', 'token', 'userinfo') or p_outcome not in ('success', 'error')
     or p_client is null or pg_catalog.length(p_client) > 100
     or pg_catalog.octet_length(coalesce(p_detail, '{}'::jsonb)::text) > 4000
     or not exists (select 1 from public.oauth_clients c where c.client_id = p_client) then
    return;
  end if;
  insert into public.oauth_debug_events (client_id, endpoint, outcome, error_code, detail)
  values (p_client, p_endpoint, p_outcome, left(p_error, 100), coalesce(p_detail, '{}'::jsonb));
  if pg_catalog.random() < 0.02 then
    delete from public.oauth_debug_events e where e.created_at < now() - interval '7 days';
  end if;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_oauth_signing_key_retire_legacy(text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_oauth_signing_key_retire_legacy(p_kid text)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_oauth_signing_key_retire_legacy: system or admin only' using errcode = '42501';
  end if;
  update public.oauth_signing_keys k set private_jwk = null, retired_at = coalesce(k.retired_at, now())
   where k.kid = p_kid and k.private_jwk is not null;
  return found;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_oauth_signing_key_rotate(text, jsonb, text, text, text, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_oauth_signing_key_rotate(p_kid text, p_public jsonb, p_sealed text, p_iv text, p_fingerprint text, p_alg text)
 RETURNS timestamp with time zone
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare v_created timestamptz;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_oauth_signing_key_rotate: system or admin only' using errcode = '42501';
  end if;
  if p_kid is null or p_public is null or p_sealed is null or p_iv is null or p_alg is distinct from 'ES256'
     or p_public ? 'd' then
    raise exception 'invalid_signing_key' using errcode = '22023';
  end if;
  insert into public.oauth_signing_keys (kid, private_jwk, public_jwk, private_jwk_sealed, private_jwk_iv, kek_fingerprint, alg)
  values (p_kid, null, p_public, p_sealed, p_iv, p_fingerprint, p_alg)
  returning created_at into v_created;
  update public.oauth_signing_keys k set retired_at = now()
   where k.retired_at is null and k.kid <> p_kid and k.created_at <= v_created;
  return v_created;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_oauth_signing_keys_wipe(text[])') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_oauth_signing_keys_wipe(p_kids text[])
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare n integer;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_oauth_signing_keys_wipe: system or admin only' using errcode = '42501';
  end if;
  update public.oauth_signing_keys k set private_jwk = null, private_jwk_sealed = null, private_jwk_iv = null
   where k.kid = any (p_kids) and (k.retired_at is not null or k.revoked_at is not null);
  get diagnostics n = row_count;
  return n;
end $function$
$mig$;
  end if;
end $mig_guard$;
