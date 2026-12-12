-- 0315 — S1 vervolg, geld/ledger (klasse H): caller-checks/token-binding
-- (forward-only). Gestapeld op 0313 (PR #34; 0314 is gereserveerd voor 6B fase 1, PR #35).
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
-- Nummering: 0315 is tentatief na 0314; hernummer bij merge als de
-- stack-volgorde wijzigt (schema-level + snapshot mee regenereren).

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_entitlement_grant_early_verified(uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_entitlement_grant_early_verified(p_user uuid)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null
     and public.rout_current_user_id() is distinct from p_user
     and not public.rout_caller_is_admin() then
    raise exception 'rout_entitlement_grant_early_verified: caller mismatch' using errcode = '42501';
  end if;
  if not exists (select 1 from public.profiles p where p.id = p_user and p.verified) then return false; end if;
  insert into public.entitlement_overrides (scope_type, scope_id, entitlement_key, value, granted_by)
  values ('user', p_user, 'PRO_FOR_LIFE', 'true', 'early_verified_promo'),
         ('user', p_user, 'INCLUDED_PLUS_WORKSPACE', '1', 'early_verified_promo')
  on conflict (scope_type, scope_id, entitlement_key) do nothing;
  return true;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_gift_card_mark_delivered(uuid, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_gift_card_mark_delivered(p_gift uuid, p_invoice text)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin()
     and not exists (select 1 from public.gift_cards x where x.id = p_gift
                       and x.purchaser_user_id = public.rout_current_user_id()) then
    raise exception 'rout_gift_card_mark_delivered: caller mismatch' using errcode = '42501';
  end if;
  update public.gift_cards set status = 'delivered', delivered_at = pg_catalog.now(), invoice_number = p_invoice,
         updated_at = pg_catalog.now()
   where id = p_gift and status = 'paid';
  return found;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_referral_claim(uuid, uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_referral_claim(p_inviter uuid, p_invitee uuid)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare v uuid;
begin
  if public.rout_current_user_id() is not null
     and public.rout_current_user_id() is distinct from p_invitee
     and not public.rout_caller_is_admin() then
    raise exception 'rout_referral_claim: caller mismatch' using errcode = '42501';
  end if;
  if p_inviter is null or p_invitee is null or p_inviter = p_invitee then return false; end if;
  if not exists (select 1 from public.users u where u.id = p_invitee and u.created_at > pg_catalog.now() - interval '24 hours') then
    return false;
  end if;
  insert into public.referrals (inviter_id, invitee_id) values (p_inviter, p_invitee)
  on conflict (invitee_id) do nothing returning id into v;
  return v is not null;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_referral_mark_verified(uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_referral_mark_verified(p_invitee uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare v uuid;
begin
  if public.rout_current_user_id() is not null
     and public.rout_current_user_id() is distinct from p_invitee
     and not public.rout_caller_is_admin() then
    raise exception 'rout_referral_mark_verified: caller mismatch' using errcode = '42501';
  end if;
  update public.referrals set verified = true, verified_at = pg_catalog.now()
   where invitee_id = p_invitee and not verified
  returning inviter_id into v;
  return v;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_sepa_review_queue(uuid, uuid, text, text, integer, integer, text, text, numeric, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_sepa_review_queue(p_payment uuid, p_user uuid, p_reason text, p_reference text, p_amount integer, p_expected integer, p_payer_name text, p_holder_name text, p_match_score numeric, p_notes text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare v uuid;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_sepa_review_queue: system or admin only' using errcode = '42501';
  end if;
  if coalesce(p_reason, 'name_mismatch') !~ '^[a-z_]{1,40}$' or coalesce(pg_catalog.length(p_reference), 0) > 80
     or coalesce(pg_catalog.length(p_payer_name), 0) > 300 or coalesce(pg_catalog.length(p_holder_name), 0) > 300
     or coalesce(pg_catalog.length(p_notes), 0) > 2000 then
    raise exception 'invalid review' using errcode = '22023';
  end if;
  insert into public.sepa_review_queue as q
    (payment_id, user_id, reason, reference, amount_cents, expected_cents, payer_name, holder_name, match_score, notes)
  values (p_payment, p_user, coalesce(p_reason, 'name_mismatch'), p_reference, p_amount, p_expected,
          p_payer_name, p_holder_name, p_match_score, p_notes)
  on conflict (payment_id) where status = 'open' and payment_id is not null
  do update set reference = coalesce(excluded.reference, q.reference), amount_cents = excluded.amount_cents,
                payer_name = coalesce(excluded.payer_name, q.payer_name), match_score = excluded.match_score
  returning q.id into v;
  return v;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_vp_claim_paid(uuid, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_vp_claim_paid(p_id uuid, p_provider_ref text)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin()
     and not exists (select 1 from public.verification_payments x where x.id = p_id
                       and x.user_id = public.rout_current_user_id()) then
    raise exception 'rout_vp_claim_paid: caller mismatch' using errcode = '42501';
  end if;
  update public.verification_payments set status = 'paid', provider_ref = p_provider_ref, updated_at = pg_catalog.now()
   where id = p_id and status not in ('paid', 'refunded');
  return found;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_vp_end_donation(uuid)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_vp_end_donation(p_id uuid)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin()
     and not exists (select 1 from public.verification_payments x where x.id = p_id
                       and x.user_id = public.rout_current_user_id()) then
    raise exception 'rout_vp_end_donation: caller mismatch' using errcode = '42501';
  end if;
  update public.verification_payments set donation_plan = 'none', donation_cents = 0, updated_at = pg_catalog.now()
   where id = p_id;
  return found;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_vp_mark(uuid, text, text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_vp_mark(p_id uuid, p_status text, p_provider_ref text)
 RETURNS text
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare v_status text;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin()
     and not exists (select 1 from public.verification_payments x where x.id = p_id
                       and x.user_id = public.rout_current_user_id()) then
    raise exception 'rout_vp_mark: caller mismatch' using errcode = '42501';
  end if;
  if p_status not in ('processing', 'failed', 'expired', 'refunded', 'incomplete', 'pending', 'cancelled') then
    raise exception 'invalid payment status' using errcode = '22023';
  end if;
  select status into v_status from public.verification_payments where id = p_id for update;
  if not found then return 'not_found'; end if;
  if v_status = 'paid' and p_status <> 'refunded' then return 'paid'; end if;
  update public.verification_payments set status = p_status, provider_ref = coalesce(p_provider_ref, provider_ref),
         updated_at = pg_catalog.now()
   where id = p_id;
  return 'updated';
end $function$
$mig$;
  end if;
end $mig_guard$;
