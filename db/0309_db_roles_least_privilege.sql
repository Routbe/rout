-- 0309 — DB-rolscheiding S1/S2 (expand-fase, forward-only).
--
-- Achtergrond: security-audit M1/S1/S2 (2026-12-12). Drie delen:
--
-- 1. Deny-by-default voor nieuwe objecten. db/53 zette default privileges
--    zodat elke toekomstige tabel/functie automatisch DML/EXECUTE aan
--    rout_app gaf; één vergeten revoke maakte een nieuwe systeem-definer
--    direct uitvoerbaar in elke app-context. Dat wordt hier omgekeerd:
--    nieuwe objecten van de migratie-owner krijgen géén grants meer voor
--    rout_app of PUBLIC. Elke migratie moet voortaan expliciet granten wat
--    de runtime nodig heeft (het patroon dat 0283-0304 al volgen).
--    Bestaande grants blijven ongemoeid.
--
-- 2. Caller-checks op de geprioriteerde blootgestelde definers die vandaag
--    alleen op app-code vertrouwen (wallet_credit/debit,
--    rout_entitlement_redeem_plus, rout_gift_card_activate,
--    rout_audit_write 6-args) plus EXECUTE-revoke voor 7 systeem-definers zonder
--    aanroeper in app-code (booking-ledger-jobs en de vervangen
--    rout_booking_request_create). De check is:
--    geen user-context (webhook/cron/systeem), de context-gebruiker zelf,
--    of een admin. Dit sluit app-laag-IDOR (een serverfunctie die een
--    vreemde userId doorgeeft); het is géén SQL-injectie-barrière, want wie
--    SQL kan injecteren kan ook de context leegmaken. Daarvoor is de
--    rolcontractie hieronder nodig.
--
-- 3. Aparte capability-rollen rout_auth (neon_auth, Better Auth) en
--    rout_system (systeem-definers), beide NOLOGIN/NOINHERIT/NOBYPASSRLS,
--    los van rout_app. Dit is de expand-stap: de rollen en hun minimale
--    grants bestaan, de app schakelt er alleen naartoe met
--    ROUT_DB_ROLE_SPLIT=1 (src/lib/neon.ts), en rout_app houdt zijn
--    bestaande neon_auth-/systeem-grants tot de contract-migratie. Die
--    contractie kan pas als de directe neon_auth-queries in app-code
--    (108 verwijzingen op main c162d43) achter definers of de auth-rol
--    zitten; eerder revoken breekt auth. Membership gaat alleen naar de
--    sessie-login (neondb_owner op Neon), nooit naar rout_app: wie als
--    rout_app SQL injecteert mag niet zelf naar rout_auth/rout_system
--    kunnen stappen. Self-host (DATABASE_URL als rout_app-login) heeft
--    daarvoor een aparte runtime-login nodig die lid is van alle drie de
--    rollen met INHERIT FALSE; dat is Fase 5-werk, geen migratie.
--
-- Rollback: default privileges terugzetten met de GRANT-vorm uit db/53
-- sectie 5; caller-checks zijn CREATE OR REPLACE, dus de vorige bodies
-- (db/0229, 0236, 0127 en de wallet-migratie) herstellen ze; de
-- EXECUTE-revokes zijn omkeerbaar met grant execute ... to rout_app;
-- rout_auth/rout_system droppen kan zodra ROUT_DB_ROLE_SPLIT uit staat
-- (eerst grants/membership revoken). Niets hier raakt data aan.

-- 0. Fail closed, zelfde contract als db/0158: de runtime-rol mag nooit
--    geprivilegieerd zijn of objecten bezitten.
do $$
begin
  if exists (select 1 from pg_roles where rolname = 'rout_app'
             and (rolsuper or rolbypassrls or rolcreatedb or rolcreaterole or rolreplication)) then
    raise exception 'rout_app has elevated attributes; fix the role before applying 0309';
  end if;
  if exists (select 1 from pg_class c join pg_roles o on o.oid = c.relowner
             where o.rolname = 'rout_app'
               and c.relnamespace in ('public'::regnamespace, 'neon_auth'::regnamespace)) then
    raise exception 'rout_app owns relations; ownership allows ALTER/DROP';
  end if;
end $$;

-- 1. Default privileges: deny-by-default voor objecten die de
--    migratie-owner vanaf nu aanmaakt.
--    Let op de Postgres-semantiek: schema-specifieke default privileges
--    zijn additief bovenop de ingebouwde defaults, dus PUBLIC-EXECUTE op
--    nieuwe functies is alleen globaal (zonder IN SCHEMA) in te trekken;
--    een schema-specifieke revoke van PUBLIC doet aantoonbaar niets.
do $$
declare s text;
begin
  -- Globaal: vervangt de ingebouwde defaults voor deze owner.
  execute format('alter default privileges for role %I revoke execute on functions from public, rout_app', current_user);
  execute format('alter default privileges for role %I revoke usage on types from public, rout_app', current_user);
  execute format('alter default privileges for role %I revoke select, insert, update, delete on tables from public, rout_app', current_user);
  execute format('alter default privileges for role %I revoke usage, select on sequences from public, rout_app', current_user);
  -- Schema-specifiek: haalt de additieve grants uit db/53 sectie 5 weg.
  foreach s in array array['public', 'neon_auth', 'vault_enclave'] loop
    continue when not exists (select 1 from pg_namespace where nspname = s);
    execute format('alter default privileges for role %I in schema %I revoke select, insert, update, delete on tables from rout_app, public', current_user, s);
    execute format('alter default privileges for role %I in schema %I revoke usage, select on sequences from rout_app, public', current_user, s);
    execute format('alter default privileges for role %I in schema %I revoke execute on functions from rout_app, public', current_user, s);
    execute format('alter default privileges for role %I in schema %I revoke usage on types from rout_app, public', current_user, s);
  end loop;
end $$;

-- 2. Capability-rollen. NOLOGIN: er komt nooit een wachtwoord in git; de
--    sessie-login stapt er per transactie naartoe met SET LOCAL ROLE,
--    net zoals nu naar rout_app.
do $$
declare r text;
begin
  foreach r in array array['rout_auth', 'rout_system'] loop
    if not exists (select 1 from pg_roles where rolname = r) then
      execute format('create role %I nologin noinherit nosuperuser nocreatedb nocreaterole nobypassrls noreplication', r);
    else
      execute format('alter role %I nologin noinherit nosuperuser nocreatedb nocreaterole nobypassrls noreplication', r);
    end if;
    execute format('alter role %I set statement_timeout = ''15s''', r);
    execute format('alter role %I set idle_in_transaction_session_timeout = ''30s''', r);
    -- Geen search_path op de rol: de definer-lint eist pg_catalog, pg_temp
    -- voor elke search_path in een migratie, en de adapter kwalificeert
    -- neon_auth.* expliciet; de database-default volstaat.
    execute format('grant connect on database %I to %I', current_database(), r);
    execute format('revoke create, temporary on database %I from %I', current_database(), r);
  end loop;
end $$;

comment on role rout_auth is
  'Better Auth only: DML on the six neon_auth tables the adapter uses. NOLOGIN capability role, stepped into per transaction; never grant membership to rout_app.';
comment on role rout_system is
  'System SECURITY DEFINER functions only (signing keys, mastodon registrations, unused definers). NOLOGIN capability role; never grant membership to rout_app.';

-- Membership alleen voor de sessie-login op Neon (db/0154-patroon).
-- Bewust niet voor rout_app en niet voor PUBLIC.
do $$
begin
  if exists (select 1 from pg_roles where rolname = 'neondb_owner') then
    execute 'grant rout_auth to neondb_owner with inherit false, set true';
    execute 'grant rout_system to neondb_owner with inherit false, set true';
  end if;
end $$;

-- 3. rout_auth: exact de zes neon_auth-tabellen die de Better Auth-adapter
--    gebruikt (db/0154 + db/77), niets in public, geen invitation/jwks/
--    member/organization/project_config.
grant usage on schema neon_auth to rout_auth;
revoke create on schema neon_auth from rout_auth;
grant select, insert, update, delete
  on neon_auth."user", neon_auth.session, neon_auth.account,
     neon_auth.verification, neon_auth."twoFactor", neon_auth.passkey
  to rout_auth;

-- 4. rout_system: schema-usage plus EXECUTE op de systeem-definers.
--    Signing keys en mastodon-registraties houden in deze expand-fase ook
--    hun rout_app-grant (de app schakelt pas met ROUT_DB_ROLE_SPLIT=1);
--    de contract-migratie revoket rout_app daar.
grant usage on schema public to rout_system;
revoke create on schema public from rout_system;
do $$
begin
  if exists (select 1 from pg_namespace where nspname = 'vault_enclave') then
    execute 'grant usage on schema vault_enclave to rout_system';
    execute 'revoke create on schema vault_enclave from rout_system';
  end if;
end $$;

grant execute on function public.rout_oauth_signing_keys_list() to rout_system;
grant execute on function public.rout_oauth_signing_key_rotate(text, jsonb, text, text, text, text) to rout_system;
grant execute on function public.rout_oauth_signing_keys_wipe(text[]) to rout_system;
grant execute on function public.rout_oauth_signing_key_retire_legacy(text) to rout_system;
grant execute on function public.rout_mastodon_app_get(text, text) to rout_system;
grant execute on function public.rout_mastodon_app_put(text, text, text, text) to rout_system;

-- 5. Systeem-definers zonder aanroeper in app-code: de booking-ledger-
--    jobs (attest/verify/drift/pending/unsigned/attestations) horen bij
--    een systeem-aanroeper, niet bij elke app-context, en
--    rout_booking_request_create is vervangen door de sealed-inquiry-flow
--    (rout_inquiry_create_sealed) maar schrijft nog steeds gast-PII zonder
--    caller-check. EXECUTE gaat van rout_app/PUBLIC naar alleen
--    rout_system. Bewust NIET gerevoket: de anon_*-entry-points en
--    rout_admin_trust_* (caller-check via anon_caller/rout_booking_ledger_
--    caller-achtige helpers, dus de audit-telling van 366 zonder
--    caller-verwijzing overschat dit deel) en de rout_public_*-reads
--    (ontworpen als rout_app-entry-point, alleen nog niet bedraad).
revoke execute on function public.rout_booking_ledger_attest(bigint, text, text) from rout_app, public;
revoke execute on function public.rout_booking_ledger_attestations(bigint, integer) from rout_app, public;
revoke execute on function public.rout_booking_ledger_drift() from rout_app, public;
revoke execute on function public.rout_booking_ledger_pending_hosts(text, integer) from rout_app, public;
revoke execute on function public.rout_booking_ledger_unsigned(text, integer) from rout_app, public;
revoke execute on function public.rout_booking_ledger_verify() from rout_app, public;
revoke execute on function public.rout_booking_request_create(uuid, text, text, date, text, text, integer, text) from rout_app, public;

grant execute on function public.rout_booking_ledger_attest(bigint, text, text) to rout_system;
grant execute on function public.rout_booking_ledger_attestations(bigint, integer) to rout_system;
grant execute on function public.rout_booking_ledger_drift() to rout_system;
grant execute on function public.rout_booking_ledger_pending_hosts(text, integer) to rout_system;
grant execute on function public.rout_booking_ledger_unsigned(text, integer) to rout_system;
grant execute on function public.rout_booking_ledger_verify() to rout_system;
grant execute on function public.rout_booking_request_create(uuid, text, text, date, text, text, integer, text) to rout_system;

-- 6. Caller-checks. Bodies zijn ongewijzigd overgenomen uit de replay-
--    staat op main c162d43; alleen de check bovenaan is nieuw. Een
--    context-loze aanroep (Stripe-webhook, cron, systeem) blijft werken,
--    de gebruiker zelf blijft werken, een admin blijft werken; een
--    ingelogde niet-admin die een vreemde userId meegeeft wordt geweigerd.

create or replace function public.wallet_credit(_user_id uuid, _amount_cents integer, _kind text default 'topup'::text, _description text default null::text, _reference text default null::text)
 returns integer
 language plpgsql
 security definer
 set search_path = pg_catalog, pg_temp
as $function$
declare
  _balance integer;
  _caller uuid := public.rout_current_user_id();
begin
  if _caller is not null and _caller <> _user_id and not public.rout_caller_is_admin() then
    raise exception 'wallet_credit: caller may only credit itself' using errcode = '42501';
  end if;
  if _amount_cents is null or _amount_cents <= 0 then
    raise exception 'wallet_credit: amount must be positive';
  end if;
  if _kind not in ('topup', 'refund', 'adjustment') then
    raise exception 'wallet_credit: invalid kind %', _kind;
  end if;

  insert into public.wallets (user_id) values (_user_id)
  on conflict (user_id) do nothing;

  -- Rijvergrendeling: parallelle webhooks wachten netjes op elkaar.
  select balance_cents into _balance
    from public.wallets where user_id = _user_id for update;

  begin
    insert into public.wallet_transactions
      (user_id, kind, amount_cents, description, reference)
    values (_user_id, _kind, _amount_cents, _description, _reference);
  exception when unique_violation then
    -- Zelfde Stripe-referentie: al geboekt, saldo ongewijzigd.
    return _balance;
  end;

  update public.wallets
     set balance_cents = balance_cents + _amount_cents
   where user_id = _user_id
   returning balance_cents into _balance;

  return _balance;
end $function$;

create or replace function public.wallet_debit(_user_id uuid, _amount_cents integer, _description text default null::text, _reference text default null::text)
 returns integer
 language plpgsql
 security definer
 set search_path = pg_catalog, pg_temp
as $function$
declare
  _balance integer;
  _caller uuid := public.rout_current_user_id();
begin
  if _caller is not null and _caller <> _user_id and not public.rout_caller_is_admin() then
    raise exception 'wallet_debit: caller may only debit itself' using errcode = '42501';
  end if;
  if _amount_cents is null or _amount_cents <= 0 then
    raise exception 'wallet_debit: amount must be positive';
  end if;

  insert into public.wallets (user_id) values (_user_id)
  on conflict (user_id) do nothing;

  select balance_cents into _balance
    from public.wallets where user_id = _user_id for update;

  if _balance is null or _balance < _amount_cents then
    return -1; -- onvoldoende saldo; niets geboekt
  end if;

  begin
    insert into public.wallet_transactions
      (user_id, kind, amount_cents, description, reference)
    values (_user_id, 'relay_fee', -_amount_cents, _description, _reference);
  exception when unique_violation then
    return _balance; -- deze periode al afgeschreven
  end;

  update public.wallets
     set balance_cents = balance_cents - _amount_cents
   where user_id = _user_id
   returning balance_cents into _balance;

  return _balance;
end $function$;

create or replace function public.rout_entitlement_redeem_plus(p_user uuid, p_workspace uuid)
 returns text
 language plpgsql
 security definer
 set search_path = pg_catalog, pg_temp
as $function$
declare v uuid; v_caller uuid := public.rout_current_user_id();
begin
  if v_caller is not null and v_caller <> p_user and not public.rout_caller_is_admin() then
    raise exception 'rout_entitlement_redeem_plus: caller may only redeem for itself' using errcode = '42501';
  end if;
  if not exists (select 1 from public.workspace_members m
                  where m.workspace_id = p_workspace and m.user_id = p_user and m.role = 'owner') then
    return 'forbidden';
  end if;
  update public.entitlement_overrides o
     set value = ((case when o.value ~ '^[0-9]{1,6}$' then o.value::int else 0 end) - 1)::text
   where o.scope_type = 'user' and o.scope_id = p_user and o.entitlement_key = 'INCLUDED_PLUS_WORKSPACE'
     and (case when o.value ~ '^[0-9]{1,6}$' then o.value::int else 0 end) > 0
  returning o.id into v;
  if v is null then return 'no_credit'; end if;
  insert into public.entitlement_overrides (scope_type, scope_id, entitlement_key, value, granted_by)
  values ('workspace', p_workspace, 'WORKSPACE_PLAN', 'plus', 'user:' || p_user::text)
  on conflict (scope_type, scope_id, entitlement_key) do update set value = 'plus';
  return 'ok';
end $function$;

-- Gift-card-activatie komt alleen van de Stripe-webhook (geen context) of
-- een admin (admin-gift-issue); een gewone sessie mag nooit activeren.
create or replace function public.rout_gift_card_activate(p_gift uuid, p_reference text, p_max_redemptions integer, p_expires_at timestamp with time zone, p_paid_cents integer)
 returns jsonb
 language plpgsql
 security definer
 set search_path = pg_catalog, pg_temp
as $function$
declare g public.gift_cards; v_caller uuid := public.rout_current_user_id();
begin
  if v_caller is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_gift_card_activate: system or admin only' using errcode = '42501';
  end if;
  select * into g from public.gift_cards where id = p_gift for update;
  if not found then return pg_catalog.jsonb_build_object('outcome', 'not_found'); end if;
  if p_paid_cents is not null and p_paid_cents <> g.amount_cents then
    return pg_catalog.jsonb_build_object('outcome', 'amount_mismatch');
  end if;
  if coalesce(p_max_redemptions, 1) not between 1 and 10000 then
    raise exception 'invalid redemption cap' using errcode = '22023';
  end if;
  if not (g.status = 'pending'
          or (g.status = 'paid' and not exists (select 1 from public.promo_codes c where c.code = g.code))) then
    return pg_catalog.jsonb_build_object('outcome', 'duplicate');
  end if;
  update public.gift_cards
     set status = 'paid', paid_at = pg_catalog.now(),
         fulfilment_status = case when physical_delivery then 'pending_print' else fulfilment_status end,
         stripe_reference = coalesce(p_reference, stripe_reference), updated_at = pg_catalog.now()
   where id = p_gift
  returning * into g;
  insert into public.promo_codes (code, label, percent_off, amount_off_cents, max_redemptions, expires_at, active)
  values (g.code, 'Cadeaubon', 0, g.amount_cents, coalesce(p_max_redemptions, 1), p_expires_at, true)
  on conflict (code) do nothing;
  return pg_catalog.jsonb_build_object('outcome', 'activated', 'card', pg_catalog.to_jsonb(g));
end $function$;

-- Audit-forge: een ingelogde niet-admin mag alleen events over zichzelf
-- schrijven (actor en subject leeg of de caller zelf). Context-loze
-- systeem-events en admins blijven werken. recordSecurityEvent slikt
-- fouten, dus een geweigerde forge breekt nooit de actie zelf.
create or replace function public.rout_audit_write(p_event_type text, p_user text, p_actor text, p_ip_hash text, p_ua_hash text, p_payload jsonb)
 returns void
 language plpgsql
 security definer
 set search_path = pg_catalog, pg_temp
as $function$
declare v_caller uuid := public.rout_current_user_id();
begin
  if v_caller is not null and not public.rout_caller_is_admin()
     and ((p_actor is not null and p_actor <> v_caller::text)
       or (p_user is not null and p_user <> v_caller::text)) then
    raise exception 'rout_audit_write: caller may only audit itself' using errcode = '42501';
  end if;
  if p_event_type is null or p_event_type !~ '^[A-Za-z0-9_.:-]{1,80}$'
     or coalesce(pg_catalog.length(p_user), 0) > 80 or coalesce(pg_catalog.length(p_actor), 0) > 80
     or (p_ip_hash is not null and p_ip_hash !~ '^[0-9a-f]{1,64}$')
     or (p_ua_hash is not null and p_ua_hash !~ '^[0-9a-f]{1,64}$')
     or pg_catalog.octet_length(coalesce(p_payload, '{}'::jsonb)::text) > 16384 then
    raise exception 'invalid audit entry' using errcode = '22023';
  end if;
  insert into public.security_audit_logs (event_type, user_id, actor_id, ip_hash, user_agent_hash, payload_json, prev_hash, current_hash)
  values (p_event_type, p_user, p_actor, p_ip_hash, p_ua_hash, coalesce(p_payload, '{}'::jsonb), '', '');
end $function$;

-- CREATE OR REPLACE behoudt bestaande ACL's; toch expliciet vastleggen dat
-- deze vijf uitvoerbaar blijven voor de runtime (en niet voor PUBLIC).
revoke execute on function public.wallet_credit(uuid, integer, text, text, text) from public;
revoke execute on function public.wallet_debit(uuid, integer, text, text) from public;
revoke execute on function public.rout_entitlement_redeem_plus(uuid, uuid) from public;
revoke execute on function public.rout_gift_card_activate(uuid, text, integer, timestamp with time zone, integer) from public;
revoke execute on function public.rout_audit_write(text, text, text, text, text, jsonb) from public;
grant execute on function public.wallet_credit(uuid, integer, text, text, text) to rout_app;
grant execute on function public.wallet_debit(uuid, integer, text, text) to rout_app;
grant execute on function public.rout_entitlement_redeem_plus(uuid, uuid) to rout_app;
grant execute on function public.rout_gift_card_activate(uuid, text, integer, timestamp with time zone, integer) to rout_app;
grant execute on function public.rout_audit_write(text, text, text, text, text, jsonb) to rout_app;
