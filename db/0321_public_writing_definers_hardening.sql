-- 0321 — hardening van de drie publiek-schrijvende definers uit de
-- S1-verificatie (forward-only). Gestapeld op main 888e9388 (0318);
-- 0319/0320 zijn gereserveerd voor #49/#51.
--
-- Probleem (docs/security/definer-caller-checks.md, public-bound):
-- 1. signin_guard_record was een ongeauthenticeerde browser-RPC:
--    iedereen kon met alleen de identity-hash (sha256 met publieke salt
--    van een bekend e-mailadres) een slachtoffer locken (_success=false
--    in een lus) of juist een bestaande lockout wissen (_success=true).
-- 2. rout_contact_submission_finish: de inzending-UUID was de enige
--    capability; wie hem kende (log, lek) kon andermans pending
--    inzending binnen een uur op sent/failed zetten.
-- 3. rout_rate_limit_check_and_increment: wie een bucket-naam kende kon
--    andermans limiet uitputten en oude vensters van die bucket wissen.
--
-- Fix, in lagen:
-- a. Alle drie (plus de directe buren signin_guard_status,
--    rout_rate_limit_peek en rout_contact_submission_create) krijgen de
--    systeem-of-admin-guard uit 0313-0318: geen rout.current_user_id-
--    context = systeem-pad, een gewone sessie-context wordt geweigerd
--    (42501). Legitieme server-aanroepers maken hun context in de app
--    expliciet leeg; de browser-RPC-allowlist verliest signin_guard_*.
-- b. Contact-finish eist voortaan een eenmalig finish-token dat alleen
--    de create-aanroeper terugkrijgt (alleen de sha256-hash staat in de
--    DB). De UUID alleen is geen capability meer, ook niet voor een
--    context-loze rout_app-compromittering. Pending rijen van vóór deze
--    migratie hebben geen token-hash en kunnen niet meer gefinished
--    worden; ze vallen binnen een uur buiten het finish-venster.
-- c. Formaat-aanscherping: identity-hash is exact een sha256-hexdigest,
--    een rate-limit-bucket is exact "<naam>:<64 hex>" (de keyed hash uit
--    rate-limit-db.server.ts) en het venster is hooguit een dag.
-- d. rout_system krijgt EXECUTE op alle geraakte functies zodat de
--    rol-splitsing (0309) deze paden later naar rout_system kan verhuizen
--    en rout_app-EXECUTE kan intrekken (contract-stap, apart akkoord).
--    Tot dan blijft het eerlijke restrisico: een context-loze
--    rout_app-compromittering kan signin/rate-limit nog aanroepen
--    (contact-finish niet meer zonder token).
--
-- Rollback: vorige bodies/signaturen herstellen en finish_token_hash
-- laten staan (onschadelijk). Nummering: hernummer bij merge als de
-- stack-volgorde wijzigt (schema-level + snapshot mee regenereren).

-- ---------------------------------------------------------------- contact
alter table public.contact_submissions
  add column if not exists finish_token_hash text;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_contact_submission_create(text, text, text, text, text, text, text, text, text, jsonb, text, text, bigint, text)') is not null then
    execute $mig$
drop function public.rout_contact_submission_create(text, text, text, text, text, text, text, text, text, jsonb, text, text, bigint, text)
$mig$;
    execute $mig$
CREATE FUNCTION public.rout_contact_submission_create(p_name text, p_email text, p_subject text, p_message text, p_locale text, p_sender_hash text, p_portal_category text, p_category text, p_priority text, p_meta jsonb, p_attachment_key text, p_attachment_name text, p_attachment_size bigint, p_attachment_mime text)
 RETURNS TABLE(id uuid, finish_token text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare v_id uuid; v_token text;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_contact_submission_create: system or admin only' using errcode = '42501';
  end if;
  if p_name is null or pg_catalog.length(p_name) not between 1 and 100
     or p_email is null or pg_catalog.length(p_email) not between 3 and 255 or pg_catalog.strpos(p_email, '@') = 0
     or p_subject is null or pg_catalog.length(p_subject) not between 1 and 150
     or p_message is null or pg_catalog.length(p_message) not between 1 and 2000
     or p_locale not in ('nl', 'en', 'fr', 'de')
     or coalesce(pg_catalog.length(p_sender_hash), 0) > 128
     or coalesce(pg_catalog.length(p_portal_category), 0) > 40
     or coalesce(pg_catalog.length(p_category), 0) > 40
     or coalesce(pg_catalog.length(p_priority), 0) > 40
     or pg_catalog.octet_length(coalesce(p_meta, '{}'::jsonb)::text) > 4096
     or coalesce(pg_catalog.length(p_attachment_key), 0) > 300
     or coalesce(pg_catalog.length(p_attachment_name), 0) > 120
     or (p_attachment_size is not null and p_attachment_size not between 1 and 5242880)
     or (p_attachment_mime is not null and p_attachment_mime not in ('image/png', 'image/jpeg', 'text/plain', 'application/json')) then
    raise exception 'invalid contact submission' using errcode = '22023';
  end if;
  -- 256-bit eenmalig finish-token; alleen de hash wordt bewaard.
  v_token := pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
    pg_catalog.gen_random_uuid()::text || pg_catalog.gen_random_uuid()::text, 'UTF8')), 'hex');
  insert into public.contact_submissions (name, email, subject, message, locale, status, sender_hash, portal_category,
    category, priority, meta, attachment_key, attachment_name, attachment_size, attachment_mime, finish_token_hash)
  values (p_name, p_email, p_subject, p_message, p_locale, 'pending', p_sender_hash, p_portal_category,
    p_category, p_priority, p_meta, p_attachment_key, p_attachment_name, p_attachment_size, p_attachment_mime,
    pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(v_token, 'UTF8')), 'hex'))
  returning contact_submissions.id into v_id;
  return query select v_id, v_token;
end $function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_contact_submission_finish(uuid, text, text)') is not null then
    execute $mig$
drop function public.rout_contact_submission_finish(uuid, text, text)
$mig$;
  end if;
  if pg_catalog.to_regclass('public.contact_submissions') is not null then
    execute $mig$
CREATE FUNCTION public.rout_contact_submission_finish(p_id uuid, p_finish_token text, p_status text, p_error text)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_contact_submission_finish: system or admin only' using errcode = '42501';
  end if;
  if p_id is null or p_finish_token is null or p_finish_token !~ '^[0-9a-f]{64}$'
     or p_status not in ('sent', 'sent_partial', 'failed')
     or coalesce(pg_catalog.length(p_error), 0) > 1000 then
    raise exception 'invalid contact status' using errcode = '22023';
  end if;
  update public.contact_submissions s
     set status = p_status, error_detail = p_error, finish_token_hash = null
   where s.id = p_id and s.status = 'pending'
     and s.created_at > pg_catalog.now() - interval '1 hour'
     and s.finish_token_hash = pg_catalog.encode(
           pg_catalog.sha256(pg_catalog.convert_to(p_finish_token, 'UTF8')), 'hex');
  return found;
end $function$
$mig$;
  end if;
end $mig_guard$;

-- ---------------------------------------------------------------- sign-in guard
do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.signin_guard_record(text, boolean)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.signin_guard_record(_identity_hash text, _success boolean)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare r public.signin_throttle; new_failures int; lock_for interval;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'signin_guard_record: system or admin only' using errcode = '42501';
  end if;
  if _identity_hash is null or _identity_hash !~ '^[0-9a-f]{64}$' or _success is null then
    raise exception 'invalid identity hash' using errcode = '22023';
  end if;
  if _success then
    delete from public.signin_throttle where identity_hash = _identity_hash;
    return pg_catalog.jsonb_build_object('locked', false, 'retry_after', 0);
  end if;
  select * into r from public.signin_throttle where identity_hash = _identity_hash for update;
  if r.identity_hash is null or r.window_started_at < pg_catalog.now() - interval '15 minutes' then
    insert into public.signin_throttle (identity_hash, failures, window_started_at, locked_until)
    values (_identity_hash, 1, pg_catalog.now(), null)
    on conflict (identity_hash) do update
      set failures = 1, window_started_at = pg_catalog.now(), locked_until = null;
    return pg_catalog.jsonb_build_object('locked', false, 'retry_after', 0);
  end if;
  new_failures := r.failures + 1;
  lock_for := case
    when new_failures >= 10 then interval '15 minutes'
    when new_failures >= 7 then interval '5 minutes'
    when new_failures >= 5 then interval '1 minute'
    else null end;
  update public.signin_throttle
     set failures = new_failures,
         locked_until = case when lock_for is null then null else pg_catalog.now() + lock_for end
   where identity_hash = _identity_hash;
  delete from public.signin_throttle
   where window_started_at < pg_catalog.now() - interval '1 day'
     and (locked_until is null or locked_until < pg_catalog.now());
  if lock_for is null then
    return pg_catalog.jsonb_build_object('locked', false, 'retry_after', 0);
  end if;
  return pg_catalog.jsonb_build_object('locked', true,
    'retry_after', pg_catalog.ceil(extract(epoch from lock_for))::int);
end $function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.signin_guard_status(text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.signin_guard_status(_identity_hash text)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare r public.signin_throttle;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'signin_guard_status: system or admin only' using errcode = '42501';
  end if;
  if _identity_hash is null or _identity_hash !~ '^[0-9a-f]{64}$' then
    raise exception 'invalid identity hash' using errcode = '22023';
  end if;
  select * into r from public.signin_throttle where identity_hash = _identity_hash;
  if r.identity_hash is null or r.locked_until is null or r.locked_until <= pg_catalog.now() then
    return pg_catalog.jsonb_build_object('locked', false, 'retry_after', 0);
  end if;
  return pg_catalog.jsonb_build_object('locked', true,
    'retry_after', pg_catalog.greatest(1, pg_catalog.ceil(extract(epoch from (r.locked_until - pg_catalog.now())))::int));
end $function$
$mig$;
  end if;
end $mig_guard$;

-- ---------------------------------------------------------------- rate limits
do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_rate_limit_check_and_increment(text, integer)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_rate_limit_check_and_increment(p_bucket text, p_window_sec integer)
 RETURNS TABLE(hits integer, prev integer, now_ms bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare
  v_now timestamptz := pg_catalog.now();
  v_start timestamptz;
  v_hits int;
  v_prev int;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_rate_limit_check_and_increment: system or admin only' using errcode = '42501';
  end if;
  if p_bucket is null or p_bucket !~ '^[a-z][a-z0-9_-]{0,63}:[0-9a-f]{64}$'
     or p_window_sec is null or p_window_sec not between 1 and 86400 then
    raise exception 'invalid rate limit' using errcode = '22023';
  end if;
  v_start := pg_catalog.to_timestamp(pg_catalog.floor(extract(epoch from v_now) / p_window_sec) * p_window_sec);
  insert into public.rate_limits as r (bucket, window_start, hits) values (p_bucket, v_start, 1)
  on conflict (bucket, window_start) do update set hits = r.hits + 1
  returning r.hits into v_hits;
  select r.hits into v_prev from public.rate_limits r
   where r.bucket = p_bucket and r.window_start = v_start - pg_catalog.make_interval(secs => p_window_sec);
  delete from public.rate_limits r
   where r.bucket = p_bucket and r.window_start < v_start - pg_catalog.make_interval(secs => p_window_sec);
  if pg_catalog.random() < 0.02 then
    delete from public.rate_limits r
     where r.ctid = any (array(select x.ctid from public.rate_limits x
                                where x.window_start < v_now - interval '1 day' limit 500));
  end if;
  hits := v_hits;
  prev := coalesce(v_prev, 0);
  now_ms := (extract(epoch from v_now) * 1000)::bigint;
  return next;
end $function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.rout_rate_limit_peek(text, integer)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_rate_limit_peek(p_bucket text, p_since_sec integer)
 RETURNS integer
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare v int;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_rate_limit_peek: system or admin only' using errcode = '42501';
  end if;
  if p_bucket is null or p_bucket !~ '^[a-z][a-z0-9_-]{0,63}:[0-9a-f]{64}$'
     or p_since_sec is null or p_since_sec not between 1 and 172800 then
    raise exception 'invalid rate limit' using errcode = '22023';
  end if;
  select coalesce(sum(r.hits), 0)::int into v from public.rate_limits r
   where r.bucket = p_bucket and r.window_start > pg_catalog.now() - pg_catalog.make_interval(secs => p_since_sec);
  return v;
end $function$
$mig$;
  end if;
end $mig_guard$;

-- ---------------------------------------------------------------- grants
-- Nieuwe signaturen starten zonder PUBLIC; rout_app houdt EXECUTE tot de
-- rol-splitsing-contractstap, rout_system krijgt het nu al (0309-pad).
do $mig_guard$
declare f text;
begin
  foreach f in array array[
    'public.rout_contact_submission_create(text, text, text, text, text, text, text, text, text, jsonb, text, text, bigint, text)',
    'public.rout_contact_submission_finish(uuid, text, text, text)',
    'public.signin_guard_record(text, boolean)',
    'public.signin_guard_status(text)',
    'public.rout_rate_limit_check_and_increment(text, integer)',
    'public.rout_rate_limit_peek(text, integer)'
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
