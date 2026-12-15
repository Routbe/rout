-- 0334: zero-IP — client addresses nowhere in Postgres.
--
-- Audit findings this migration closes (docs/security/ZERO-IP.md):
--   * neon_auth.session."ipAddress" held the raw client address per
--     session (Better Auth default). The app now sets
--     disableIpTracking; historical values are nulled here and a CHECK
--     keeps the column null forever, whoever writes.
--   * public.upload_rate_limits keyed counters by raw client_ip
--     (unused since db/0233 closed it). Dropped.
--   * public.rate_limits + rout_rate_limit_* stored daily keyed
--     anti-abuse buckets in Postgres. Rate limiting is now volatile
--     Count-Min Sketches in process RAM (daily-rotating keyed HMAC,
--     src/lib/rate-limit-sketch.server.ts); the table and both
--     functions are dropped and rout_qa_maintenance loses its
--     rate_limits sweep (return shape unchanged).
--   * ip_hash columns on the append-only ledgers
--     (identity_disclosure_logs, identity_link_events,
--     security_audit_logs) and legacy user_sessions: the app stops
--     writing them (identity_link_events held an unkeyed SHA-256 of
--     the address, reversible by dictionary over the IPv4 space).
--     Historical ledger rows keep their hash: the hash chains commit
--     to it, and rewriting history to erase it would destroy the
--     tamper evidence the chains exist for. A NOT VALID CHECK makes
--     every new row prove ip_hash is null while exempting the
--     historical rows; user_sessions is not a ledger, so its values
--     are nulled and the CHECK is validated.
--   * rout_audit_write refuses a non-null p_ip_hash outright, so no
--     caller can reintroduce address hashes through the definer.
--
-- Deliberately kept, documented in docs/security/ZERO-IP.md:
-- oauth_clients.allowed_ips (operator-configured allowlist, not
-- visitor data), agent_sandboxes.ip_bucket / profile_visits
-- .visitor_hash / qa_trust_charges.muter_net (keyed hashes with a
-- bounded life, never an address).
--
-- Rollout: code first (sketch rate limits, disableIpTracking, null
-- ip_hash writers), then this migration. Code deployed before this
-- migration keeps working against the old schema; old code deployed
-- after it would fail its rate-limit calls closed/open per caller
-- opt-in and could not write session addresses (CHECK) — do not roll
-- back across this migration without reading ZERO-IP.md.
--
-- Voorbereid, NIET toegepast: toepassen op Neon alleen na expliciete
-- akkoord van de eigenaar, met de exacte SQL vooraf getoond.

-- ---------------------------------------------------------- sessions
update neon_auth.session set "ipAddress" = null where "ipAddress" is not null;
alter table neon_auth.session
  add constraint session_ipaddress_always_null check ("ipAddress" is null);

update public.user_sessions set ip_hash = null where ip_hash is not null;
alter table public.user_sessions
  add constraint user_sessions_ip_hash_always_null check (ip_hash is null);

-- ------------------------------------------- raw-IP and bucket tables
drop table public.upload_rate_limits;
drop function public.rout_rate_limit_check_and_increment(text, integer);
drop function public.rout_rate_limit_peek(text, integer);
drop table public.rate_limits;

-- rout_qa_maintenance without the rate_limits sweep (db/0313 body,
-- caller check and return shape unchanged).
create or replace function public.rout_qa_maintenance()
 returns jsonb
 language plpgsql
 security definer
 set search_path = pg_catalog, pg_temp
as $function$
declare
  v_abuse int; v_quar int; v_charges int; v_healed int; v_users int;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_qa_maintenance: system or admin only' using errcode = '42501';
  end if;
  update public.profile_questions set abuse_key = null, abuse_key_until = null
   where abuse_key is not null and abuse_key_until < pg_catalog.now();
  get diagnostics v_abuse = row_count;
  delete from public.profile_questions
   where is_quarantined and quarantine_reason in ('local_mute', 'global_ban')
     and created_at < pg_catalog.now() - interval '30 days';
  get diagnostics v_quar = row_count;
  delete from public.qa_trust_charges where charged_at < pg_catalog.now() - interval '90 days';
  get diagnostics v_charges = row_count;
  update public.qa_guest_trust set trust_score = least(100, trust_score + 10), updated_at = pg_catalog.now()
   where trust_score < 100 and updated_at < pg_catalog.now() - interval '7 days';
  get diagnostics v_healed = row_count;
  delete from public.qa_guest_trust where trust_score >= 100 and (ban_until is null or ban_until < pg_catalog.now());
  update public.users set trust_score = least(100, trust_score + 10), trust_healed_at = pg_catalog.now()
   where trust_score < 100 and coalesce(trust_healed_at, '-infinity'::timestamptz) < pg_catalog.now() - interval '7 days';
  get diagnostics v_users = row_count;
  return pg_catalog.jsonb_build_object('abuseKeysExpired', v_abuse, 'quarantineDeleted', v_quar,
    'chargesExpired', v_charges, 'guestsHealed', v_healed, 'usersHealed', v_users,
    'rateLimitsDeleted', 0);
end $function$;
revoke all on function public.rout_qa_maintenance() from public;
grant execute on function public.rout_qa_maintenance() to rout_app;

-- --------------------------------------------- ledger ip_hash: no new
alter table public.identity_disclosure_logs alter column ip_hash drop not null;
alter table public.identity_disclosure_logs
  drop constraint identity_disclosure_logs_ip_hash_check;
alter table public.identity_disclosure_logs
  add constraint identity_disclosure_logs_ip_hash_always_null
  check (ip_hash is null) not valid;
alter table public.identity_link_events
  add constraint identity_link_events_ip_hash_always_null
  check (ip_hash is null) not valid;
alter table public.security_audit_logs
  add constraint security_audit_logs_ip_hash_always_null
  check (ip_hash is null) not valid;

-- rout_audit_write refuses address hashes (db/0309 body otherwise).
create or replace function public.rout_audit_write(p_event_type text, p_user text, p_actor text, p_ip_hash text, p_ua_hash text, p_payload jsonb)
 returns void
 language plpgsql
 security definer
 set search_path = pg_catalog, pg_temp
as $function$
declare v_caller uuid := public.rout_current_user_id();
begin
  if p_ip_hash is not null then
    raise exception 'rout_audit_write: ip_hash is never stored (zero-IP)' using errcode = '22023';
  end if;
  if v_caller is not null and not public.rout_caller_is_admin()
     and ((p_actor is not null and p_actor <> v_caller::text)
       or (p_user is not null and p_user <> v_caller::text)) then
    raise exception 'rout_audit_write: caller may only audit itself' using errcode = '42501';
  end if;
  if p_event_type is null or p_event_type !~ '^[A-Za-z0-9_.:-]{1,80}$'
     or coalesce(pg_catalog.length(p_user), 0) > 80 or coalesce(pg_catalog.length(p_actor), 0) > 80
     or (p_ua_hash is not null and p_ua_hash !~ '^[0-9a-f]{1,64}$')
     or pg_catalog.octet_length(coalesce(p_payload, '{}'::jsonb)::text) > 16384 then
    raise exception 'invalid audit entry' using errcode = '22023';
  end if;
  insert into public.security_audit_logs (event_type, user_id, actor_id, ip_hash, user_agent_hash, payload_json, prev_hash, current_hash)
  values (p_event_type, p_user, p_actor, null, p_ua_hash, coalesce(p_payload, '{}'::jsonb), '', '');
end $function$;
revoke all on function public.rout_audit_write(text, text, text, text, text, jsonb) from public;
grant execute on function public.rout_audit_write(text, text, text, text, text, jsonb) to rout_app;
