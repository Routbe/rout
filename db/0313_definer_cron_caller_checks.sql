-- 0313 — S1 vervolg, klasse K/H: caller-check systeem-of-admin op de
-- cron/maintenance-definers (forward-only). Gestapeld op 0312.
--
-- Achtergrond: deze 11 definers schrijven over alle gebruikers heen
-- (retentie-purges, expiry-sweeps, availability-claims, transfer-scan) en
-- hadden geen caller-check: elke ingelogde sessie-context kon ze via een
-- app-laag-IDOR of SQL-injectie als rout_app direct aanroepen, bv.
-- rout_availability_claim_due om andermans jobs te claimen/verwijderen of
-- rout_audit_purge_expired om de audit-retentie te forceren. Legitieme
-- aanroepers zijn alleen cron-routes en systeem-jobs (context-loos, zie
-- src/lib/neon.ts: anoniem/cron zet geen rout.current_user_id) plus
-- retryFailedAliasJobs, dat een admin vanuit de admin-UI start. De check
-- is daarom dezelfde als 0309 voor rout_gift_card_activate: geen context
-- (systeem) of een admin; een gewone sessie wordt geweigerd.
--
-- Bewust niet in deze PR: de opportunistische purges in altcha/security-code
-- vangen de fout al af (.catch), dus een geweigerde opportunistische purge
-- breekt niets en de cron doet het werk alsnog. Bodies zijn verder
-- ongewijzigd overgenomen uit de replay-staat op main 44c2a906; alleen de
-- check bovenaan is nieuw. Rollback: vorige bodies herstellen.
-- Inventaris: docs/security/definer-inventory.md (klasse K/H).
-- Elke CREATE OR REPLACE is existence-guarded: deel-replays in tests die
-- de creërende migratie overslaan (bv. recovery-v4-0272) mogen de functie
-- niet vroegtijdig aanmaken. Op een volledige replay verandert er niets.

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_altcha_purge()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_altcha_purge()
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare n int;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_altcha_purge: system or admin only' using errcode = '42501';
  end if;
  delete from public.altcha_used where expires_at < pg_catalog.now();
  get diagnostics n = row_count;
  return n;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_audit_purge_expired()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_audit_purge_expired()
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare n int;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_audit_purge_expired: system or admin only' using errcode = '42501';
  end if;
  perform pg_catalog.set_config('rout.audit_retention', 'on', true);
  delete from public.security_audit_logs where created_at < pg_catalog.now() - interval '365 days';
  get diagnostics n = row_count;
  perform pg_catalog.set_config('rout.audit_retention', '', true);
  return n;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_booking_release_expired(integer)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_booking_release_expired(p_limit integer)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare r record; n integer := 0; m integer;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_booking_release_expired: system or admin only' using errcode = '42501';
  end if;
  for r in select id from public.bookings where status in ('held','pending_payment')
      and hold_expires_at < now() - interval '5 minutes' order by hold_expires_at limit least(greatest(p_limit, 1), 500) loop
    n := n + public.rout_booking_release_hold(r.id);
  end loop;
  delete from public.booking_holds where expires_at < now() - interval '1 minute';
  get diagnostics m = row_count;
  return n + m;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_purge_unclaimed_agent_workspaces()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_purge_unclaimed_agent_workspaces()
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare
  v_ids uuid[];
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_purge_unclaimed_agent_workspaces: system or admin only' using errcode = '42501';
  end if;
  select coalesce(array_agg(c.workspace_id), '{}') into v_ids
    from (select workspace_id from public.agent_workspace_claims
           where claimed_at is null and expires_at <= now()
           order by expires_at
           limit 500
           for update skip locked) c;
  if cardinality(v_ids) > 0 then
    delete from public.oauth_clients where workspace_id = any (v_ids);
    delete from public.tracked_qrs where workspace_id = any (v_ids);
    delete from public.bookings where workspace_id = any (v_ids);
    delete from public.workspace_transfers where workspace_id = any (v_ids);
    delete from public.workspaces where id = any (v_ids); -- drafts and claims cascade
  end if;
  -- Expired sandbox keys (and sandboxes that never created a workspace).
  delete from public.agent_sandboxes where expires_at <= now();
  return cardinality(v_ids);
end;
$function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_qa_maintenance()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_qa_maintenance()
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare
  v_abuse int; v_quar int; v_charges int; v_healed int; v_users int; v_rl int;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_qa_maintenance: system or admin only' using errcode = '42501';
  end if;
  update public.profile_questions set abuse_key = null, abuse_key_until = null
   where abuse_key is not null and abuse_key_until < now();
  get diagnostics v_abuse = row_count;
  delete from public.profile_questions
   where is_quarantined and quarantine_reason in ('local_mute', 'global_ban') and created_at < now() - interval '30 days';
  get diagnostics v_quar = row_count;
  delete from public.qa_trust_charges where charged_at < now() - interval '90 days';
  get diagnostics v_charges = row_count;
  update public.qa_guest_trust set trust_score = least(100, trust_score + 10), updated_at = now()
   where trust_score < 100 and updated_at < now() - interval '7 days';
  get diagnostics v_healed = row_count;
  delete from public.qa_guest_trust where trust_score >= 100 and (ban_until is null or ban_until < now());
  update public.users set trust_score = least(100, trust_score + 10), trust_healed_at = now()
   where trust_score < 100 and coalesce(trust_healed_at, '-infinity'::timestamptz) < now() - interval '7 days';
  get diagnostics v_users = row_count;
  delete from public.rate_limits where window_start < now() - interval '1 day';
  get diagnostics v_rl = row_count;
  return jsonb_build_object('abuseKeysExpired', v_abuse, 'quarantineDeleted', v_quar, 'chargesExpired', v_charges,
                            'guestsHealed', v_healed, 'usersHealed', v_users, 'rateLimitsDeleted', v_rl);
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_security_code_purge()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_security_code_purge()
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare n integer;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_security_code_purge: system or admin only' using errcode = '42501';
  end if;
  delete from public.security_codes
   where expires_at < now() - interval '30 minutes' or consumed_at < now() - interval '30 minutes';
  get diagnostics n = row_count;
  return n;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_trust_maintenance()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_trust_maintenance()
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare
  r record;
  v_evidence integer := 0;
  v_mandates integer := 0;
  v_entities integer := 0;
  v_domains integer := 0;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_trust_maintenance: system or admin only' using errcode = '42501';
  end if;
  for r in select x.id from public.trust_evidence_reviews x where x.status = 'pending' and x.purge_due_at <= now() for update loop
    perform public.rout_trust_evidence_close(r.id, 'expired', 'expired', null);
    v_evidence := v_evidence + 1;
  end loop;
  for r in update public.workspace_mandates m set status = 'expired', ended_at = now(), frozen_at = null, end_reason = 'expired'
            where m.status in ('active', 'frozen') and m.expires_at <= now() returning m.id, m.workspace_id loop
    perform public.rout_trust_log(r.workspace_id, r.id, 'mandate_expired', null, '{}'::jsonb);
    v_mandates := v_mandates + 1;
  end loop;
  for r in update public.workspace_trust_attestations a set status = 'expired', ended_at = now(), end_reason = 'expired'
            where a.status = 'active' and a.expires_at is not null and a.expires_at <= now() returning a.id, a.workspace_id, a.layer loop
    if r.layer = 'entity' then
      perform public.rout_trust_log(r.workspace_id, r.id, 'entity_expired', null, '{}'::jsonb);
      perform public.rout_trust_end_mandates(r.workspace_id, null, null, 'expired', 'organization_ended', null);
      v_entities := v_entities + 1;
    else
      update public.workspaces w set domain_verified_at = null where w.id = r.workspace_id;
      perform public.rout_trust_log(r.workspace_id, r.id, 'domain_lapsed', null, pg_catalog.jsonb_build_object('reason', 'expired'));
      v_domains := v_domains + 1;
    end if;
    perform public.rout_trust_entity_recompute(r.workspace_id);
  end loop;
  update public.workspace_work_emails e set status = 'failed', code_hash = null
   where e.status = 'pending' and e.code_expires_at < now() - interval '1 day';
  return pg_catalog.jsonb_build_object('evidencePurged', v_evidence, 'mandatesExpired', v_mandates,
    'entitiesExpired', v_entities, 'domainsExpired', v_domains);
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_alias_jobs_retry_failed()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_alias_jobs_retry_failed()
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare n int;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_alias_jobs_retry_failed: system or admin only' using errcode = '42501';
  end if;
  update public.alias_sync_jobs j set status = 'pending', attempts = 0, last_error = null, updated_at = pg_catalog.now()
   where j.status = 'failed';
  get diagnostics n = row_count;
  return n;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_availability_claim_due(integer)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_availability_claim_due(p_limit integer)
 RETURNS TABLE(user_id uuid, attempts integer)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_availability_claim_due: system or admin only' using errcode = '42501';
  end if;
  if p_limit is null or p_limit not between 1 and 100 then
    raise exception 'invalid limit' using errcode = '22023';
  end if;
  return query
    delete from public.availability_jobs j where j.user_id in (
      select d.user_id from public.availability_jobs d where d.run_after <= pg_catalog.now()
       order by d.run_after limit p_limit for update skip locked)
    returning j.user_id, j.attempts;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('vault_enclave.recovery_v4_expire_due()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION vault_enclave.recovery_v4_expire_due()
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare
  r record;
  n integer := 0;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'recovery_v4_expire_due: system or admin only' using errcode = '42501';
  end if;
  for r in select c.ceremony_id, c.user_id from vault_enclave.recovery_v4_ceremonies c
            where c.status = 'pending' and c.expires_at <= pg_catalog.clock_timestamp()
            order by c.expires_at limit 500 loop
    perform 1 from vault_enclave.recovery_v4_vaults v where v.user_id = r.user_id for update skip locked;
    if found then
      perform vault_enclave.recovery_v4_end(r.ceremony_id, 'aborted');
      update vault_enclave.recovery_v4_vaults set ver = ver + 1, updated_at = pg_catalog.clock_timestamp() where user_id = r.user_id;
      perform vault_enclave.append_audit(r.user_id, 'recovery_v4_expire', 'granted', 'ttl', null);
      n := n + 1;
    end if;
  end loop;
  return n;
end $function$
$mig$;
  end if;
end $mig_guard$;

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.rout_vp_transfer_scan()') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.rout_vp_transfer_scan()
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
declare v_open int; v_expired int;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_vp_transfer_scan: system or admin only' using errcode = '42501';
  end if;
  update public.verification_payments set expires_at = created_at + interval '7 days'
   where expires_at is null and status in ('pending', 'awaiting_transfer');
  update public.verification_payments set last_scanned_at = pg_catalog.now()
   where status in ('pending', 'awaiting_transfer');
  get diagnostics v_open = row_count;
  update public.verification_payments set status = 'expired', updated_at = pg_catalog.now()
   where status in ('pending', 'awaiting_transfer') and expires_at is not null and expires_at < pg_catalog.now();
  get diagnostics v_expired = row_count;
  return pg_catalog.jsonb_build_object('scanned', v_open, 'expired', v_expired);
end $function$
$mig$;
  end if;
end $mig_guard$;
