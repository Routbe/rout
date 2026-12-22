-- 0337: transactional audit outbox (audit §8.2).
-- Renumbered 0335 -> 0337 (2026-12-21): 0335 is #243's auth lockout
-- (live, gen29), 0336 is #248's checkpoint definer. Merge/apply order
-- 0335 -> 0336 -> 0337; rebased stacked on #248 (2026-12-22), so on
-- this branch CODE_SCHEMA_LEVEL is 0337 and the cumulative definer
-- count is 603 (520 public + 83 vault_enclave; 600 after #248 + 3).
--
-- Before: recordSecurityEvent wrote straight to the hash chain,
-- fire-and-forget, never throwing. A crash or DB error between the
-- action commit and the audit write left an action with no audit
-- trail, undetectable except as a checkpoint gap.
--
-- Now: the action enqueues into public.audit_outbox (in the same
-- transaction where the caller batches its mutation, see
-- auditEnqueueStatement), and a relay cron moves rows into the
-- hash-chained security_audit_logs. Enqueue + relay-ack are each
-- atomic; the relay is idempotent via the _outbox_id payload marker,
-- claims with FOR UPDATE SKIP LOCKED, counts attempts per row in a
-- subtransaction (so one poison row cannot roll back the batch) and
-- dead-letters after 8 attempts. The daily checkpoint refuses to sign
-- while undelivered rows remain (app side), so a stuck outbox is loud,
-- never silently checkpointed over.
--
-- Zero-IP (db/0334) holds: no ip_hash column exists here at all.
-- rout_app gets EXECUTE on the narrow definers only, no table rights.
--
-- Prepared, NOT applied: applying needs the owner's explicit akkoord
-- with the exact SQL shown first. Rollout: migration first, then code
-- (old code keeps writing the chain directly and stays valid; new code
-- against a pre-0337 database fails critical events closed).

create table public.audit_outbox (
  id uuid primary key default pg_catalog.gen_random_uuid(),
  event_type text not null check (event_type ~ '^[A-Za-z0-9_.:-]{1,80}$'),
  user_id text check (pg_catalog.length(user_id) <= 80),
  actor_id text check (pg_catalog.length(actor_id) <= 80),
  user_agent_hash text check (user_agent_hash ~ '^[0-9a-f]{1,64}$'),
  payload_json jsonb not null default '{}'::jsonb
    check (pg_catalog.octet_length(payload_json::text) <= 16384),
  created_at timestamptz not null default pg_catalog.now(),
  delivered_at timestamptz,
  attempts int not null default 0 check (attempts >= 0),
  dead_at timestamptz,
  last_error text check (pg_catalog.length(last_error) <= 500)
);
create index audit_outbox_pending_idx on public.audit_outbox (created_at)
  where delivered_at is null and dead_at is null;
alter table public.audit_outbox enable row level security;
revoke all on table public.audit_outbox from public, rout_app;

-- Enqueue: same caller rule as rout_audit_write (db/0334): a member
-- session may only audit itself; system (no context) and admins may
-- audit anyone. Validation mirrors the chain writer so a row that
-- could never be delivered is refused at enqueue, inside the caller's
-- transaction, instead of dead-lettering later.
create or replace function public.rout_audit_enqueue(
  p_event_type text, p_user text, p_actor text, p_ua_hash text, p_payload jsonb)
 returns uuid
 language plpgsql
 security definer
 set search_path = pg_catalog, pg_temp
as $function$
declare
  v_caller uuid := public.rout_current_user_id();
  v_id uuid;
begin
  if v_caller is not null and not public.rout_caller_is_admin()
     and ((p_actor is not null and p_actor <> v_caller::text)
       or (p_user is not null and p_user <> v_caller::text)) then
    raise exception 'rout_audit_enqueue: caller may only audit itself' using errcode = '42501';
  end if;
  if p_event_type is null or p_event_type !~ '^[A-Za-z0-9_.:-]{1,80}$'
     or coalesce(pg_catalog.length(p_user), 0) > 80 or coalesce(pg_catalog.length(p_actor), 0) > 80
     or (p_ua_hash is not null and p_ua_hash !~ '^[0-9a-f]{1,64}$')
     or pg_catalog.octet_length(coalesce(p_payload, '{}'::jsonb)::text) > 16384
     or coalesce(p_payload, '{}'::jsonb) ? '_outbox_id' then
    raise exception 'invalid audit entry' using errcode = '22023';
  end if;
  insert into public.audit_outbox (event_type, user_id, actor_id, user_agent_hash, payload_json)
  values (p_event_type, p_user, p_actor, p_ua_hash, coalesce(p_payload, '{}'::jsonb))
  returning id into v_id;
  return v_id;
end $function$;
revoke all on function public.rout_audit_enqueue(text, text, text, text, jsonb) from public;
grant execute on function public.rout_audit_enqueue(text, text, text, text, jsonb) to rout_app;

-- Relay: system/admin only. Claim + chain insert + ack in one
-- transaction; a second relay (or a retry after a crash between chain
-- insert and ack, which cannot split this transaction but is defended
-- anyway) sees the _outbox_id marker and only acks.
create or replace function public.rout_audit_outbox_relay(p_limit int default 200)
 returns jsonb
 language plpgsql
 security definer
 set search_path = pg_catalog, pg_temp
as $function$
declare
  v_ids uuid[];
  v_id uuid;
  v_row public.audit_outbox%rowtype;
  v_delivered int := 0;
  v_dead int := 0;
  v_failed int := 0;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_audit_outbox_relay: system or admin only' using errcode = '42501';
  end if;
  select pg_catalog.array_agg(id order by created_at) into v_ids
    from (select id, created_at from public.audit_outbox
           where delivered_at is null and dead_at is null
           order by created_at
           limit least(greatest(coalesce(p_limit, 200), 1), 500)
           for update skip locked) claimed;
  if v_ids is null then
    return pg_catalog.jsonb_build_object('delivered', 0, 'failed', 0, 'dead', 0);
  end if;
  foreach v_id in array v_ids loop
    select * into v_row from public.audit_outbox where id = v_id;
    begin
      if not exists (select 1 from public.security_audit_logs
                      where payload_json ->> '_outbox_id' = v_id::text) then
        insert into public.security_audit_logs
          (event_type, user_id, actor_id, ip_hash, user_agent_hash, payload_json, prev_hash, current_hash)
        values (v_row.event_type, v_row.user_id, v_row.actor_id, null, v_row.user_agent_hash,
                v_row.payload_json || pg_catalog.jsonb_build_object('_outbox_id', v_id::text), '', '');
      end if;
      update public.audit_outbox set delivered_at = pg_catalog.now() where id = v_id;
      v_delivered := v_delivered + 1;
    exception when others then
      update public.audit_outbox
         set attempts = attempts + 1,
             last_error = pg_catalog.left(sqlerrm, 500),
             dead_at = case when attempts + 1 >= 8 then pg_catalog.now() else dead_at end
       where id = v_id;
      v_failed := v_failed + 1;
      if v_row.attempts + 1 >= 8 then v_dead := v_dead + 1; end if;
    end;
  end loop;
  return pg_catalog.jsonb_build_object('delivered', v_delivered, 'failed', v_failed, 'dead', v_dead);
end $function$;
revoke all on function public.rout_audit_outbox_relay(int) from public;
grant execute on function public.rout_audit_outbox_relay(int) to rout_app;

-- Undelivered count (incl. dead letters) for the checkpoint gate.
create or replace function public.rout_audit_outbox_pending()
 returns bigint
 language plpgsql
 security definer
 set search_path = pg_catalog, pg_temp
as $function$
declare v_n bigint;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_audit_outbox_pending: system or admin only' using errcode = '42501';
  end if;
  select pg_catalog.count(*) into v_n from public.audit_outbox where delivered_at is null;
  return v_n;
end $function$;
revoke all on function public.rout_audit_outbox_pending() from public;
grant execute on function public.rout_audit_outbox_pending() to rout_app;
