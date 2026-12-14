-- 0331: session binding + token-hash storage (S1/S2, session-binding audit
-- 2026-12-14). Prepared only; apply on Neon only after explicit owner
-- akkoord with this exact SQL shown first. Number 0330 stays reserved for
-- the OpenBao PR (#95): merge/apply order is 0330 before 0331, or renumber.
--
-- What changes, and why:
-- 1. neon_auth.session gains prev_token_hash + token_rotated_at for token
--    rotation with reuse detection (session-token-adapter.ts). Existing
--    raw tokens are hashed in place to the stored form the adapter layer
--    writes (sha256:<base64url digest>), so no usable session token
--    remains in the database. A check constraint pins the stored form:
--    a future code path that writes a raw token fails instead of leaking.
-- 2. The absolute session cap tightens from 90 to 30 days: the db/0306
--    trigger function is replaced (immutable absolute_expires_at, clamp
--    on every write) and existing rows are re-anchored exactly
--    (absolute_expires_at held creation + 90 days, so minus 60 days is
--    creation + 30 days, immune to the step-up createdAt reset). The
--    re-anchor UPDATEs run with that trigger disabled, inside this same
--    transaction only: while enabled it restores OLD.absolute_expires_at
--    on every UPDATE, which silently reverted the backfill in the first
--    dry-run (2026-12-14, all 41 sessions stayed at 90 days; production
--    was not touched). The 30-day function and an enabled trigger are
--    restored immediately after the backfill, still in this transaction,
--    and a fail-closed assertion proves no row kept a cap past
--    creation + 30 days before anything commits.
-- 3. neon_auth.account provider tokens are nulled: they were stored raw,
--    the app now encrypts them (account.encryptOAuthTokens), and with no
--    active members re-issuing on next sign-in is free. Password hashes
--    (credential accounts) are untouched.
-- 4. neon_auth.verification is emptied: identifiers become hashed
--    (verification.storeIdentifier), so in-flight magic links/state rows
--    (all short-lived by design) cannot resolve after the deploy anyway.
-- 5. public.session_bindings anchors each session to its creation context
--    (keyed IP-prefix hash + user-agent family) with drift state, behind
--    two caller-bound SECURITY DEFINER functions. Deny-by-default per
--    db/0309: RLS on, no table grants, explicit function grants only.
--
-- Rollout: deploy code first (hash layer + shorter lifetimes work without
-- this migration; existing sessions then need one fresh sign-in), apply
-- 0331, then set ROUT_SESSION_HARDENING=1 to switch on rotation and
-- context binding. With the flag on and this migration missing, session
-- checks fail closed. Rollback: drop the binding table/functions and the
-- two session columns, restore the db/0306 trigger body; hashed tokens
-- and nulled provider tokens do not roll back (fresh sign-in re-issues).

-- 1. Rotation columns + hash existing tokens + pin the stored form.
alter table neon_auth.session
  add column if not exists prev_token_hash text,
  add column if not exists token_rotated_at timestamptz;

update neon_auth.session
   set token = 'sha256:' || pg_catalog.translate(
         pg_catalog.rtrim(pg_catalog.encode(public.digest(token, 'sha256'), 'base64'), '='),
         '+/', '-_')
 where token !~ '^sha256:[A-Za-z0-9_-]{43}$';

alter table neon_auth.session
  drop constraint if exists session_token_stored_form,
  add constraint session_token_stored_form
    check (token ~ '^sha256:[A-Za-z0-9_-]{43}$'),
  drop constraint if exists session_prev_token_stored_form,
  add constraint session_prev_token_stored_form
    check (prev_token_hash is null or prev_token_hash ~ '^sha256:[A-Za-z0-9_-]{43}$');

create index if not exists session_prev_token_hash_idx
  on neon_auth.session (prev_token_hash)
  where prev_token_hash is not null;

-- 2. Absolute cap 90 -> 30 days (db/0306 trigger, tightened).
-- Controlled backfill: disable the immutable-cap trigger for exactly
-- these three UPDATEs. This migration runs as one transaction (the
-- rollout runner executes the whole file atomically), the ALTER takes a
-- lock that blocks concurrent session writes until commit, and the
-- trigger is recreated enabled below before the transaction can commit;
-- a failure anywhere rolls the disable back with everything else. The
-- trigger must exist (db/0306): if it does not, this fails closed
-- instead of backfilling against an unknown schema state.
alter table neon_auth.session disable trigger rout_session_absolute_cap;

update neon_auth.session
   set absolute_expires_at = absolute_expires_at - interval '60 days'
 where absolute_expires_at is not null;

update neon_auth.session
   set absolute_expires_at = "createdAt" + interval '30 days'
 where absolute_expires_at is null;

update neon_auth.session
   set "expiresAt" = least("expiresAt", absolute_expires_at)
 where "expiresAt" > absolute_expires_at;

-- Fail closed inside the transaction: no session may keep a cap past
-- creation + 30 days (1 s tolerance for clock/rounding), a null cap, or
-- an expiry past its cap. Any violation aborts the whole migration.
do $$
begin
  if exists (
    select 1 from neon_auth.session
     where absolute_expires_at is null
        or absolute_expires_at > "createdAt" + interval '30 days' + interval '1 second'
        or "expiresAt" > absolute_expires_at
  ) then
    raise exception '0331: session cap backfill left a row past creation + 30 days'
      using errcode = '23514';
  end if;
end $$;

create or replace function public.rout_session_absolute_cap() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp as $$
begin
  if tg_op = 'INSERT' then
    -- Never trust a supplied value: the cap is derived from creation time.
    new.absolute_expires_at := coalesce(new."createdAt", now()) + interval '30 days';
  else
    -- Immutable after creation (also against the step-up createdAt reset).
    new.absolute_expires_at := old.absolute_expires_at;
  end if;
  if new."expiresAt" > new.absolute_expires_at then
    new."expiresAt" := least(new."expiresAt", new.absolute_expires_at);
  end if;
  return new;
end $$;

drop trigger if exists rout_session_absolute_cap on neon_auth.session;
create trigger rout_session_absolute_cap
  before insert or update on neon_auth.session
  for each row execute function public.rout_session_absolute_cap();

-- The backfill window closes here: prove the restored trigger is the
-- enabled one before the transaction continues, so a disabled trigger
-- can never be what commits.
do $$
begin
  if not exists (
    select 1 from pg_catalog.pg_trigger
     where tgname = 'rout_session_absolute_cap'
       and tgrelid = 'neon_auth.session'::regclass
       and not tgisinternal
       and tgenabled = 'O'
  ) then
    raise exception '0331: rout_session_absolute_cap trigger not restored enabled'
      using errcode = '23514';
  end if;
end $$;

-- 3. Raw provider tokens out; encrypted re-issue on next sign-in.
update neon_auth.account
   set "accessToken" = null,
       "refreshToken" = null,
       "idToken" = null,
       "accessTokenExpiresAt" = null,
       "refreshTokenExpiresAt" = null
 where "accessToken" is not null
    or "refreshToken" is not null
    or "idToken" is not null;

-- 4. Short-lived verification rows cannot survive hashed identifiers.
delete from neon_auth.verification;

-- 5. Context-binding anchor per session, definer-only access.
create table if not exists public.session_bindings (
  session_id uuid primary key
    references neon_auth.session (id) on delete cascade,
  auth_user_id uuid not null,
  anchor_ip_hash text
    check (anchor_ip_hash is null or pg_catalog.char_length(anchor_ip_hash) between 20 and 100),
  anchor_ua_family text not null
    check (pg_catalog.char_length(anchor_ua_family) between 1 and 64),
  drift_state text not null default 'ok'
    check (drift_state in ('ok', 'soft', 'hard')),
  drift_since timestamptz,
  notified_at timestamptz,
  reanchored_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists session_bindings_auth_user_idx
  on public.session_bindings (auth_user_id);
alter table public.session_bindings enable row level security;
revoke all on table public.session_bindings from public, rout_app;

-- Caller rule for both definers: system context (no member), an admin, or
-- the member who owns the session (public.users mapped to the auth id).
-- Anything else is refused with 42501, so app-layer IDOR cannot read or
-- re-anchor another member's session binding.
create or replace function public.rout_session_binding_read(p_session_id uuid)
returns table (
  anchor_ip_hash text,
  anchor_ua_family text,
  drift_state text,
  notified_at timestamptz,
  absolute_expires_at timestamptz
)
language plpgsql
stable
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare
  v_owner uuid;
begin
  select s."userId" into v_owner from neon_auth.session s where s.id = p_session_id;
  if v_owner is null then
    return;
  end if;
  if public.rout_current_user_id() is not null
     and not public.rout_caller_is_admin()
     and not exists (
       select 1 from public.users u
        where u.id = public.rout_current_user_id()
          and coalesce(u.auth_user_id::text, u.user_metadata->>'neon_auth_id') = v_owner::text
     ) then
    raise exception 'rout_session_binding_read: session owner only' using errcode = '42501';
  end if;
  return query
    select b.anchor_ip_hash, b.anchor_ua_family, b.drift_state, b.notified_at,
           s.absolute_expires_at
      from neon_auth.session s
      left join public.session_bindings b on b.session_id = s.id
     where s.id = p_session_id;
end
$function$;

create or replace function public.rout_session_binding_write(
  p_session_id uuid,
  p_anchor_ip_hash text,
  p_anchor_ua_family text,
  p_drift_state text,
  p_reanchor boolean,
  p_mark_notified boolean
)
returns boolean
language plpgsql
volatile
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare
  v_owner uuid;
begin
  if p_drift_state not in ('ok', 'soft', 'hard')
     or p_anchor_ua_family is null
     or pg_catalog.length(p_anchor_ua_family) not between 1 and 64
     or (p_anchor_ip_hash is not null
         and pg_catalog.length(p_anchor_ip_hash) not between 20 and 100) then
    raise exception 'invalid session binding' using errcode = '22023';
  end if;
  select s."userId" into v_owner from neon_auth.session s where s.id = p_session_id;
  if v_owner is null then
    return false;
  end if;
  if public.rout_current_user_id() is not null
     and not public.rout_caller_is_admin()
     and not exists (
       select 1 from public.users u
        where u.id = public.rout_current_user_id()
          and coalesce(u.auth_user_id::text, u.user_metadata->>'neon_auth_id') = v_owner::text
     ) then
    raise exception 'rout_session_binding_write: session owner only' using errcode = '42501';
  end if;
  insert into public.session_bindings as b (
    session_id, auth_user_id, anchor_ip_hash, anchor_ua_family, drift_state,
    drift_since, notified_at, reanchored_at
  ) values (
    p_session_id, v_owner, p_anchor_ip_hash, p_anchor_ua_family, p_drift_state,
    case when p_drift_state = 'ok' then null else now() end,
    case when p_mark_notified then now() else null end,
    case when p_reanchor then now() else null end
  )
  on conflict (session_id) do update set
    anchor_ip_hash = case when p_reanchor then excluded.anchor_ip_hash else b.anchor_ip_hash end,
    anchor_ua_family = case when p_reanchor then excluded.anchor_ua_family else b.anchor_ua_family end,
    drift_state = excluded.drift_state,
    drift_since = case
      when excluded.drift_state = 'ok' then null
      when b.drift_state = 'ok' then now()
      else b.drift_since
    end,
    notified_at = case
      when p_mark_notified then now()
      when excluded.drift_state = 'ok' then null
      else b.notified_at
    end,
    reanchored_at = case when p_reanchor then now() else b.reanchored_at end,
    updated_at = now();
  return true;
end
$function$;

revoke all on function public.rout_session_binding_read(uuid) from public;
revoke all on function public.rout_session_binding_write(uuid, text, text, text, boolean, boolean) from public;
grant execute on function public.rout_session_binding_read(uuid) to rout_app;
grant execute on function public.rout_session_binding_write(uuid, text, text, text, boolean, boolean) to rout_app;
do $$
begin
  if exists (select 1 from pg_catalog.pg_roles where rolname = 'rout_system') then
    grant execute on function public.rout_session_binding_read(uuid) to rout_system;
    grant execute on function public.rout_session_binding_write(uuid, text, text, text, boolean, boolean) to rout_system;
  end if;
end $$;
