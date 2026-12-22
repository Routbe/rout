-- 0335: hard second-factor / mail-code lockout (zero-IP).
--
-- Audit finding this closes: Better Auth's two-factor plugin caps one
-- challenge at 5 attempts (beginAttempt) and, unconfigured, locks the
-- account after 10 failed verifications for a fixed 900 s. Nothing in
-- repo code pinned that budget, the cooldown never grows, a fresh
-- challenge re-issue resets the per-challenge window, session-bound
-- verification is not counted at all, and the e-mail login code's
-- sketch limiter failed open with no cooldown across re-issues.
--
-- This migration adds the load-bearing per-account budget in Postgres:
--   * one row per (subject, factor); subject is the Better Auth user id
--     for totp/backup/otp, or the SHA-256 of the mailbox for mail.
--     No client address, user agent or raw challenge id is stored:
--     challenge_hash is Better Auth's stored verification identifier
--     (base64url SHA-256), itself a hash.
--   * reserve-before-verify: the gateway atomically reserves one of 5
--     attempts BEFORE the code reaches the verifier, so parallel
--     guesses cannot all pass a check-then-record race. Exactly 5
--     reservations succeed; the 6th is refused pre-verifier.
--   * the 5th recorded failure invalidates the challenge rows and
--     starts an exponential per-account cooldown (60 s doubling,
--     capped at 3600 s). Re-issuing a challenge does not reset it.
--   * success deletes the row (budget and lockout level reset);
--     a lockout level decays after 24 h without a new lockout.
--   * stale reservations (verifier crash) expire with the 600 s
--     challenge lifetime, so a crash cannot lock an account forever.
--
-- Access: table closed (RLS on, no policies, revoke public/rout_app);
-- the single SECURITY DEFINER function below is the only entry. For
-- challenge-bound factors the caller must present the stored
-- verification identifier hash and it must resolve to the subject,
-- so the function cannot be aimed at an arbitrary account without
-- holding that account's live challenge (hash-bound, inventory
-- class N). Mail subjects are mailbox hashes, never addresses.
--
-- Rollout: EXPAND, apply BEFORE deploying code that calls it. The
-- gateway treats a missing function (42883/42P01) as a named degraded
-- mode and falls back to Better Auth's own caps; every other database
-- error fails closed. CODE_SCHEMA_LEVEL moves to 0335 with the code.
--
-- Voorbereid, NIET toegepast: toepassen alleen na expliciete akkoord
-- van de eigenaar, met de exacte SQL vooraf getoond. F0: geen merge,
-- geen productie-mutatie tot na de soak.

create table public.auth_attempt_lockout (
  subject text not null
    check (pg_catalog.char_length(subject) between 1 and 128
      and subject ~ '^[A-Za-z0-9._:@-]+$'
      -- Zero-IP: a subject is an account id or a mailbox hash, never
      -- an address-shaped value.
      and subject !~ '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$'
      and subject !~ ':.*:'),
  factor text not null check (factor in ('totp', 'backup', 'otp', 'mail')),
  challenge_hash text
    check (challenge_hash is null or challenge_hash ~ '^[A-Za-z0-9_-]{16,128}$'),
  reserved integer not null default 0 check (reserved between 0 and 5),
  failures integer not null default 0 check (failures between 0 and 5),
  lockouts integer not null default 0 check (lockouts >= 0),
  locked_until timestamp with time zone,
  last_locked_at timestamp with time zone,
  window_started_at timestamp with time zone not null default now(),
  updated_at timestamp with time zone not null default now(),
  primary key (subject, factor),
  check (factor <> 'mail' or subject ~ '^[0-9a-f]{64}$')
);

alter table public.auth_attempt_lockout enable row level security;
revoke all on table public.auth_attempt_lockout from public, rout_app;

create or replace function public.rout_auth_lockout(
  p_action text,
  p_factor text,
  p_subject text,
  p_challenge_hash text,
  p_invalidate_hashes text[]
)
 returns jsonb
 language plpgsql
 security definer
 set search_path = pg_catalog, pg_temp
as $function$
declare
  r public.auth_attempt_lockout;
  v_now timestamptz := pg_catalog.now();
  v_cooldown integer;
begin
  if p_action not in ('reserve', 'failure', 'success', 'release')
     or p_factor not in ('totp', 'backup', 'otp', 'mail')
     or p_subject is null
     or pg_catalog.char_length(p_subject) not between 1 and 128
     or p_subject !~ '^[A-Za-z0-9._:@-]+$'
     or p_subject ~ '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$'
     or p_subject ~ ':.*:'
     or (p_factor = 'mail' and p_subject !~ '^[0-9a-f]{64}$')
     or (p_challenge_hash is not null and p_challenge_hash !~ '^[A-Za-z0-9_-]{16,128}$')
     or (p_invalidate_hashes is not null and pg_catalog.array_length(p_invalidate_hashes, 1) > 8) then
    raise exception 'rout_auth_lockout: invalid argument' using errcode = '22023';
  end if;

  if p_action = 'success' then
    delete from public.auth_attempt_lockout
     where subject = p_subject and factor = p_factor;
    return pg_catalog.jsonb_build_object(
      'allowed', true, 'locked', false, 'retry_after', 0,
      'reserved', 0, 'failures', 0, 'lockouts', 0);
  end if;

  -- Challenge-bound reserve: the presented identifier hash must be a
  -- live verification row for exactly this subject. Holding the
  -- challenge is the credential; a forged or consumed hash reserves
  -- nothing and reveals nothing beyond "not allowed".
  if p_action = 'reserve' and p_challenge_hash is not null then
    if not exists (
      select 1 from neon_auth.verification v
       where v.identifier = p_challenge_hash
         and v.value = p_subject
         and v."expiresAt" > v_now
    ) then
      return pg_catalog.jsonb_build_object(
        'allowed', false, 'locked', false, 'retry_after', 0,
        'reserved', 0, 'failures', 0, 'lockouts', 0,
        'reason', 'challenge_invalid');
    end if;
  end if;

  insert into public.auth_attempt_lockout (subject, factor, challenge_hash)
  values (p_subject, p_factor, p_challenge_hash)
  on conflict (subject, factor) do nothing;

  -- Row lock serialises every reserve/failure/release for this
  -- account+factor: the budget arithmetic below is atomic against
  -- parallel guesses, not check-then-act.
  select * into r from public.auth_attempt_lockout
   where subject = p_subject and factor = p_factor
   for update;

  if p_action = 'reserve' then
    if r.locked_until is not null and r.locked_until > v_now then
      return pg_catalog.jsonb_build_object(
        'allowed', false, 'locked', true,
        'retry_after', pg_catalog.ceil(extract(epoch from (r.locked_until - v_now)))::integer,
        'reserved', r.reserved, 'failures', r.failures, 'lockouts', r.lockouts);
    end if;
    if r.locked_until is not null
       or r.window_started_at < v_now - interval '600 seconds' then
      -- Cooldown served, or stale reservations expired with the
      -- challenge lifetime: fresh budget, lockout level kept unless
      -- it decayed (24 h without a lockout).
      r.reserved := 0;
      r.failures := 0;
      r.locked_until := null;
      r.window_started_at := v_now;
      if r.last_locked_at is null or r.last_locked_at < v_now - interval '24 hours' then
        r.lockouts := 0;
      end if;
    end if;
    if r.reserved >= 5 then
      update public.auth_attempt_lockout
         set reserved = r.reserved, failures = r.failures,
             lockouts = r.lockouts, locked_until = r.locked_until,
             window_started_at = r.window_started_at, updated_at = v_now
       where subject = p_subject and factor = p_factor;
      return pg_catalog.jsonb_build_object(
        'allowed', false, 'locked', false,
        'retry_after', greatest(1, pg_catalog.ceil(
          extract(epoch from (r.window_started_at + interval '600 seconds' - v_now))))::integer,
        'reserved', r.reserved, 'failures', r.failures, 'lockouts', r.lockouts,
        'reason', 'budget_exhausted');
    end if;
    r.reserved := r.reserved + 1;
    update public.auth_attempt_lockout
       set reserved = r.reserved, failures = r.failures,
           lockouts = r.lockouts, locked_until = r.locked_until,
           challenge_hash = coalesce(p_challenge_hash, challenge_hash),
           window_started_at = r.window_started_at, updated_at = v_now
     where subject = p_subject and factor = p_factor;
    return pg_catalog.jsonb_build_object(
      'allowed', true, 'locked', false, 'retry_after', 0,
      'reserved', r.reserved, 'failures', r.failures, 'lockouts', r.lockouts);
  end if;

  if p_action = 'release' then
    -- Verifier never judged the code (validation/transport error):
    -- hand the reservation back, never below recorded failures.
    r.reserved := greatest(r.failures, r.reserved - 1);
    update public.auth_attempt_lockout
       set reserved = r.reserved, updated_at = v_now
     where subject = p_subject and factor = p_factor;
    return pg_catalog.jsonb_build_object(
      'allowed', true, 'locked', r.locked_until is not null and r.locked_until > v_now,
      'retry_after', 0,
      'reserved', r.reserved, 'failures', r.failures, 'lockouts', r.lockouts);
  end if;

  -- failure
  if r.locked_until is not null and r.locked_until > v_now then
    -- Already locked: parallel failures must not extend the cooldown
    -- or double-count the lockout level.
    return pg_catalog.jsonb_build_object(
      'allowed', false, 'locked', true,
      'retry_after', pg_catalog.ceil(extract(epoch from (r.locked_until - v_now)))::integer,
      'reserved', r.reserved, 'failures', r.failures, 'lockouts', r.lockouts);
  end if;
  r.failures := least(5, r.failures + 1);
  if r.failures >= 5 then
    r.lockouts := r.lockouts + 1;
    v_cooldown := least(3600, 60 * (2 ^ least(r.lockouts - 1, 6))::integer);
    r.locked_until := v_now + pg_catalog.make_interval(secs => v_cooldown);
    r.last_locked_at := v_now;
    -- Challenge invalid immediately at the 5th failure, not on a
    -- 6th attempt: delete the challenge, attempts and OTP rows.
    if p_invalidate_hashes is not null then
      delete from neon_auth.verification v
       where v.identifier = any (p_invalidate_hashes)
         and v.identifier ~ '^[A-Za-z0-9_-]{16,128}$';
    end if;
  end if;
  update public.auth_attempt_lockout
     set failures = r.failures, lockouts = r.lockouts,
         locked_until = r.locked_until, last_locked_at = r.last_locked_at,
         updated_at = v_now
   where subject = p_subject and factor = p_factor;
  return pg_catalog.jsonb_build_object(
    'allowed', r.locked_until is null,
    'locked', r.locked_until is not null,
    'retry_after', case when r.locked_until is null then 0
      else pg_catalog.ceil(extract(epoch from (r.locked_until - v_now)))::integer end,
    'reserved', r.reserved, 'failures', r.failures, 'lockouts', r.lockouts);
end $function$;

revoke all on function public.rout_auth_lockout(text, text, text, text, text[]) from public;
grant execute on function public.rout_auth_lockout(text, text, text, text, text[]) to rout_app;
do $grants$
begin
  if exists (select 1 from pg_catalog.pg_roles where rolname = 'rout_auth') then
    execute 'grant execute on function public.rout_auth_lockout(text, text, text, text, text[]) to rout_auth';
  end if;
  if exists (select 1 from pg_catalog.pg_roles where rolname = 'rout_system') then
    execute 'grant execute on function public.rout_auth_lockout(text, text, text, text, text[]) to rout_system';
  end if;
end $grants$;
