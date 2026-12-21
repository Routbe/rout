-- 0336: audit checkpoint storage through a SECURITY DEFINER function.
-- PREPARED, NOT APPLIED. Move into db/ and apply (separate owner GO,
-- after F0) BEFORE merging/deploying the code that calls it; until
-- then CODE_SCHEMA_LEVEL stays 0334 on this branch and this file is
-- only replayed by src/test/audit-checkpoint-definer-0336.test.ts.
-- Renumbered 0335 -> 0336 (2026-12-21): 0335 is #243's auth lockout;
-- merge order 0335 (#243) -> 0336 (this) -> 0337 (#249 outbox). On
-- promotion to db/ after #243 lands: CODE_SCHEMA_LEVEL 0336 and the
-- definer inventory goes 599 -> 600 (this +1, class L).
--
-- Why: createDailyCheckpoint (src/lib/audit-log.server.ts) inserted
-- directly into public.security_audit_checkpoints as rout_app, but
-- db/0149 revoked every right on that table from rout_app and RLS has
-- no policy, so the daily cron insert is denied on a correctly
-- locked-down database. The head read already goes through
-- rout_audit_head (db/0234/0323); the store now does too.
--
-- The definer does not trust the caller's head: it recomputes
-- (last_id, last_hash, row_count) for the day from
-- security_audit_logs and refuses a checkpoint that does not match,
-- so a compromised app role cannot anchor a forged chain head. A
-- conflicting existing checkpoint for the same day raises (fork
-- evidence) instead of the old silent `on conflict do nothing`;
-- an identical re-run returns 'existing' (cron retry is idempotent).
-- Member contexts are refused (system or admin only, db/0323 pattern);
-- today/future days are refused (the day must be complete, UTC).

create or replace function public.rout_audit_checkpoint_store(
  p_day date,
  p_last_id bigint,
  p_last_hash text,
  p_row_count bigint,
  p_signature text,
  p_signature_alg text,
  p_public_key text
)
returns text
language plpgsql volatile security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_id bigint;
  v_hash text;
  v_n bigint;
  v_existing public.security_audit_checkpoints%rowtype;
begin
  if public.rout_current_user_id() is not null
     and not public.rout_caller_is_admin() then
    raise exception 'rout_audit_checkpoint_store: system or admin only'
      using errcode = '42501';
  end if;
  if p_day is null or p_day >= (pg_catalog.now() at time zone 'UTC')::date then
    raise exception 'rout_audit_checkpoint_store: checkpoint day must be a complete past day (UTC)'
      using errcode = '22023';
  end if;
  if p_signature_alg is null or p_signature_alg not in ('ed25519', 'hmac-sha256') then
    raise exception 'rout_audit_checkpoint_store: signature_alg must be ed25519 or hmac-sha256'
      using errcode = '22023';
  end if;
  if p_signature_alg = 'ed25519'
     and (p_public_key is null or pg_catalog.length(p_public_key) not between 16 and 512) then
    raise exception 'rout_audit_checkpoint_store: ed25519 checkpoint requires public_key'
      using errcode = '22023';
  end if;
  if p_signature_alg = 'hmac-sha256' and p_public_key is not null then
    raise exception 'rout_audit_checkpoint_store: hmac-sha256 checkpoint carries no public_key'
      using errcode = '22023';
  end if;
  if p_signature is null or pg_catalog.length(p_signature) not between 16 and 1024
     or p_last_id is null or p_last_id < 0
     or p_row_count is null or p_row_count < 0
     or p_last_hash is null or p_last_hash !~ '^[0-9a-f]{64}$' then
    raise exception 'rout_audit_checkpoint_store: invalid checkpoint fields (last_hash must be sha256 hex)'
      using errcode = '22023';
  end if;

  -- Recompute the head for p_day exactly as rout_audit_head does;
  -- the empty head matches src/lib/audit-log.server.ts (sha256('empty')).
  select l.id, l.current_hash,
         (select pg_catalog.count(*) from public.security_audit_logs c
           where c.created_at < (p_day + 1))
    into v_id, v_hash, v_n
    from public.security_audit_logs l
   where l.created_at < (p_day + 1)
   order by l.id desc
   limit 1;
  if v_id is null then
    v_id := 0;
    v_n := 0;
    v_hash := pg_catalog.encode(
      pg_catalog.sha256(pg_catalog.convert_to('empty', 'UTF8')), 'hex');
  end if;
  if p_last_id <> v_id or p_last_hash <> v_hash or p_row_count <> v_n then
    raise exception 'rout_audit_checkpoint_store: checkpoint does not match the audit chain head for %', p_day
      using errcode = '22023';
  end if;

  select * into v_existing
    from public.security_audit_checkpoints
   where day = p_day;
  if found then
    if v_existing.last_id = p_last_id
       and v_existing.last_hash = p_last_hash
       and v_existing.row_count = p_row_count
       and v_existing.signature = p_signature
       and v_existing.signature_alg = p_signature_alg
       and v_existing.public_key is not distinct from p_public_key then
      return 'existing';
    end if;
    raise exception 'rout_audit_checkpoint_store: checkpoint conflict for % (existing checkpoint differs)', p_day
      using errcode = '23505';
  end if;

  insert into public.security_audit_checkpoints
    (day, last_id, last_hash, row_count, signature, signature_alg, public_key)
  values
    (p_day, p_last_id, p_last_hash, p_row_count, p_signature, p_signature_alg, p_public_key);
  return 'inserted';
end $$;

-- Explicit grants (AGENTS.md): app code calls it in system context;
-- PUBLIC never executes it. Neon default privileges would otherwise
-- hand EXECUTE to rout_app implicitly and leave PUBLIC ambiguous.
revoke all on function public.rout_audit_checkpoint_store(date, bigint, text, bigint, text, text, text)
  from public;
grant execute on function public.rout_audit_checkpoint_store(date, bigint, text, bigint, text, text, text)
  to rout_app;
