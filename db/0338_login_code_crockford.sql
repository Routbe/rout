-- 0338: sign-in code becomes 8-character Crockford Base32 (40 bits,
-- shown XXXX-XXXX) instead of 6 digits (~19.9 bits). Only the code
-- shape check in rout_stateless_otp_verify changes, and only for the
-- login_code kind; the fediverse kind keeps its 6-digit code, and
-- every other line of the function is byte-identical to db/0232 as
-- amended by the search_path pinning (pg_catalog, pg_temp).
--
-- Legacy shape: a 6-digit login_code is still accepted here so codes
-- issued before the deploy (15-minute TTL) keep working during
-- rollout. Shape acceptance cannot match a newly issued 8-character
-- code — verification compares hashes — so this costs no entropy;
-- the app stops issuing 6-digit codes with the same deploy.
--
-- Prepared, NOT applied: applying needs the owner's explicit akkoord
-- with the exact SQL shown first, proven backup A+C before it, and
-- migration before code (new code against a pre-0338 database would
-- issue codes the old shape check refuses). Rollback is re-applying
-- the db/0232 body; codes issued in between expire within 15 minutes
-- and the magic link itself is unaffected either way.

create or replace function public.rout_stateless_otp_verify(p_kind text, p_key text, p_code text)
returns table (outcome text, payload text, attempts_left int)
language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare
  f public.fediverse_email_otp;
  l public.login_codes;
  v_hash text;
  v_attempts int;
begin
  if p_key is null or p_key !~ '^[0-9a-f]{64}$' then
    outcome := 'missing'; return next; return;
  end if;
  if p_kind = 'login_code' then
    if p_code is null or p_code !~ '^([0-9A-HJKMNP-TV-Z]{8}|[0-9]{6})$' then
      outcome := 'wrong'; return next; return;
    end if;
  elsif p_code is null or p_code !~ '^[0-9]{6}$' then
    outcome := 'wrong'; return next; return;
  end if;
  if p_kind = 'login_code' then
    v_hash := pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p_key || ':' || p_code, 'UTF8')), 'hex');
    delete from public.login_codes c
     where c.email_hash = p_key and c.code_hash = v_hash and c.expires_at > pg_catalog.now() and c.attempts < 5
    returning * into l;
    if l.id is not null then
      outcome := 'ok'; payload := l.link; return next; return;
    end if;
    update public.login_codes c set attempts = c.attempts + 1
     where c.email_hash = p_key and c.expires_at > pg_catalog.now()
    returning c.attempts into v_attempts;
    if v_attempts is null then outcome := 'missing'; return next; return; end if;
    if v_attempts >= 5 then
      delete from public.login_codes c where c.email_hash = p_key;
      outcome := 'locked'; attempts_left := 0; return next; return;
    end if;
    outcome := 'wrong'; attempts_left := 5 - v_attempts; return next; return;
  elsif p_kind = 'fediverse' then
    select * into f from public.fediverse_email_otp o where o.pending_key = p_key for update;
    if not found then outcome := 'missing'; return next; return; end if;
    if f.locked_until is not null and f.locked_until > pg_catalog.now() then
      outcome := 'locked'; attempts_left := 0; return next; return;
    end if;
    if f.expires_at < pg_catalog.now() then outcome := 'expired'; return next; return; end if;
    v_hash := pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p_key || '|' || f.email || '|' || p_code, 'UTF8')), 'hex');
    if v_hash = f.code_hash then
      delete from public.fediverse_email_otp o where o.pending_key = p_key;
      outcome := 'ok'; payload := f.email; return next; return;
    end if;
    v_attempts := f.attempts + 1;
    update public.fediverse_email_otp o
       set attempts = v_attempts,
           locked_until = case when v_attempts >= 3 then pg_catalog.now() + interval '15 minutes' else null end
     where o.pending_key = p_key;
    outcome := case when v_attempts >= 3 then 'locked' else 'wrong' end;
    attempts_left := greatest(3 - v_attempts, 0);
    return next; return;
  end if;
  raise exception 'unknown code kind' using errcode = '22023';
end $$;

revoke all on function public.rout_stateless_otp_verify(text, text, text) from public;
grant execute on function public.rout_stateless_otp_verify(text, text, text) to rout_app;
