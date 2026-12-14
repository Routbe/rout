-- 0331: FAPI 2.0 gaps G6 (DPoP code binding) + G8 (refresh retry grace).
-- (G7 response_type is app-code only; see src/lib/oauth/code-binding.ts.)
--
-- G6 — Authorization Code Binding to DPoP Key (RFC 9449 §10.1):
--   oauth_auth_codes.dpop_jkt carries the thumbprint named in the
--   (PAR/JAR/plain) authorization request. issue_v3 stores it,
--   consume_v3 returns it so /token can demand a proof from exactly
--   that key. consume_v2 is redefined to REFUSE bound codes, so a
--   rolling old instance that does not know the binding can never
--   redeem one unchecked (codes live 60 s; the window is tiny and
--   fail-closed). Unbound codes are untouched.
--
-- G8 — atomic refresh rotation with a narrow idempotency retry-grace
-- (FAPI 2.0: rotation only when a retry with the old token succeeds
-- if the response was lost):
--   rotate_oauth_refresh_v4 checks the DPoP binding and the RFC 8707
--   resource BEFORE any mutation (v3 rotated first and let the app
--   check after, burning the token on a wrong-key attempt), then
--   marks the predecessor used, stamps grace_until (<= 60 s, app
--   sends 30) and stores the successor's hash plus an AES-GCM sealed
--   copy of the successor (sealed in app code, code-binding.ts; the
--   database never holds a plaintext refresh token).
--   A retry presenting the predecessor inside the grace window, for
--   the same client, with the same DPoP key, while the successor is
--   still unused and the family unrevoked, returns result 'grace'
--   with the sealed successor: idempotent, no second rotation, grace
--   not extended. A wrong/absent key inside the window is refused
--   WITHOUT revoking (an attacker holding only the old token cannot
--   DoS the legitimate retry). Any other reuse — grace expired, or
--   successor already used — revokes the whole family and its access
--   tokens immediately, in the same transaction.
--   The sealed copy is wiped when the successor rotates, when grace
--   expires and the family is next touched, and on revocation.
--
-- Expand order: code deployed before this migration keeps working —
-- unbound codes use issue/consume v2 (consume falls back on 42883,
-- safe because issue_v3/consume_v3 land together here, so no bound
-- code can exist before both do) and refresh falls back to v3 (no
-- grace, today's behaviour). A dpop_jkt authorization request before
-- this migration fails closed at issuance, never silently unbound.
-- No new table; three new SECURITY DEFINER functions + one redefined,
-- grants restated explicitly (db/0309 deny-by-default regime).
--
-- Voorbereid, NIET toegepast: toepassen op Neon alleen na expliciete
-- akkoord van de eigenaar, met de exacte SQL vooraf getoond.

alter table public.oauth_auth_codes
  add column if not exists dpop_jkt text
    check (dpop_jkt is null or dpop_jkt ~ '^[A-Za-z0-9_-]{43}$');

alter table public.oauth_refresh_tokens
  add column if not exists successor_hash text
    check (successor_hash is null or pg_catalog.char_length(successor_hash) between 20 and 100),
  add column if not exists successor_sealed text
    check (successor_sealed is null or pg_catalog.char_length(successor_sealed) <= 1024),
  add column if not exists grace_until timestamp with time zone;

-- ------------------------------------------------------------- code v3
create or replace function public.rout_oauth_code_issue_v3(
  p_code_hash text, p_client text, p_redirect text, p_scopes text[],
  p_challenge text, p_nonce text, p_acr text, p_rich boolean,
  p_ttl_seconds integer, p_resource text, p_dpop_jkt text)
returns boolean
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare v_user uuid := public.rout_current_user_id();
begin
  if v_user is null then raise exception 'forbidden' using errcode = '42501'; end if;
  if p_code_hash is null or pg_catalog.length(p_code_hash) not between 20 and 200 then return false; end if;
  if p_resource is not null and pg_catalog.length(p_resource) > 300 then return false; end if;
  if p_dpop_jkt is null or p_dpop_jkt !~ '^[A-Za-z0-9_-]{43}$' then return false; end if;
  if not exists (select 1 from public.oauth_clients c where c.client_id = p_client and c.status = 'active'
                   and p_redirect = any (c.redirect_uris)) then
    return false;
  end if;
  insert into public.oauth_auth_codes (code_hash, client_id, user_id, redirect_uri, scopes, code_challenge,
    nonce, expires_at, acr, rich_identity, resource, dpop_jkt)
  values (p_code_hash, p_client, v_user, p_redirect, coalesce(p_scopes, '{}'), coalesce(p_challenge, ''),
    p_nonce, now() + pg_catalog.make_interval(secs => least(greatest(coalesce(p_ttl_seconds, 60), 1), 600)),
    p_acr, coalesce(p_rich, false), p_resource, p_dpop_jkt);
  return true;
end $function$;
revoke all on function public.rout_oauth_code_issue_v3(text, text, text, text[], text, text, text, boolean, integer, text, text) from public;
grant execute on function public.rout_oauth_code_issue_v3(text, text, text, text[], text, text, text, boolean, integer, text, text) to rout_app;

create or replace function public.rout_oauth_code_consume_v3(
  p_code_hash text, p_client text, p_redirect text, p_verifier text)
returns table(result text, user_id uuid, scopes text[], nonce text, acr text,
              auth_time timestamp with time zone, rich_identity boolean,
              redirect_uri text, has_pkce boolean, resource text, dpop_jkt text)
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare r public.oauth_auth_codes%rowtype;
begin
  update public.oauth_auth_codes c set consumed_at = now()
   where c.code_hash = p_code_hash and c.consumed_at is null and c.expires_at > now()
  returning c.* into r;
  if not found then
    return query select 'invalid'::text, null::uuid, null::text[], null::text, null::text, null::timestamptz, null::boolean, null::text, null::boolean, null::text, null::text;
    return;
  end if;
  if r.client_id is distinct from p_client then
    return query select 'client_mismatch'::text, null::uuid, null::text[], null::text, null::text, null::timestamptz, null::boolean, null::text, null::boolean, null::text, null::text;
    return;
  end if;
  if r.redirect_uri is distinct from p_redirect then
    return query select 'redirect_mismatch'::text, null::uuid, null::text[], null::text, null::text, null::timestamptz, null::boolean, r.redirect_uri, null::boolean, null::text, null::text;
    return;
  end if;
  if coalesce(r.code_challenge, '') <> '' then
    if coalesce(p_verifier, '') = '' then
      return query select 'pkce_missing'::text, null::uuid, null::text[], null::text, null::text, null::timestamptz, null::boolean, null::text, true, null::text, null::text;
      return;
    end if;
    if public.rout_oauth_b64url_sha256(p_verifier) <> r.code_challenge then
      return query select 'pkce_failed'::text, null::uuid, null::text[], null::text, null::text, null::timestamptz, null::boolean, null::text, true, null::text, null::text;
      return;
    end if;
  end if;
  return query select 'ok'::text, r.user_id, r.scopes, r.nonce, r.acr, r.auth_time, r.rich_identity, r.redirect_uri,
    coalesce(r.code_challenge, '') <> '', r.resource, r.dpop_jkt;
end $function$;
revoke all on function public.rout_oauth_code_consume_v3(text, text, text, text) from public;
grant execute on function public.rout_oauth_code_consume_v3(text, text, text, text) to rout_app;

-- consume_v2 redefined: identical to db/0319 except a DPoP-bound code
-- is refused ('dpop_bound', which old app code maps to invalid_grant).
-- A rolling pre-G6 instance therefore cannot redeem a bound code
-- without the key check; unbound codes behave exactly as before.
create or replace function public.rout_oauth_code_consume_v2(
  p_code_hash text, p_client text, p_redirect text, p_verifier text)
returns table(result text, user_id uuid, scopes text[], nonce text, acr text,
              auth_time timestamp with time zone, rich_identity boolean,
              redirect_uri text, has_pkce boolean, resource text)
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare r public.oauth_auth_codes%rowtype;
begin
  update public.oauth_auth_codes c set consumed_at = now()
   where c.code_hash = p_code_hash and c.consumed_at is null and c.expires_at > now()
  returning c.* into r;
  if not found then
    return query select 'invalid'::text, null::uuid, null::text[], null::text, null::text, null::timestamptz, null::boolean, null::text, null::boolean, null::text;
    return;
  end if;
  if r.dpop_jkt is not null then
    return query select 'dpop_bound'::text, null::uuid, null::text[], null::text, null::text, null::timestamptz, null::boolean, null::text, null::boolean, null::text;
    return;
  end if;
  if r.client_id is distinct from p_client then
    return query select 'client_mismatch'::text, null::uuid, null::text[], null::text, null::text, null::timestamptz, null::boolean, null::text, null::boolean, null::text;
    return;
  end if;
  if r.redirect_uri is distinct from p_redirect then
    return query select 'redirect_mismatch'::text, null::uuid, null::text[], null::text, null::text, null::timestamptz, null::boolean, r.redirect_uri, null::boolean, null::text;
    return;
  end if;
  if coalesce(r.code_challenge, '') <> '' then
    if coalesce(p_verifier, '') = '' then
      return query select 'pkce_missing'::text, null::uuid, null::text[], null::text, null::text, null::timestamptz, null::boolean, null::text, true, null::text;
      return;
    end if;
    if public.rout_oauth_b64url_sha256(p_verifier) <> r.code_challenge then
      return query select 'pkce_failed'::text, null::uuid, null::text[], null::text, null::text, null::timestamptz, null::boolean, null::text, true, null::text;
      return;
    end if;
  end if;
  return query select 'ok'::text, r.user_id, r.scopes, r.nonce, r.acr, r.auth_time, r.rich_identity, r.redirect_uri,
    coalesce(r.code_challenge, '') <> '', r.resource;
end $function$;
revoke all on function public.rout_oauth_code_consume_v2(text, text, text, text) from public;
grant execute on function public.rout_oauth_code_consume_v2(text, text, text, text) to rout_app;

-- ------------------------------------------------- refresh rotation v4
create or replace function public.rotate_oauth_refresh_v4(
  old_hash text, target_client text, new_hash text, new_sealed text,
  presented_jkt text, presented_resource text, grace_seconds integer)
returns table(result text, user_id uuid, subject text, scopes text[], family_id uuid,
              auth_time timestamp with time zone, acr text, resource text, dpop_jkt text,
              successor_hash text, successor_sealed text)
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare
  old public.oauth_refresh_tokens%rowtype;
  succ public.oauth_refresh_tokens%rowtype;
  v_grace integer := least(greatest(coalesce(grace_seconds, 0), 0), 60);
begin
  if old_hash is null or pg_catalog.length(old_hash) not between 20 and 100
     or new_hash is null or pg_catalog.length(new_hash) not between 20 and 100
     or (new_sealed is not null and pg_catalog.length(new_sealed) > 1024)
     or (presented_jkt is not null and presented_jkt !~ '^[A-Za-z0-9_-]{43}$')
     or (presented_resource is not null and pg_catalog.length(presented_resource) > 300) then
    return query select 'invalid'::text, null::uuid, null::text, null::text[], null::uuid, null::timestamptz, null::text, null::text, null::text, null::text, null::text;
    return;
  end if;
  select * into old from public.oauth_refresh_tokens t
   where t.token_hash = old_hash and t.client_id = target_client for update;
  if not found then
    return query select 'invalid'::text, null::uuid, null::text, null::text[], null::uuid, null::timestamptz, null::text, null::text, null::text, null::text, null::text;
    return;
  end if;
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(old.family_id::text, 0));
  -- Re-read under the family lock: a concurrent rotation/revocation
  -- may have committed between the row lock and here.
  select * into old from public.oauth_refresh_tokens t where t.id = old.id for update;

  if old.used_at is not null then
    -- Idempotent retry-grace: same client (row lookup above), same
    -- DPoP key as the grant binding, inside the window, successor
    -- still unused, family alive. Anything else is reuse.
    if old.grace_until is not null and old.grace_until > now()
       and old.successor_hash is not null and old.successor_sealed is not null
       and old.revoked_at is null then
      if old.dpop_jkt is not null and presented_jkt is distinct from old.dpop_jkt then
        -- Wrong/absent key inside the window: refuse, do NOT revoke,
        -- so the legitimate retry can still succeed.
        return query select 'invalid'::text, null::uuid, null::text, null::text[], old.family_id, null::timestamptz, null::text, null::text, null::text, null::text, null::text;
        return;
      end if;
      if presented_resource is not null and presented_resource is distinct from old.resource then
        return query select 'invalid_target'::text, null::uuid, null::text, null::text[], old.family_id, null::timestamptz, null::text, null::text, null::text, null::text, null::text;
        return;
      end if;
      select * into succ from public.oauth_refresh_tokens t
       where t.token_hash = old.successor_hash and t.family_id = old.family_id for update;
      if found and succ.used_at is null and succ.revoked_at is null
         and not exists (select 1 from public.oauth_refresh_tokens t
                          where t.family_id = old.family_id and t.revoked_at is not null) then
        return query select 'grace'::text, old.user_id, old.subject, old.scopes, old.family_id,
          old.auth_time, old.acr, old.resource, old.dpop_jkt,
          old.successor_hash, old.successor_sealed;
        return;
      end if;
    end if;
    -- Reuse outside the narrow grace: revoke the whole family and
    -- its access tokens immediately, wipe any sealed successor.
    update public.oauth_refresh_tokens t
       set revoked_at = coalesce(t.revoked_at, now()), successor_sealed = null
     where t.family_id = old.family_id;
    update public.oauth_access_tokens t set revoked_at = coalesce(t.revoked_at, now())
     where t.family_id = old.family_id;
    return query select 'reuse'::text, null::uuid, null::text, null::text[], old.family_id, null::timestamptz, null::text, null::text, null::text, null::text, null::text;
    return;
  end if;

  if old.revoked_at is not null or old.expires_at <= now()
    or exists (select 1 from public.oauth_refresh_tokens t where t.family_id = old.family_id and t.revoked_at is not null)
    or not exists (select 1 from public.oauth_consents c where c.user_id = old.user_id and c.client_id = target_client and c.revoked_at is null and 'offline_access' = any (c.scopes))
    or not exists (select 1 from public.users u where u.id = old.user_id and not u.is_disabled and u.account_status = 'active')
    or not exists (select 1 from public.oauth_clients c where c.client_id = target_client and c.status = 'active') then
    return query select 'invalid'::text, null::uuid, null::text, null::text[], old.family_id, null::timestamptz, null::text, null::text, null::text, null::text, null::text;
    return;
  end if;
  -- Binding checks BEFORE mutation: a wrong-key or wrong-resource
  -- attempt leaves the token fully usable by its rightful holder.
  if old.dpop_jkt is not null and presented_jkt is distinct from old.dpop_jkt then
    return query select 'invalid'::text, null::uuid, null::text, null::text[], old.family_id, null::timestamptz, null::text, null::text, null::text, null::text, null::text;
    return;
  end if;
  if presented_resource is not null and presented_resource is distinct from old.resource then
    return query select 'invalid_target'::text, null::uuid, null::text, null::text[], old.family_id, null::timestamptz, null::text, null::text, null::text, null::text, null::text;
    return;
  end if;

  -- Wipe expired sealed successors elsewhere in this family, and the
  -- sealed copy that pointed at the token now being rotated.
  update public.oauth_refresh_tokens t set successor_sealed = null
   where t.family_id = old.family_id and t.successor_sealed is not null
     and (t.grace_until is null or t.grace_until <= now() or t.successor_hash = old_hash);

  update public.oauth_refresh_tokens t
     set used_at = now(),
         successor_hash = new_hash,
         successor_sealed = new_sealed,
         grace_until = case when v_grace > 0 and new_sealed is not null
                            then now() + pg_catalog.make_interval(secs => v_grace)
                            else null end
   where t.id = old.id;
  insert into public.oauth_refresh_tokens (family_id, token_hash, client_id, user_id, scopes, expires_at, subject, auth_time, acr, resource, dpop_jkt)
  values (old.family_id, new_hash, old.client_id, old.user_id, old.scopes,
          old.expires_at, old.subject, old.auth_time, old.acr, old.resource,
          coalesce(old.dpop_jkt, presented_jkt));
  return query select 'ok'::text, old.user_id, old.subject, old.scopes, old.family_id, old.auth_time, old.acr, old.resource, old.dpop_jkt, new_hash, null::text;
end $function$;
revoke all on function public.rotate_oauth_refresh_v4(text, text, text, text, text, text, integer) from public;
grant execute on function public.rotate_oauth_refresh_v4(text, text, text, text, text, text, integer) to rout_app;
