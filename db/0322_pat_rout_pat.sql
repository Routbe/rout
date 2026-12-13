-- 0322 — 6B fase 3B: personal access tokens (rout_pat_) + globale
-- agent kill-switch per gebruiker (forward-only). Gestapeld op 0321.
--
-- Hard cut van rout_sk_ (0 gebruikers): bestaande api_keys-rijen worden
-- gerevoket en hun key_prefix (die de eerste 32 bits van het secret
-- lekte) wordt gewist. Nieuw formaat, afgedwongen in de app
-- (src/lib/api-keys.server.ts) en hieronder in de DB:
--   rout_pat_<keyId 16 hex>_<secret 64 hex>_<crc32 8 hex>
-- keyId is publiek en draagt nul secret-bits; alleen sha256(secret)
-- staat in key_hash. Vervaldatum is verplicht (30-365 dagen, default
-- 90 in de app; DB-check: hooguit een jaar na aanmaak).
--
-- Rotatie met overlap: de app maakt een nieuwe rij (rotated_from ->
-- oude rij) en kort de expires_at van de oude rij in tot
-- least(expires_at, now() + overlap). Beide tokens werken tijdens de
-- overlap; daarna sterft de oude vanzelf.
--
-- Kill-switch: users.agent_disabled_at. Staat hij aan, dan weigert
-- rout_pat_authenticate elke PAT van die gebruiker en weigert de
-- agent-gate (authenticateAgent) ook OAuth-agenttokens
-- (rout_agent_access_disabled). Alleen de gebruiker zelf zet hem om
-- (rout_agent_kill_switch_set, caller-gebonden).
--
-- Rollback: kolommen/functies laten staan en de app terugdraaien;
-- gerevokete rout_sk_-rijen blijven dood (bewust).
-- Nummering: hernummer bij merge als de stack-volgorde wijzigt
-- (schema-level + snapshot mee regenereren).

alter table public.api_keys
  add column if not exists key_id text,
  add column if not exists expires_at timestamptz,
  add column if not exists rotated_from uuid references public.api_keys(id);

alter table public.users
  add column if not exists agent_disabled_at timestamptz;

-- Hard cut: legacy rout_sk_ sterft hier, inclusief het prefix-lek.
update public.api_keys
   set revoked_at = coalesce(revoked_at, pg_catalog.now()),
       key_prefix = 'rout_sk_revoked'
 where key_id is null;

-- Tenant-scoped uniqueness: a bare unique key_id would be a cross-tenant
-- existence oracle (formal-rls); lookup by key_id + secret hash stays exact.
create unique index if not exists api_keys_user_key_id_key
  on public.api_keys (user_id, key_id) where key_id is not null;
create index if not exists api_keys_key_id_idx
  on public.api_keys (key_id) where key_id is not null;
create index if not exists api_keys_rotated_from_idx
  on public.api_keys (rotated_from) where rotated_from is not null;

do $mig_guard$
begin
  if not exists (select 1 from pg_catalog.pg_constraint where conname = 'api_keys_key_id_format') then
    alter table public.api_keys add constraint api_keys_key_id_format
      check (key_id is null or key_id ~ '^[0-9a-f]{16}$');
  end if;
  if not exists (select 1 from pg_catalog.pg_constraint where conname = 'api_keys_expiry_max_year') then
    alter table public.api_keys add constraint api_keys_expiry_max_year
      check (expires_at is null or expires_at <= created_at + interval '366 days');
  end if;
  if not exists (select 1 from pg_catalog.pg_constraint where conname = 'api_keys_pat_needs_expiry') then
    alter table public.api_keys add constraint api_keys_pat_needs_expiry
      check (key_id is null or expires_at is not null);
  end if;
end $mig_guard$;

-- Rotatie kort de oude rij in; dat is de enige nieuwe update-kolom.
grant update (expires_at) on table public.api_keys to rout_app;

-- PAT-authenticatie: token-gebonden (key_id + sha256(secret)), geen
-- caller-context nodig of gewenst. Eén uniform leeg resultaat voor
-- onbekend/verkeerd/verlopen/gerevoket/kill-switch, zodat key_id-
-- enumeratie geen oracle geeft. Succes telt gebruik mee.
create or replace function public.rout_pat_authenticate(p_key_id text, p_secret_hash text)
returns table (user_id uuid, workspace_id uuid, scopes text[])
language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_id uuid;
begin
  if p_key_id is null or p_key_id !~ '^[0-9a-f]{16}$'
     or p_secret_hash is null or p_secret_hash !~ '^[0-9a-f]{64}$' then
    return;
  end if;
  update public.api_keys k
     set last_used_at = pg_catalog.now(), request_count = k.request_count + 1
    from public.users u
   where k.key_id = p_key_id
     and k.key_hash = p_secret_hash
     and k.revoked_at is null
     and k.expires_at > pg_catalog.now()
     and u.id = k.user_id
     and u.agent_disabled_at is null
  returning k.id into v_id;
  if v_id is null then return; end if;
  return query select k.user_id, k.workspace_id, k.scopes
                 from public.api_keys k where k.id = v_id;
end $$;

-- Kill-switch-lezing voor de OAuth-agentgate: systeem (geen context),
-- de gebruiker zelf of een admin; onbekende gebruiker = uit (fail-closed).
create or replace function public.rout_agent_access_disabled(p_user uuid)
returns boolean
language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
declare v_caller uuid := public.rout_current_user_id();
begin
  if v_caller is not null and v_caller <> p_user and not public.rout_caller_is_admin() then
    raise exception 'rout_agent_access_disabled: caller mismatch' using errcode = '42501';
  end if;
  return not exists (select 1 from public.users u
                      where u.id = p_user and u.agent_disabled_at is null);
end $$;

-- Alleen de ingelogde gebruiker zelf zet de eigen kill-switch om.
create or replace function public.rout_agent_kill_switch_set(p_disabled boolean)
returns boolean
language plpgsql volatile security definer set search_path = pg_catalog, pg_temp as $$
declare v_caller uuid := public.rout_current_user_id(); v_at timestamptz;
begin
  if v_caller is null or p_disabled is null then
    raise exception 'rout_agent_kill_switch_set: sign-in required' using errcode = '42501';
  end if;
  update public.users
     set agent_disabled_at = case when p_disabled then pg_catalog.now() else null end
   where id = v_caller
  returning agent_disabled_at into v_at;
  if not found then
    raise exception 'rout_agent_kill_switch_set: unknown user' using errcode = '42501';
  end if;
  return v_at is not null;
end $$;

create or replace function public.rout_agent_kill_switch_get()
returns boolean
language plpgsql stable security definer set search_path = pg_catalog, pg_temp as $$
declare v_caller uuid := public.rout_current_user_id();
begin
  if v_caller is null then
    raise exception 'rout_agent_kill_switch_get: sign-in required' using errcode = '42501';
  end if;
  return exists (select 1 from public.users u
                  where u.id = v_caller and u.agent_disabled_at is not null);
end $$;

do $mig_guard$
declare f text;
begin
  foreach f in array array[
    'public.rout_pat_authenticate(text, text)',
    'public.rout_agent_access_disabled(uuid)',
    'public.rout_agent_kill_switch_set(boolean)',
    'public.rout_agent_kill_switch_get()'
  ] loop
    execute pg_catalog.format('revoke execute on function %s from public', f);
    execute pg_catalog.format('grant execute on function %s to rout_app', f);
    if exists (select 1 from pg_catalog.pg_roles where rolname = 'rout_system') then
      execute pg_catalog.format('grant execute on function %s to rout_system', f);
    end if;
  end loop;
end $mig_guard$;
