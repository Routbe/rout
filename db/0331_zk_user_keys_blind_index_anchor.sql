-- 0331: ZK-database-fundament — per-user DEK-envelope, blind indexes,
-- audit-anchoring (CEILING-4).
--
-- Ontwerp (docs/security/ZK-DATABASE.md): elke gebruiker krijgt een eigen
-- OpenBao Transit-key (rout-user-<uuid>, niet-exporteerbaar, derived,
-- deletion_allowed, geen plaintext-backup) die een per-user DEK wrapt.
-- Velden worden lokaal met AES-256-GCM onder die DEK geseald (zk1.-vorm).
-- Accountverwijdering = de Transit-key destroyen. Die sleutel leeft buiten
-- Postgres, dus een herstel uit backup/WAL levert alleen de wrapped DEK en
-- ciphertext op die nooit meer openen: crypto-shredding incl. backups.
-- Een gedeelde purpose-KEK (db/0330) kan dat per definitie niet leveren.
--
-- Blind indexes: zk_blind_indexes bewaart alleen
-- Argon2id(HMAC-Transit(rout-blind-index, genormaliseerd veld)) — lookups
-- (bv. e-mail) zonder plaintext PII in de rij. De HMAC-sleutel verlaat
-- OpenBao nooit; zonder OpenBao is er geen lookup (fail-closed, geen
-- plaintext-fallback).
--
-- zk_audit_anchors bewaart welke audit-heads (globale keten db/0127/0308
-- plus Merkle-root over de per-user disclosure-heads van db/0150) naar het
-- C2SP tlog (transparency-log) zijn geankerd. Alleen hashes, geen user-ids.
--
-- Toegang: tabellen zijn dicht (RLS aan, geen policies, revoke van
-- public/rout_app; db/0309 deny-by-default blijft staan). Alle toegang via
-- de SECURITY DEFINER-functies hieronder met caller-checks: zelf-of-systeem
-- voor eigen sleutel/velden, systeem-of-admin voor lookup, shredding en
-- anchoring. zk_user_keys heeft bewust géén FK-cascade naar users: de rij
-- blijft als tombstone bestaan zodat een geshredde sleutel nooit opnieuw
-- geregistreerd kan worden (anti-resurrectie na backup-restore).
--
-- Voorbereid, NIET toegepast: toepassen op Neon alleen na expliciete
-- akkoord van de eigenaar, met de exacte SQL vooraf getoond. Code die vóór
-- deze migratie draait blijft werken: de ZK-laag staat uit tot
-- ROUT_ZKDB_PROVIDER=openbao-transit én deze migratie toegepast is.

-- ------------------------------------------------------------------ tables
create table if not exists public.zk_user_keys (
  user_id uuid primary key,
  transit_key_name text not null unique
    check (transit_key_name ~ '^rout-user-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
  -- OpenBao Transit ciphertext van de DEK ("vault:vN:..."); null na shredding.
  wrapped_dek text
    check (wrapped_dek is null or (pg_catalog.char_length(wrapped_dek) <= 4096 and wrapped_dek ~ '^vault:v[1-9][0-9]{0,9}:[A-Za-z0-9+/=_-]{16,}$')),
  transit_key_version integer
    check (transit_key_version is null or transit_key_version >= 1),
  status text not null default 'active'
    check (status in ('active', 'shredding', 'shredded')),
  created_at timestamp with time zone not null default now(),
  shredding_at timestamp with time zone,
  shredded_at timestamp with time zone,
  check (status <> 'active' or (wrapped_dek is not null and transit_key_version is not null)),
  check (status <> 'shredded' or (wrapped_dek is null and shredded_at is not null))
);

create table if not exists public.zk_sealed_fields (
  user_id uuid not null references public.users(id) on delete cascade,
  field text not null check (field ~ '^[a-z][a-z0-9_]{0,63}$'),
  -- zk1.-envelope (src/lib/zkdb/seal.ts); nooit plaintext.
  ciphertext text not null
    check (pg_catalog.char_length(ciphertext) <= 73728 and ciphertext ~ '^zk1\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}$'),
  updated_at timestamp with time zone not null default now(),
  primary key (user_id, field)
);

create table if not exists public.zk_blind_indexes (
  user_id uuid not null references public.users(id) on delete cascade,
  field text not null check (field ~ '^[a-z][a-z0-9_]{0,63}$'),
  index_value bytea not null check (pg_catalog.octet_length(index_value) = 32),
  index_version smallint not null default 1 check (index_version >= 1),
  created_at timestamp with time zone not null default now(),
  primary key (user_id, field),
  unique (field, index_version, index_value)
);

create table if not exists public.zk_audit_anchors (
  id bigint generated always as identity primary key,
  day date not null,
  last_id bigint not null check (last_id >= 0),
  last_hash text not null check (last_hash ~ '^[0-9a-f]{64}$'),
  disclosure_root text not null check (disclosure_root ~ '^[0-9a-f]{64}$'),
  entry_hash text not null unique check (entry_hash ~ '^[0-9a-f]{64}$'),
  tlog_index bigint check (tlog_index is null or tlog_index >= 0),
  anchored_at timestamp with time zone not null default now(),
  unique (day, last_id, last_hash, disclosure_root)
);

alter table public.zk_user_keys enable row level security;
alter table public.zk_sealed_fields enable row level security;
alter table public.zk_blind_indexes enable row level security;
alter table public.zk_audit_anchors enable row level security;
revoke all on table public.zk_user_keys from public, rout_app;
revoke all on table public.zk_sealed_fields from public, rout_app;
revoke all on table public.zk_blind_indexes from public, rout_app;
revoke all on table public.zk_audit_anchors from public, rout_app;

-- ------------------------------------------------- zelf-of-systeem (eigen rij)
create or replace function public.rout_zk_key_register(
  p_user uuid, p_key_name text, p_wrapped_dek text, p_key_version integer)
returns text
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare v_status text;
begin
  if public.rout_current_user_id() is not null
     and public.rout_current_user_id() <> p_user
     and not public.rout_caller_is_admin() then
    raise exception 'rout_zk_key_register: self, system or admin only' using errcode = '42501';
  end if;
  if p_user is null or p_key_name is null or p_wrapped_dek is null or p_key_version is null then
    raise exception 'rout_zk_key_register: missing argument' using errcode = '22023';
  end if;
  -- De sleutelnaam is deterministisch uit de user-id afgeleid; een andere
  -- naam zou shredding naar de verkeerde Transit-key sturen.
  if p_key_name <> 'rout-user-' || p_user::text then
    raise exception 'rout_zk_key_register: key name must derive from user id' using errcode = '22023';
  end if;
  insert into public.zk_user_keys (user_id, transit_key_name, wrapped_dek, transit_key_version)
  values (p_user, p_key_name, p_wrapped_dek, p_key_version)
  on conflict (user_id) do nothing
  returning zk_user_keys.status into v_status;
  if v_status is not null then
    return 'registered';
  end if;
  select k.status into v_status from public.zk_user_keys k where k.user_id = p_user;
  -- Anti-resurrectie: eenmaal shredding/shredded, nooit opnieuw registreren,
  -- ook niet na een backup-restore die een oude actieve rij terugzet naast
  -- een tombstone (de tombstone wint omdat deze check op status kijkt).
  if v_status <> 'active' then
    raise exception 'rout_zk_key_register: key is % and cannot be re-registered', v_status
      using errcode = '42501';
  end if;
  return 'exists';
end $function$;
revoke all on function public.rout_zk_key_register(uuid, text, text, integer) from public;
grant execute on function public.rout_zk_key_register(uuid, text, text, integer) to rout_app;

create or replace function public.rout_zk_key_get(p_user uuid)
returns table (status text, wrapped_dek text, transit_key_name text, transit_key_version integer)
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
begin
  if public.rout_current_user_id() is not null
     and public.rout_current_user_id() <> p_user
     and not public.rout_caller_is_admin() then
    raise exception 'rout_zk_key_get: self, system or admin only' using errcode = '42501';
  end if;
  return query
    select k.status, k.wrapped_dek, k.transit_key_name, k.transit_key_version
    from public.zk_user_keys k where k.user_id = p_user;
end $function$;
revoke all on function public.rout_zk_key_get(uuid) from public;
grant execute on function public.rout_zk_key_get(uuid) to rout_app;

create or replace function public.rout_zk_sealed_put(p_user uuid, p_field text, p_ciphertext text)
returns boolean
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
begin
  if public.rout_current_user_id() is not null
     and public.rout_current_user_id() <> p_user
     and not public.rout_caller_is_admin() then
    raise exception 'rout_zk_sealed_put: self, system or admin only' using errcode = '42501';
  end if;
  -- Alleen schrijven zolang de sleutel actief is: tijdens/na shredding mag
  -- er geen nieuwe ciphertext onder een stervende DEK ontstaan.
  if not exists (select 1 from public.zk_user_keys
                 where user_id = p_user and status = 'active') then
    return false;
  end if;
  insert into public.zk_sealed_fields (user_id, field, ciphertext)
  values (p_user, p_field, p_ciphertext)
  on conflict (user_id, field) do update
    set ciphertext = excluded.ciphertext, updated_at = now();
  return true;
end $function$;
revoke all on function public.rout_zk_sealed_put(uuid, text, text) from public;
grant execute on function public.rout_zk_sealed_put(uuid, text, text) to rout_app;

create or replace function public.rout_zk_sealed_get(p_user uuid, p_field text)
returns text
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare v_ct text;
begin
  if public.rout_current_user_id() is not null
     and public.rout_current_user_id() <> p_user
     and not public.rout_caller_is_admin() then
    raise exception 'rout_zk_sealed_get: self, system or admin only' using errcode = '42501';
  end if;
  select ciphertext into v_ct from public.zk_sealed_fields
  where user_id = p_user and field = p_field;
  return v_ct;
end $function$;
revoke all on function public.rout_zk_sealed_get(uuid, text) from public;
grant execute on function public.rout_zk_sealed_get(uuid, text) to rout_app;

create or replace function public.rout_zk_blind_put(
  p_user uuid, p_field text, p_index bytea, p_version integer)
returns boolean
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
begin
  if public.rout_current_user_id() is not null
     and public.rout_current_user_id() <> p_user
     and not public.rout_caller_is_admin() then
    raise exception 'rout_zk_blind_put: self, system or admin only' using errcode = '42501';
  end if;
  if not exists (select 1 from public.zk_user_keys
                 where user_id = p_user and status = 'active') then
    return false;
  end if;
  insert into public.zk_blind_indexes (user_id, field, index_value, index_version)
  values (p_user, p_field, p_index, p_version)
  on conflict (user_id, field) do update
    set index_value = excluded.index_value, index_version = excluded.index_version;
  return true;
end $function$;
revoke all on function public.rout_zk_blind_put(uuid, text, bytea, integer) from public;
grant execute on function public.rout_zk_blind_put(uuid, text, bytea, integer) to rout_app;

-- ------------------------------------------------------- systeem-of-admin
create or replace function public.rout_zk_blind_lookup(
  p_field text, p_index bytea, p_version integer)
returns uuid
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare v_user uuid;
begin
  -- Lookup gebeurt vóór authenticatie (bv. e-mail -> account), dus alleen
  -- in systeemcontext; een ingelogde gebruiker mag niet enumereren.
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_zk_blind_lookup: system or admin only' using errcode = '42501';
  end if;
  select user_id into v_user from public.zk_blind_indexes
  where field = p_field and index_version = p_version and index_value = p_index;
  return v_user;
end $function$;
revoke all on function public.rout_zk_blind_lookup(text, bytea, integer) from public;
grant execute on function public.rout_zk_blind_lookup(text, bytea, integer) to rout_app;

create or replace function public.rout_zk_shred_begin(p_user uuid)
returns table (status text, transit_key_name text)
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_zk_shred_begin: system or admin only' using errcode = '42501';
  end if;
  -- Idempotent: active -> shredding blokkeert nieuwe seals; een retry na
  -- een crash tussen begin en complete ziet dezelfde shredding-rij.
  update public.zk_user_keys k
  set status = 'shredding', shredding_at = coalesce(k.shredding_at, now())
  where k.user_id = p_user and k.status = 'active';
  return query
    select k.status, k.transit_key_name
    from public.zk_user_keys k where k.user_id = p_user;
end $function$;
revoke all on function public.rout_zk_shred_begin(uuid) from public;
grant execute on function public.rout_zk_shred_begin(uuid) to rout_app;

create or replace function public.rout_zk_shred_complete(p_user uuid)
returns boolean
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare v_rows integer;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_zk_shred_complete: system or admin only' using errcode = '42501';
  end if;
  -- Alleen vanuit shredding: complete zonder begin zou de volgorde
  -- (eerst Transit-key destroyen, dan rijen wissen) kunnen omzeilen.
  update public.zk_user_keys k
  set status = 'shredded', wrapped_dek = null, shredded_at = now()
  where k.user_id = p_user and k.status = 'shredding';
  get diagnostics v_rows = row_count;
  if v_rows = 0 then
    return false;
  end if;
  delete from public.zk_sealed_fields where user_id = p_user;
  delete from public.zk_blind_indexes where user_id = p_user;
  return true;
end $function$;
revoke all on function public.rout_zk_shred_complete(uuid) from public;
grant execute on function public.rout_zk_shred_complete(uuid) to rout_app;

create or replace function public.rout_zk_disclosure_heads()
returns setof text
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_zk_disclosure_heads: system or admin only' using errcode = '42501';
  end if;
  -- Alleen de hashes (db/0150), gesorteerd op hash: geen user-ids, dus de
  -- Merkle-root hierover ankert de toestand zonder wie erin zit te lekken.
  return query
    select u.latest_audit_hash from public.users u
    where u.latest_audit_hash is not null
    order by u.latest_audit_hash;
end $function$;
revoke all on function public.rout_zk_disclosure_heads() from public;
grant execute on function public.rout_zk_disclosure_heads() to rout_app;

create or replace function public.rout_zk_anchor_record(
  p_day date, p_last_id bigint, p_last_hash text,
  p_disclosure_root text, p_entry_hash text, p_tlog_index bigint)
returns bigint
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare v_id bigint;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_zk_anchor_record: system or admin only' using errcode = '42501';
  end if;
  insert into public.zk_audit_anchors
    (day, last_id, last_hash, disclosure_root, entry_hash, tlog_index)
  values (p_day, p_last_id, p_last_hash, p_disclosure_root, p_entry_hash, p_tlog_index)
  on conflict (entry_hash) do nothing
  returning id into v_id;
  if v_id is null then
    select id into v_id from public.zk_audit_anchors where entry_hash = p_entry_hash;
  end if;
  return v_id;
end $function$;
revoke all on function public.rout_zk_anchor_record(date, bigint, text, text, text, bigint) from public;
grant execute on function public.rout_zk_anchor_record(date, bigint, text, text, text, bigint) to rout_app;

create or replace function public.rout_zk_anchor_latest()
returns table (day date, last_id bigint, last_hash text, disclosure_root text,
               entry_hash text, tlog_index bigint, anchored_at timestamp with time zone)
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_zk_anchor_latest: system or admin only' using errcode = '42501';
  end if;
  return query
    select a.day, a.last_id, a.last_hash, a.disclosure_root,
           a.entry_hash, a.tlog_index, a.anchored_at
    from public.zk_audit_anchors a
    order by a.last_id desc, a.id desc
    limit 1;
end $function$;
revoke all on function public.rout_zk_anchor_latest() from public;
grant execute on function public.rout_zk_anchor_latest() to rout_app;

-- Account-merge: een secondary met ZK-rijen blokkeert de merge (skip in
-- account-merge-rules.ts). Sealed velden/blind indexes zijn aan de
-- per-user DEK van de secondary gebonden; stil cascade-deleten of
-- verplaatsen zonder gereviewde transfer/shred-strategie zou data
-- vernietigen of onder de verkeerde sleutel zetten. Zelfde patroon als
-- db/0289.
-- De guard-asserts lezen alleen bestaan van rijen; zonder SELECT faalt
-- elke merge met permission denied in plaats van merge_blocked (0288-patroon).
grant select on table public.zk_user_keys to rout_merge_executor;
grant select on table public.zk_sealed_fields to rout_merge_executor;
grant select on table public.zk_blind_indexes to rout_merge_executor;

do $own$ begin execute format('grant rout_merge_executor to %I with inherit true, set true', current_user); end $own$;
grant create on schema public to rout_merge_executor;

do $m$
declare
  v_def text;
  v_new text;
  v_table text;
begin
  select pg_get_functiondef('public.execute_account_merge(text,text,text,text)'::regprocedure) into v_def;
  foreach v_table in array array['zk_user_keys', 'zk_sealed_fields', 'zk_blind_indexes'] loop
    if position('merge_blocked:' || v_table || '''' in v_def) > 0 then
      continue;
    end if;
    v_new := regexp_replace(v_def, E'([^\\n]*''merge_blocked:verified_identity_nullifiers''[^\\n]*\\n)',
      E'\\1 perform public.rout_merge_assert((not exists (select 1 from public."' || v_table || E'" where "user_id" = v_secondary)), ''merge_blocked:' || v_table || E''');\n');
    if v_new = v_def then
      raise exception 'execute_account_merge: guard anchor merge_blocked:verified_identity_nullifiers not found';
    end if;
    v_def := v_new;
  end loop;
  execute v_def;
end $m$;

revoke create on schema public from rout_merge_executor;
do $own$ begin execute format('revoke rout_merge_executor from %I', current_user); end $own$;
