-- 0330: OpenBao Transit wrap formats for the two key-ring tables.
--
-- Phase 5 key custody (docs/security/OPENBAO-TRANSIT.md): the server-vault
-- seed and the profile field keys move from a static environment KEK
-- (RVK1/RFK1, AES-256-GCM under ROUT_VAULT_KEK) to non-exportable OpenBao
-- Transit keys (RVK2/RFK2, context-bound derived keys). This migration only
-- widens what the database accepts and how a stored wrap may change:
--
--   * wrap constraints accept v1 (exactly 80 bytes, unchanged) or v2
--     (magic || kek_id(16) || key_version u32be || "vault:vN:..." text,
--     bounded, kek_id and key_version copies must agree with the blob);
--   * the guard triggers allow exactly three updates: retire once, rewrap
--     (v1 -> v2, or v2 -> v2 with a strictly higher transit key version,
--     identity columns and retired_at unchanged), and a no-op. Everything
--     else still raises. This also repairs retire: the db/0222 and db/0287
--     guards required old.retired_at to already be set, so an active key
--     could never be retired through UPDATE at all.
--
-- No new table and no new SECURITY DEFINER function: the two existing guard
-- functions are replaced in place, so the definer inventory is unchanged.
-- Grants are restated explicitly (db/0309 deny-by-default regime).
--
-- Voorbereid, NIET toegepast: toepassen op Neon alleen na expliciete
-- akkoord van de eigenaar, met de exacte SQL vooraf getoond. Code deployed
-- before this migration keeps working (v1 wraps unchanged); transit mode
-- must not be enabled before this migration and the rewrap sweep complete.

-- ---------------------------------------------------------- server_keys
alter table vault_enclave.server_keys drop constraint server_keys_wrap_len;
alter table vault_enclave.server_keys drop constraint server_keys_wrap_magic;
alter table vault_enclave.server_keys add constraint server_keys_wrap_format check (
  (
    octet_length(wrapped_seed) = 80
    and substring(wrapped_seed from 1 for 4) = '\x52564b31'::bytea  -- RVK1
    and substring(wrapped_seed from 5 for 16) = kek_id
  ) or (
    octet_length(wrapped_seed) between 64 and 2048
    and substring(wrapped_seed from 1 for 4) = '\x52564b32'::bytea  -- RVK2
    and substring(wrapped_seed from 5 for 16) = kek_id
    and pg_catalog.convert_from(substring(wrapped_seed from 25), 'UTF8')
        ~ '^vault:v[1-9][0-9]{0,9}:[A-Za-z0-9+/=_-]{16,}$'
    and (get_byte(wrapped_seed, 20)::bigint << 24
         | get_byte(wrapped_seed, 21)::bigint << 16
         | get_byte(wrapped_seed, 22)::bigint << 8
         | get_byte(wrapped_seed, 23)::bigint)
        = substring(pg_catalog.convert_from(substring(wrapped_seed from 25), 'UTF8')
                    from '^vault:v([0-9]+):')::bigint
  )
);

create or replace function vault_enclave.server_keys_guard() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp as $$
declare
  v_old_version bigint;
  v_new_version bigint;
begin
  if tg_op = 'DELETE' then raise exception 'vault_enclave.server_keys is append-only'; end if;
  -- Identity never changes.
  if (new.kid, new.public_key, new.created_at)
       is distinct from (old.kid, old.public_key, old.created_at) then
    raise exception 'vault_enclave.server_keys identity is immutable';
  end if;
  -- No-op.
  if (new.wrapped_seed, new.kek_id, new.retired_at)
       is not distinct from (old.wrapped_seed, old.kek_id, old.retired_at) then
    return new;
  end if;
  -- Retire once: only retired_at moves, from null to set.
  if old.retired_at is null and new.retired_at is not null
     and (new.wrapped_seed, new.kek_id) is not distinct from (old.wrapped_seed, old.kek_id) then
    return new;
  end if;
  -- Rewrap: retired_at unchanged, wrap moves v1 -> v2 or v2 -> newer v2.
  if new.retired_at is not distinct from old.retired_at
     and substring(new.wrapped_seed from 1 for 4) = '\x52564b32'::bytea
     and substring(new.wrapped_seed from 5 for 16) = new.kek_id then
    if substring(old.wrapped_seed from 1 for 4) = '\x52564b31'::bytea then
      return new;
    end if;
    if substring(old.wrapped_seed from 1 for 4) = '\x52564b32'::bytea then
      v_old_version := get_byte(old.wrapped_seed, 20)::bigint << 24
                     | get_byte(old.wrapped_seed, 21)::bigint << 16
                     | get_byte(old.wrapped_seed, 22)::bigint << 8
                     | get_byte(old.wrapped_seed, 23)::bigint;
      v_new_version := get_byte(new.wrapped_seed, 20)::bigint << 24
                     | get_byte(new.wrapped_seed, 21)::bigint << 16
                     | get_byte(new.wrapped_seed, 22)::bigint << 8
                     | get_byte(new.wrapped_seed, 23)::bigint;
      if v_new_version > v_old_version then
        return new;
      end if;
    end if;
  end if;
  raise exception 'vault_enclave.server_keys rows can only be retired once or rewrapped forward';
end $$;
revoke all on function vault_enclave.server_keys_guard() from public, rout_app;

-- ----------------------------------------------------- profile_field_keys
alter table vault_enclave.profile_field_keys drop constraint profile_field_keys_wrap_len;
alter table vault_enclave.profile_field_keys drop constraint profile_field_keys_wrap_magic;
alter table vault_enclave.profile_field_keys add constraint profile_field_keys_wrap_format check (
  (
    octet_length(wrapped_key) = 80
    and substring(wrapped_key from 1 for 4) = '\x52464b31'::bytea  -- RFK1
    and substring(wrapped_key from 5 for 16) = kek_id
  ) or (
    octet_length(wrapped_key) between 64 and 2048
    and substring(wrapped_key from 1 for 4) = '\x52464b32'::bytea  -- RFK2
    and substring(wrapped_key from 5 for 16) = kek_id
    and pg_catalog.convert_from(substring(wrapped_key from 25), 'UTF8')
        ~ '^vault:v[1-9][0-9]{0,9}:[A-Za-z0-9+/=_-]{16,}$'
    and (get_byte(wrapped_key, 20)::bigint << 24
         | get_byte(wrapped_key, 21)::bigint << 16
         | get_byte(wrapped_key, 22)::bigint << 8
         | get_byte(wrapped_key, 23)::bigint)
        = substring(pg_catalog.convert_from(substring(wrapped_key from 25), 'UTF8')
                    from '^vault:v([0-9]+):')::bigint
  )
);

create or replace function vault_enclave.profile_field_keys_guard() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp as $$
declare
  v_old_version bigint;
  v_new_version bigint;
begin
  if tg_op = 'DELETE' then raise exception 'vault_enclave.profile_field_keys is append-only'; end if;
  if (new.version, new.kid, new.created_at)
       is distinct from (old.version, old.kid, old.created_at) then
    raise exception 'vault_enclave.profile_field_keys identity is immutable';
  end if;
  if (new.wrapped_key, new.kek_id, new.retired_at)
       is not distinct from (old.wrapped_key, old.kek_id, old.retired_at) then
    return new;
  end if;
  if old.retired_at is null and new.retired_at is not null
     and (new.wrapped_key, new.kek_id) is not distinct from (old.wrapped_key, old.kek_id) then
    return new;
  end if;
  if new.retired_at is not distinct from old.retired_at
     and substring(new.wrapped_key from 1 for 4) = '\x52464b32'::bytea
     and substring(new.wrapped_key from 5 for 16) = new.kek_id then
    if substring(old.wrapped_key from 1 for 4) = '\x52464b31'::bytea then
      return new;
    end if;
    if substring(old.wrapped_key from 1 for 4) = '\x52464b32'::bytea then
      v_old_version := get_byte(old.wrapped_key, 20)::bigint << 24
                     | get_byte(old.wrapped_key, 21)::bigint << 16
                     | get_byte(old.wrapped_key, 22)::bigint << 8
                     | get_byte(old.wrapped_key, 23)::bigint;
      v_new_version := get_byte(new.wrapped_key, 20)::bigint << 24
                     | get_byte(new.wrapped_key, 21)::bigint << 16
                     | get_byte(new.wrapped_key, 22)::bigint << 8
                     | get_byte(new.wrapped_key, 23)::bigint;
      if v_new_version > v_old_version then
        return new;
      end if;
    end if;
  end if;
  raise exception 'vault_enclave.profile_field_keys rows can only be retired once or rewrapped forward';
end $$;
revoke all on function vault_enclave.profile_field_keys_guard() from public, rout_app;
