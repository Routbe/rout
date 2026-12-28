-- Keyring sweep journal + dual-lookup draft schema.
--
-- DRAFT ONLY: this file is NOT a db/ migration, has no migration
-- number, and is never applied to production by this PR. It is
-- applied by the CI chaos harness to a throwaway PostgreSQL 18
-- fixture schema. Production adoption (journal table beside
-- profile_subscribers, dual-lookup inside rout_subscriber_join)
-- is a separate reviewed migration with its own akkoord.
--
-- The fixture row table mirrors the profile_subscribers columns
-- the sweep touches (id, owner, space, email_hash, ciphertext,
-- iv) including the unique (owner, space, email_hash) constraint
-- that makes hash migration conflict when one person exists
-- under both the v1 and v2 blind index.

create schema if not exists keyring_sweep_fixture;

create table if not exists keyring_sweep_fixture.sweep_rows (
  id uuid primary key,
  owner_user_id uuid not null,
  space text not null check (space in ('root', 'alias')),
  email_hash text not null check (email_hash ~ '^[0-9a-f]{64}$'),
  email_ciphertext text not null,
  email_iv text not null,
  status text not null default 'confirmed'
    check (status in ('pending', 'confirmed', 'unsubscribed')),
  unique (owner_user_id, space, email_hash)
);

-- Journal: one row per (sweep, row). Stores only SHA-256 of
-- ciphertexts, never plaintext, never the blind index preimage.
-- States: claimed (intent committed, CAS not yet), done (CAS +
-- journal committed atomically), cas_miss (row changed under the
-- sweep; nothing overwritten, re-drive next run),
-- duplicate_hash (ciphertext migrated, hash migration blocked by
-- the unique constraint because the same person also exists
-- under the current hash; blocks closing the rotation window).
create table if not exists keyring_sweep_fixture.keyring_sweep_journal (
  sweep_id uuid not null,
  row_id uuid not null,
  old_ct_sha256 text not null check (old_ct_sha256 ~ '^[0-9a-f]{64}$'),
  new_ct_sha256 text check (new_ct_sha256 is null or new_ct_sha256 ~ '^[0-9a-f]{64}$'),
  state text not null check (state in ('claimed', 'done', 'cas_miss', 'duplicate_hash')),
  hash_migrated boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (sweep_id, row_id)
);
create index if not exists keyring_sweep_journal_row_idx
  on keyring_sweep_fixture.keyring_sweep_journal (row_id, state);

-- Dual-lookup join (draft of the rout_subscriber_join change):
-- look up by ALL blind-index candidates (current + previous),
-- insert only with the current hash. A person who joined under
-- the v1 hash is found during the rotation window instead of
-- becoming a second identity. Returns 'existing' or 'inserted'.
create or replace function keyring_sweep_fixture.join_dual_lookup(
  p_id uuid,
  p_owner uuid,
  p_space text,
  p_hash_candidates text[],
  p_current_hash text,
  p_ciphertext text,
  p_iv text
) returns text
language plpgsql volatile set search_path = pg_catalog, keyring_sweep_fixture as $$
declare
  v_found uuid;
begin
  if p_current_hash is null or not (p_current_hash = any (p_hash_candidates)) then
    raise exception 'current hash must be one of the candidates';
  end if;
  select id into v_found from keyring_sweep_fixture.sweep_rows
   where owner_user_id = p_owner and space = p_space
     and email_hash = any (p_hash_candidates)
   limit 1;
  if v_found is not null then
    return 'existing';
  end if;
  insert into keyring_sweep_fixture.sweep_rows
    (id, owner_user_id, space, email_hash, email_ciphertext, email_iv)
  values (p_id, p_owner, p_space, p_current_hash, p_ciphertext, p_iv)
  on conflict (owner_user_id, space, email_hash) do nothing;
  if found then
    return 'inserted';
  end if;
  return 'existing';
end $$;
