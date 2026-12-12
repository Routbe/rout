-- 0308: audit hash chain v2 — every column in the hash (M2).
--
-- The v1 hash (db/0127) covered prev_hash/event/user/actor/payload/time but
-- not id, ip_hash or user_agent_hash, so those could be rewritten without
-- breaking the chain. New rows are hash_version 2: a length-prefixed
-- canonical encoding (null is distinct from empty) of
--   prev_hash, id, event_type, user_id, actor_id, ip_hash,
--   user_agent_hash, payload_json, created_at
-- prefixed with 'rout-audit-v2'. Existing rows keep hash_version 1 and
-- verify under the v1 formula (src/lib/audit-chain.ts mirrors both), so
-- the chain stays verifiable across the migration; the first v2 row
-- chains onto the last v1 hash as usual.
--
-- Checkpoints gain signature_alg/public_key columns for the asymmetric
-- (Ed25519) checkpoint signature + external anchoring in
-- src/lib/audit-log.server.ts. Old HMAC checkpoints read as
-- signature_alg = 'hmac-sha256'.
--
-- Rollback: restore the db/0127 trigger function; hash_version and the
-- checkpoint columns can stay (additive).

alter table public.security_audit_logs
  add column if not exists hash_version smallint not null default 1;

alter table public.security_audit_checkpoints
  add column if not exists signature_alg text not null default 'hmac-sha256',
  add column if not exists public_key text;

create or replace function public.security_audit_chain() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp as $$
declare
  prev text;
  enc text;
begin
  perform pg_catalog.pg_advisory_xact_lock(727001);
  select current_hash into prev from public.security_audit_logs order by id desc limit 1;
  if prev is null then
    select last_hash into prev from public.security_audit_checkpoints order by day desc limit 1;
  end if;
  new.prev_hash := coalesce(prev, pg_catalog.repeat('0', 64));
  new.created_at := pg_catalog.date_trunc('milliseconds', coalesce(new.created_at, pg_catalog.now()));
  new.hash_version := 2;
  -- Length-prefixed fields; -1: is null, 0: is the empty string.
  enc := 'rout-audit-v2'
    || '|' || pg_catalog.length(new.prev_hash) || ':' || new.prev_hash
    || '|' || pg_catalog.length(new.id::text) || ':' || new.id::text
    || '|' || pg_catalog.length(new.event_type) || ':' || new.event_type
    || '|' || case when new.user_id is null then '-1:' else pg_catalog.length(new.user_id) || ':' || new.user_id end
    || '|' || case when new.actor_id is null then '-1:' else pg_catalog.length(new.actor_id) || ':' || new.actor_id end
    || '|' || case when new.ip_hash is null then '-1:' else pg_catalog.length(new.ip_hash) || ':' || new.ip_hash end
    || '|' || case when new.user_agent_hash is null then '-1:' else pg_catalog.length(new.user_agent_hash) || ':' || new.user_agent_hash end
    || '|' || pg_catalog.length(new.payload_json::text) || ':' || new.payload_json::text
    || '|' || pg_catalog.length(pg_catalog.to_char(new.created_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
             || ':' || pg_catalog.to_char(new.created_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"');
  new.current_hash := pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(enc, 'UTF8')), 'hex');
  return new;
end $$;
