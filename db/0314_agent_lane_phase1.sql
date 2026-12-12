-- 0314: agent lane phase 1 (6B) — anonymous quarantine one-shot,
-- Idempotency-Key, claim rotation, quota on unclaimed + egress buckets.
--
-- Blueprint §2/§2.3/§10 phase 1, approved 2026-12-12: proof-of-work is
-- demoted from mandatory gate to optional lane with a higher quota. The
-- security of the anonymous lane is quarantine (nothing public before a
-- human claims, sealed draft, suffixed slug, 24 h TTL) plus quota plus
-- idempotency, not compute.
--
-- Changes:
--  1. agent_sandboxes gains lane ('anonymous' | 'pow') and egress_bucket
--     ('unknown' | 'provider'); pow_hash becomes nullable and must be
--     present exactly for the PoW lane. ip_bucket now holds the
--     non-rotating keyed network bucket (privacy-keys agentNetworkKey) so
--     the 24 h quota window survives midnight; rows from before this
--     migration carry the old daily-rotating bucket and simply age out
--     within their 24 h TTL.
--  2. rout_agent_sandbox_register_v2 counts LIVE UNCLAIMED sandboxes per
--     network bucket (both lanes together, against the caller's lane
--     ceiling): claiming or expiring frees the slot immediately. Ceilings
--     mirror UNCLAIMED_SANDBOX_QUOTA in src/lib/agent/agent-protocol.ts
--     (anonymous 5 unknown / 50 provider, PoW 10 / 100) plus a global
--     anonymous ceiling of 500 live unclaimed sandboxes. The old register
--     function loses its rout_app EXECUTE so the old creation-count quota
--     cannot be used to bypass the new counting.
--  3. agent_idempotency_keys stores only hashes (scope, key, request) and
--     the result reference — never a secret. Claim is atomic via the
--     primary key; a stale in-progress lease (5 min) can be taken over by
--     the same request, a different body under the same key conflicts.
--  4. rout_agent_sandbox_rotate_claim atomically replaces claim token and
--     code hashes and the re-wrapped sealed draft, so the old link/code
--     die in the same transaction the new pair is born.
--  5. Quarantine leak fix: rout_public_workspace and
--     rout_public_workspace_trust returned name/description/entity type for
--     a workspace whose agent claim was still unclaimed. Both now return
--     nothing while an unclaimed claim exists ("nothing public before
--     claim" is an invariant, not a UI choice).
--
-- Numbering: 0310 is the highest migration on main; S1 follow-up work may
-- also want 0314 — whoever merges second renumbers (prefixes from 0111 on
-- must be unique, scripts/migration-plan.ts).
--
-- Rollback: forward-only in practice. The new columns/table can stay;
-- restoring the old register EXECUTE and the db/0155/db/0300 public reads
-- reopens the old behaviour (and the quarantine leak). No data is rewritten.

-- 1. Lane + egress bucket on sandboxes.
alter table public.agent_sandboxes
  add column if not exists lane text not null default 'pow',
  add column if not exists egress_bucket text not null default 'unknown';
alter table public.agent_sandboxes alter column pow_hash drop not null;
do $$ begin
  if not exists (select 1 from pg_catalog.pg_constraint where conname = 'agent_sandboxes_lane') then
    alter table public.agent_sandboxes
      add constraint agent_sandboxes_lane check (lane in ('anonymous', 'pow'));
  end if;
  if not exists (select 1 from pg_catalog.pg_constraint where conname = 'agent_sandboxes_egress_bucket') then
    alter table public.agent_sandboxes
      add constraint agent_sandboxes_egress_bucket check (egress_bucket in ('unknown', 'provider'));
  end if;
  if not exists (select 1 from pg_catalog.pg_constraint where conname = 'agent_sandboxes_lane_pow') then
    alter table public.agent_sandboxes
      add constraint agent_sandboxes_lane_pow check ((lane = 'pow') = (pow_hash is not null));
  end if;
end $$;
create index if not exists agent_sandboxes_unclaimed_bucket_idx
  on public.agent_sandboxes (ip_bucket, egress_bucket, expires_at)
  where revoked_at is null;
create index if not exists agent_sandboxes_unclaimed_lane_idx
  on public.agent_sandboxes (lane, expires_at)
  where revoked_at is null;

alter table public.agent_workspace_claims
  add column if not exists claim_rotations integer not null default 0;
do $$ begin
  if not exists (select 1 from pg_catalog.pg_constraint where conname = 'agent_workspace_claims_rotations') then
    alter table public.agent_workspace_claims
      add constraint agent_workspace_claims_rotations check (claim_rotations between 0 and 5);
  end if;
end $$;

-- 2. Registration with unclaimed counting and egress buckets.
create or replace function public.rout_agent_sandbox_register_v2(
  p_key_hash text, p_pow_hash text, p_network_bucket text,
  p_egress_bucket text, p_lane text, p_agent_name text
)
returns table(sandbox_id uuid, expires_at timestamptz)
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
declare
  v_now timestamptz := pg_catalog.now();
  v_id uuid;
  v_count integer;
  v_global integer;
  v_quota integer;
begin
  if p_lane not in ('anonymous', 'pow') then raise exception 'validation: lane'; end if;
  if p_egress_bucket not in ('unknown', 'provider') then raise exception 'validation: egress_bucket'; end if;
  if (p_lane = 'pow') <> (p_pow_hash is not null) then raise exception 'validation: pow_hash'; end if;
  -- Ceilings mirror UNCLAIMED_SANDBOX_QUOTA / GLOBAL_UNCLAIMED_SANDBOX_CAP
  -- in src/lib/agent/agent-protocol.ts; a contract test pins both sides.
  v_quota := case
    when p_lane = 'pow' and p_egress_bucket = 'provider' then 100
    when p_lane = 'pow' then 10
    when p_egress_bucket = 'provider' then 50
    else 5
  end;
  -- Lock order is always global, then bucket: no deadlock between doors.
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('agent_sandbox_global'));
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('agent_sandbox_net:' || p_network_bucket || ':' || p_egress_bucket));
  if p_lane = 'anonymous' then
    select pg_catalog.count(*) into v_global from public.agent_sandboxes s
     where s.lane = 'anonymous' and s.revoked_at is null and s.expires_at > v_now;
    if v_global >= 500 then raise exception 'sandbox_quota_reached_global'; end if;
  end if;
  -- Both lanes count together against the caller's ceiling, so the lanes
  -- cannot be stacked; claimed (revoked) and expired rows free their slot.
  select pg_catalog.count(*) into v_count from public.agent_sandboxes s
   where s.ip_bucket = p_network_bucket and s.egress_bucket = p_egress_bucket
     and s.revoked_at is null and s.expires_at > v_now;
  if v_count >= v_quota then raise exception 'sandbox_quota_reached'; end if;
  if p_pow_hash is not null and exists (select 1 from public.agent_sandboxes s where s.pow_hash = p_pow_hash) then
    raise exception 'challenge_used';
  end if;
  insert into public.agent_sandboxes (key_hash, pow_hash, ip_bucket, egress_bucket, lane, agent_name, created_at, expires_at)
  values (p_key_hash, p_pow_hash, p_network_bucket, p_egress_bucket, p_lane, p_agent_name, v_now, v_now + interval '24 hours')
  returning id into v_id;
  return query select v_id, v_now + interval '24 hours';
end; $$;
revoke all on function public.rout_agent_sandbox_register_v2(text, text, text, text, text, text) from public;
grant execute on function public.rout_agent_sandbox_register_v2(text, text, text, text, text, text) to rout_app;
-- The pre-0314 register counted creation attempts; leaving it callable
-- would bypass unclaimed counting and the egress buckets.
revoke all on function public.rout_agent_sandbox_register(text, text, text, text) from public, rout_app;

-- 3. Idempotency records: hashes and a result reference, never secrets.
create table if not exists public.agent_idempotency_keys (
  scope_hash   text not null,
  key_hash     text not null,
  request_hash text not null,
  status       text not null default 'in_progress',
  sandbox_id   uuid references public.agent_sandboxes (id) on delete cascade,
  workspace_id uuid,
  slug         text,
  created_at   timestamptz not null default pg_catalog.now(),
  completed_at timestamptz,
  expires_at   timestamptz not null default (pg_catalog.now() + interval '24 hours'),
  primary key (scope_hash, key_hash),
  constraint agent_idempotency_scope_hash check (scope_hash ~ '^[0-9a-f]{64}$'),
  constraint agent_idempotency_key_hash check (key_hash ~ '^[0-9a-f]{64}$'),
  constraint agent_idempotency_request_hash check (request_hash ~ '^[0-9a-f]{64}$'),
  constraint agent_idempotency_status check (status in ('in_progress', 'completed'))
);
create index if not exists agent_idempotency_keys_sandbox_idx
  on public.agent_idempotency_keys (sandbox_id);
revoke all on public.agent_idempotency_keys from public, rout_app;
alter table public.agent_idempotency_keys enable row level security;

create or replace function public.rout_agent_idempotency_claim(
  p_scope_hash text, p_key_hash text, p_request_hash text
)
returns table(state text, sandbox_id uuid, workspace_id uuid, slug text, expires_at timestamptz)
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
declare v_row public.agent_idempotency_keys%rowtype;
begin
  -- An expired record (its sandbox lived its 24 h) no longer replays.
  delete from public.agent_idempotency_keys k
   where k.scope_hash = p_scope_hash and k.key_hash = p_key_hash
     and k.expires_at <= pg_catalog.now();
  insert into public.agent_idempotency_keys (scope_hash, key_hash, request_hash)
  values (p_scope_hash, p_key_hash, p_request_hash)
  on conflict (scope_hash, key_hash) do nothing
  returning * into v_row;
  if found then
    return query select 'claimed'::text, null::uuid, null::uuid, null::text, v_row.expires_at;
    return;
  end if;
  select * into v_row from public.agent_idempotency_keys k
   where k.scope_hash = p_scope_hash and k.key_hash = p_key_hash
   for update;
  if not found then
    -- Lost a race with the expiry delete above; the caller retries.
    return query select 'in_progress'::text, null::uuid, null::uuid, null::text, null::timestamptz;
    return;
  end if;
  if v_row.request_hash <> p_request_hash then
    return query select 'conflict'::text, null::uuid, null::uuid, null::text, v_row.expires_at;
    return;
  end if;
  if v_row.status = 'completed' then
    return query select 'completed'::text, v_row.sandbox_id, v_row.workspace_id, v_row.slug, v_row.expires_at;
    return;
  end if;
  -- In progress: a live lease makes concurrent retries wait (409); a stale
  -- lease means the first attempt died, so the same request takes over.
  if v_row.created_at > pg_catalog.now() - interval '5 minutes' then
    return query select 'in_progress'::text, null::uuid, null::uuid, null::text, v_row.expires_at;
    return;
  end if;
  update public.agent_idempotency_keys k
     set created_at = pg_catalog.now(), expires_at = pg_catalog.now() + interval '24 hours'
   where k.scope_hash = p_scope_hash and k.key_hash = p_key_hash
   returning * into v_row;
  return query select 'claimed'::text, null::uuid, null::uuid, null::text, v_row.expires_at;
end; $$;
revoke all on function public.rout_agent_idempotency_claim(text, text, text) from public;
grant execute on function public.rout_agent_idempotency_claim(text, text, text) to rout_app;

create or replace function public.rout_agent_idempotency_complete(
  p_scope_hash text, p_key_hash text, p_sandbox_id uuid,
  p_workspace_id uuid, p_slug text, p_expires_at timestamptz
)
returns boolean
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
begin
  update public.agent_idempotency_keys k
     set status = 'completed', sandbox_id = p_sandbox_id, workspace_id = p_workspace_id,
         slug = p_slug, expires_at = p_expires_at, completed_at = pg_catalog.now()
   where k.scope_hash = p_scope_hash and k.key_hash = p_key_hash and k.status = 'in_progress';
  return found;
end; $$;
revoke all on function public.rout_agent_idempotency_complete(text, text, uuid, uuid, text, timestamptz) from public;
grant execute on function public.rout_agent_idempotency_complete(text, text, uuid, uuid, text, timestamptz) to rout_app;

create or replace function public.rout_agent_idempotency_release(p_scope_hash text, p_key_hash text)
returns boolean
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
begin
  delete from public.agent_idempotency_keys k
   where k.scope_hash = p_scope_hash and k.key_hash = p_key_hash and k.status = 'in_progress';
  return found;
end; $$;
revoke all on function public.rout_agent_idempotency_release(text, text) from public;
grant execute on function public.rout_agent_idempotency_release(text, text) to rout_app;

-- 4. Claim rotation: old link + code die with the new pair's birth.
-- Bounded at 5 rotations per sandbox lifetime (MAX_CLAIM_ROTATIONS in
-- agent-protocol.ts): repeatable enough to recover a lost response, never
-- an unbounded mint. A refused rotation leaves the previous pair valid.
-- p_draft is the re-wrapped sealed envelope, or null for a legacy plaintext
-- draft (hashes still rotate; there is no wrap to replace).
create or replace function public.rout_agent_sandbox_rotate_claim(
  p_key_hash text, p_token_hash text, p_code_hash text, p_draft jsonb
)
returns table(workspace_id uuid, slug text, expires_at timestamptz, rotations integer)
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
declare v_s public.agent_sandboxes%rowtype; v_slug text; v_rotations integer; v_current integer;
begin
  select * into v_s from public.agent_sandboxes s
   where s.key_hash = p_key_hash and s.revoked_at is null and s.expires_at > pg_catalog.now()
   for update;
  if not found or v_s.workspace_id is null then raise exception 'sandbox_invalid'; end if;
  select c.claim_rotations into v_current from public.agent_workspace_claims c
   where c.workspace_id = v_s.workspace_id and c.claimed_at is null
     and c.expires_at > pg_catalog.now()
   for update;
  if not found then raise exception 'sandbox_claimed'; end if;
  if v_current >= 5 then raise exception 'sandbox_rotation_limit'; end if;
  update public.agent_workspace_claims c
     set token_hash = p_token_hash, code_hash = p_code_hash,
         claim_rotations = c.claim_rotations + 1
   where c.workspace_id = v_s.workspace_id and c.claimed_at is null
     and c.expires_at > pg_catalog.now()
   returning c.claim_rotations into v_rotations;
  if not found then raise exception 'sandbox_claimed'; end if;
  if p_draft is not null then
    if pg_catalog.jsonb_typeof(p_draft) <> 'object' then raise exception 'validation: draft must be an object'; end if;
    update public.workspace_profile_drafts d set payload = p_draft, updated_at = pg_catalog.now()
     where d.workspace_id = v_s.workspace_id;
  end if;
  select w.slug into v_slug from public.workspaces w where w.id = v_s.workspace_id;
  return query select v_s.workspace_id, v_slug, v_s.expires_at, v_rotations;
end; $$;
revoke all on function public.rout_agent_sandbox_rotate_claim(text, text, text, jsonb) from public;
grant execute on function public.rout_agent_sandbox_rotate_claim(text, text, text, jsonb) to rout_app;

-- 5. Nothing public before claim (db/0155 + db/0300 bodies, plus the guard).
create or replace function public.rout_public_workspace(p_slug text)
  returns table(name text, slug text, avatar_url text, description text, domain text, profile_handle text, public_profile jsonb)
  language sql stable security definer set search_path = pg_catalog, pg_temp
  as $$
  select w.name, w.slug, w.avatar_url, w.description,
         case when w.domain_verified_at is not null then w.domain end,
         (select p.username from public.profiles p
           where p.workspace_id = w.id and coalesce((p.display_prefs->>'publicProfile')::boolean, true)
           order by p.created_at limit 1),
         case when coalesce((w.public_profile->>'published')::boolean, false) then w.public_profile else '{}'::jsonb end
  from public.workspaces w
 where w.slug = pg_catalog.lower(p_slug)
   and not exists (select 1 from public.agent_workspace_claims c
                    where c.workspace_id = w.id and c.claimed_at is null)
 limit 1 $$;
revoke all on function public.rout_public_workspace(text) from public;
grant execute on function public.rout_public_workspace(text) to rout_app;

create or replace function public.rout_public_workspace_trust(p_slug text)
  returns jsonb
  language sql stable security definer set search_path = pg_catalog, pg_temp
  as $$
  with w as (select x.* from public.workspaces x
              where x.slug = pg_catalog.lower(p_slug)
                and not exists (select 1 from public.agent_workspace_claims c
                                 where c.workspace_id = x.id and c.claimed_at is null)
              limit 1),
  dom as (select a.* from public.workspace_trust_attestations a, w
           where a.workspace_id = w.id and a.layer = 'domain' and a.status = 'active' and a.domain = w.domain
             and (a.expires_at is null or a.expires_at > pg_catalog.now())),
  ent as (select a.* from public.workspace_trust_attestations a, w
           where a.workspace_id = w.id and a.layer = 'entity' and a.status = 'active' and a.expires_at > pg_catalog.now()),
  man as (select m.* from public.workspace_mandates m, w, ent
           where m.workspace_id = w.id and m.attestation_id = ent.id and m.expires_at > pg_catalog.now()
             and public.rout_user_has_legal_identity(m.holder_user_id)
             and exists (select 1 from public.workspace_members wm where wm.workspace_id = w.id and wm.user_id = m.holder_user_id
                          and wm.role::text in ('owner', 'admin'))
             and (m.level = 'proven' or exists (select 1 from dom where dom.kind = 'dns_txt')))
  select pg_catalog.jsonb_build_object(
    'entityType', case when w.entity_type = 'INDIVIDUAL_CREATOR'
          and exists (select 1 from public.agent_sandboxes s where s.workspace_id = w.id and s.revoked_at is null)
          and not exists (select 1 from public.workspace_members m where m.workspace_id = w.id and m.role::text = 'owner')
         then 'AUTONOMOUS_AGENT' else w.entity_type end,
    'domain', (select pg_catalog.jsonb_build_object('name', dom.domain, 'kind', dom.kind, 'verifiedAt', dom.verified_at,
                 'lastCheckedAt', dom.last_checked_at) from dom),
    'entity', (select pg_catalog.jsonb_build_object('kind', ent.kind, 'country', ent.country, 'publicName', ent.public_name,
                 'verifiedAt', ent.verified_at, 'expiresAt', ent.expires_at) from ent),
    'mandate', (select pg_catalog.jsonb_build_object('level', m.level, 'activatedAt', m.activated_at, 'expiresAt', m.expires_at)
                  from man m where m.status = 'active' order by (m.level = 'proven') desc, m.activated_at desc limit 1),
    'mandateFrozen', exists (select 1 from man m where m.status = 'frozen'),
    'ownerSovereign', exists (select 1 from public.workspace_members m where m.workspace_id = w.id and m.role::text = 'owner'
                               and public.rout_user_has_legal_identity(m.user_id)))
  from w
$$;
revoke all on function public.rout_public_workspace_trust(text) from public;
grant execute on function public.rout_public_workspace_trust(text) to rout_app;
