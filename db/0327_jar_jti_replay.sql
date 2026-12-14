-- 0327: JAR (RFC 9101) jti-replaybescherming, persistent en atomair.
--
-- Een signed request object is eenmalig: op het beslismoment (consent
-- ja/nee of silent) claimt de app de verplichte jti via
-- rout_oauth_jar_jti_claim. De claim is één INSERT op de unieke
-- (client_id, jti_hash)-primary-key — geen in-memory set die een tweede
-- node of een herstart vergeet. Alleen de SHA-256-hash van de jti wordt
-- bewaard (genamespaced "jar:" in de hash-input, zie jar.server.ts),
-- nooit de ruwe jti. expires_at is de exp van het object plus
-- klok-skew; verlopen rijen worden opportunistisch opgeruimd in de
-- claim-functie zelf (zelfde patroon als db/0320 assertion-jti).
--
-- Voorbereid, NIET toegepast: toepassen op Neon alleen na expliciete
-- akkoord van de eigenaar, met de exacte SQL vooraf getoond.

create table if not exists public.oauth_jar_jti (
  client_id text not null check (pg_catalog.char_length(client_id) <= 500),
  jti_hash text not null check (pg_catalog.char_length(jti_hash) between 20 and 100),
  expires_at timestamp with time zone not null,
  primary key (client_id, jti_hash)
);
create index if not exists oauth_jar_jti_expires_at_idx
  on public.oauth_jar_jti (expires_at);
alter table public.oauth_jar_jti enable row level security;
revoke all on table public.oauth_jar_jti from public, rout_app;

create or replace function public.rout_oauth_jar_jti_claim(
  p_client text, p_jti_hash text, p_expires_at timestamp with time zone)
returns boolean
language plpgsql
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare v_rows integer;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_oauth_jar_jti_claim: system or admin only' using errcode = '42501';
  end if;
  if p_client is null or pg_catalog.length(p_client) not between 1 and 500
     or p_jti_hash is null or pg_catalog.length(p_jti_hash) not between 20 and 100
     or p_expires_at is null then
    return false;
  end if;
  insert into public.oauth_jar_jti (client_id, jti_hash, expires_at)
  values (p_client, p_jti_hash,
          least(greatest(p_expires_at, now() + pg_catalog.make_interval(secs => 60)),
                now() + pg_catalog.make_interval(secs => 900)))
  on conflict do nothing;
  get diagnostics v_rows = row_count;
  delete from public.oauth_jar_jti j
   where j.ctid in (select j2.ctid from public.oauth_jar_jti j2
                     where j2.expires_at < now() limit 200);
  return v_rows = 1;
end $function$;
revoke all on function public.rout_oauth_jar_jti_claim(text, text, timestamp with time zone) from public;
grant execute on function public.rout_oauth_jar_jti_claim(text, text, timestamp with time zone) to rout_app;
