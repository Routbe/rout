-- 0329: bounds on Mastodon dynamic app registrations.
--
-- A first-time Fediverse instance makes ROUT POST /api/v1/apps and store
-- one row in mastodon_app_registrations. App code now requires a burned
-- proof-of-work plus fail-closed per-instance/global rate caps before
-- that POST; this migration is the database backstop so the table itself
-- can never grow without bound even if an app path forgets:
--   * registrations unused for 180 days expire (get touches updated_at,
--     so an instance in active use never lapses; put purges expired
--     rows opportunistically);
--   * at most 5000 live registrations: a put for a new pair past the cap
--     returns false instead of inserting;
--   * put gets the same system-or-admin caller guard get received in
--     db/0323 (the app calls both context-less via runSystemQuery).
-- No new table and no new SECURITY DEFINER function: the two existing
-- definers are replaced in place, so the definer inventory is unchanged.
-- Grants are restated explicitly (db/0309 deny-by-default regime).
--
-- Voorbereid, NIET toegepast: toepassen op Neon alleen na expliciete
-- akkoord van de eigenaar, met de exacte SQL vooraf getoond. Code
-- deployed before this migration keeps working (same signatures).

create or replace function public.rout_mastodon_app_get(p_instance text, p_redirect_uri text)
returns table (client_id text, client_secret text)
language plpgsql
volatile
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_mastodon_app_get: system or admin only' using errcode = '42501';
  end if;
  -- Sliding TTL: a registration in active use stays alive; one unused
  -- for 180 days is treated as absent (and purged by the next put).
  return query
    update public.mastodon_app_registrations r
       set updated_at = pg_catalog.now()
     where r.instance = p_instance
       and r.redirect_uri = p_redirect_uri
       and r.updated_at > pg_catalog.now() - pg_catalog.make_interval(days => 180)
    returning r.client_id, r.client_secret;
end
$function$;

create or replace function public.rout_mastodon_app_put(p_instance text, p_redirect_uri text, p_client_id text, p_client_secret text)
returns boolean
language plpgsql
volatile
security definer
set search_path to 'pg_catalog', 'pg_temp'
as $function$
declare
  v_inserted boolean;
begin
  if public.rout_current_user_id() is not null and not public.rout_caller_is_admin() then
    raise exception 'rout_mastodon_app_put: system or admin only' using errcode = '42501';
  end if;
  if p_instance is null or p_instance !~ '^[a-z0-9.-]{1,253}$' or p_redirect_uri is null or pg_catalog.length(p_redirect_uri) not between 8 and 2000
     or p_redirect_uri !~ '^https?://' or coalesce(pg_catalog.length(p_client_id), 0) not between 1 and 500
     or coalesce(pg_catalog.length(p_client_secret), 0) not between 1 and 500 then
    raise exception 'invalid registration' using errcode = '22023';
  end if;
  -- Opportunistic TTL purge, bounded so one put never scans forever.
  delete from public.mastodon_app_registrations r
   where r.ctid in (select r2.ctid from public.mastodon_app_registrations r2
                     where r2.updated_at <= pg_catalog.now() - pg_catalog.make_interval(days => 180)
                     limit 200);
  -- Global cap backstop: refuse new pairs past 5000 live registrations.
  if not exists (select 1 from public.mastodon_app_registrations r
                  where r.instance = p_instance and r.redirect_uri = p_redirect_uri)
     and (select pg_catalog.count(*) from public.mastodon_app_registrations) >= 5000 then
    return false;
  end if;
  insert into public.mastodon_app_registrations (instance, redirect_uri, client_id, client_secret)
  values (p_instance, p_redirect_uri, p_client_id, p_client_secret)
  on conflict (instance, redirect_uri) do nothing;
  v_inserted := found;
  return v_inserted;
end
$function$;

revoke all on function public.rout_mastodon_app_get(text, text) from public;
revoke all on function public.rout_mastodon_app_put(text, text, text, text) from public;
grant execute on function public.rout_mastodon_app_get(text, text) to rout_app;
grant execute on function public.rout_mastodon_app_put(text, text, text, text) to rout_app;
do $$
begin
  if exists (select 1 from pg_catalog.pg_roles where rolname = 'rout_system') then
    grant execute on function public.rout_mastodon_app_get(text, text) to rout_system;
    grant execute on function public.rout_mastodon_app_put(text, text, text, text) to rout_system;
  end if;
end $$;
