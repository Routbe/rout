-- 0304: workspace rel="me" links only for proven accounts (SEO Fase 2, 2026-11-24).
--
-- rout_public_workspace_relme (0171) returns every Mastodon/GitHub row a workspace
-- typed in. A rel="me" link vouches for the account, so the public page may only
-- link rows whose ownership check succeeded (is_verified, set server-side by
-- workspace-social.server.ts). This EXPAND adds a reader that returns exactly those;
-- the app uses it as soon as it exists and links nothing for workspaces before that.
-- The 0171 reader stays until a later CONTRACT drops it.
-- Rollback: drop function public.rout_public_workspace_relme_verified(text).

create or replace function public.rout_public_workspace_relme_verified(p_slug text)
returns table(platform text, username text)
language sql stable security definer set search_path = pg_catalog, pg_temp
as $$
  select s.platform, s.username
    from public.workspace_social_links s
    join public.workspaces w on w.id = s.workspace_id
   where w.slug = pg_catalog.lower(p_slug)
     and s.platform in ('mastodon', 'github')
     and s.is_verified is true
   order by s.platform, s.username
$$;

revoke all on function public.rout_public_workspace_relme_verified(text) from public;
do $$ begin
  if exists (select 1 from pg_catalog.pg_roles where rolname = 'rout_app') then
    grant execute on function public.rout_public_workspace_relme_verified(text) to rout_app;
  end if;
end $$;
