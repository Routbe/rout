-- 0326 — S1 read-only vervolg, domein publiek profiel/workspace/social (forward-only).
-- Classificatie van alle resterende G/C-definers staat in
-- docs/security/definer-caller-checks.md (sectie 0326); deze migratie
-- raakt alleen de functies die daar als guard-*/fix-public/revoke-app
-- staan. Publiek-bedoelde reads blijven publiek (geen blanket-guard die
-- ingelogde publieke flows breekt), al-gebonden functies worden niet
-- herschreven maar in de test op hun binding gepind.
-- Guard-semantiek als 0313-0321: geen rout.current_user_id-context =
-- systeem-pad, gewone sessie wordt geweigerd (42501), admin altijd.
-- Legitieme server-callers maken hun context expliciet leeg.
-- Restrisico: context-loze rout_app-compromittering kan guard-sys nog
-- aanroepen tot de rol-splitsing-contractstap rout_app-EXECUTE intrekt.
-- Nummering: hernummer bij merge als de stack-volgorde wijzigt
-- (schema-level + snapshot mee regenereren); 0319/0320 zijn #49/#51.

do $mig_guard$
begin
  if pg_catalog.to_regprocedure('public.get_public_profile(text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.get_public_profile(_username text)
 RETURNS TABLE(id uuid, username text, display_name text, tagline text, bio text, avatar_url text, favicon_url text, theme text, card_style text, blocks jsonb, business_info jsonb, tier text, status text, verified boolean, verified_at timestamp with time zone, is_early_believer boolean, is_suspended boolean, is_banned boolean, subdomain_enabled boolean, custom_domain text, bluesky_did text, created_at timestamp with time zone, show_email_publicly boolean, forwarding_email text)
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
  select
    p.id, p.username, p.display_name, p.tagline, p.bio, p.avatar_url, p.favicon_url,
    p.theme, p.card_style, p.blocks, p.business_info, p.tier, p.status, p.verified,
    p.verified_at, p.is_early_believer, p.is_suspended, p.is_banned,
    p.subdomain_enabled, p.custom_domain, p.bluesky_did, p.created_at,
    p.show_email_publicly,
    case when p.show_email_publicly then p.forwarding_email else null end
  from public.profiles p
  where p.username = lower(_username)
    and (
      (coalesce((p.display_prefs ->> 'publicProfile')::boolean, true)
       and not coalesce(p.is_banned, false) and not coalesce(p.is_suspended, false))
      or public.rout_current_user_id() = p.id
      or public.rout_caller_is_admin()
    )
  limit 1;
$function$
$mig$;
  end if;
  if pg_catalog.to_regprocedure('public.resolve_short_link(text)') is not null then
    execute $mig$
CREATE OR REPLACE FUNCTION public.resolve_short_link(_slug text)
 RETURNS TABLE(id uuid, status text, target_url text)
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
  select q.id,
    case
      when not q.is_active then 'disabled'
      when q.expires_at is not null and q.expires_at < now() then 'expired'
      else 'ok'
    end as status,
    case when q.is_active and (q.expires_at is null or q.expires_at >= now())
         then q.target_url else null end
  from public.tracked_qrs q
  where q.slug = lower(_slug)
  limit 1;
$function$
$mig$;
  end if;
end $mig_guard$;

-- ---------------------------------------------------------------- grants
do $mig_guard$
declare f text;
begin
  foreach f in array array[
    'public.get_public_profile(text)',
    'public.resolve_short_link(text)'
  ] loop
    if pg_catalog.to_regprocedure(f) is not null then
      execute pg_catalog.format('revoke execute on function %s from public', f);
      execute pg_catalog.format('grant execute on function %s to rout_app', f);
      if exists (select 1 from pg_catalog.pg_roles where rolname = 'rout_system') then
        execute pg_catalog.format('grant execute on function %s to rout_system', f);
      end if;
    end if;
  end loop;
end $mig_guard$;
