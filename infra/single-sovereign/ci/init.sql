CREATE ROLE rout_app LOGIN PASSWORD 'ci-rout-app-password';
GRANT CONNECT ON DATABASE rout TO rout_app;
-- Minimal Neon 0334 shape exercised by G0 boot: Better Auth stores the
-- WebAuthn challenge in neon_auth.verification. Without it the passkey
-- options endpoint is a 500 against an otherwise healthy empty DB.
CREATE SCHEMA neon_auth;
CREATE TABLE neon_auth.verification (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  identifier text NOT NULL,
  value text NOT NULL,
  "expiresAt" timestamptz NOT NULL,
  "createdAt" timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX verification_identifier_idx ON neon_auth.verification (identifier);
GRANT USAGE ON SCHEMA neon_auth TO rout_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON neon_auth.verification TO rout_app;
CREATE TABLE neon_auth."user" (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text NOT NULL, email text NOT NULL, "emailVerified" boolean NOT NULL DEFAULT false, image text, "createdAt" timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP, "updatedAt" timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP, role text, banned boolean, "banReason" text, "banExpires" timestamptz, "twoFactorEnabled" boolean);
CREATE TABLE neon_auth.session (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), "expiresAt" timestamptz NOT NULL, token text NOT NULL, "createdAt" timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP, "updatedAt" timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP, "ipAddress" text CONSTRAINT session_ipaddress_always_null CHECK ("ipAddress" IS NULL), "userAgent" text, "userId" uuid NOT NULL, "impersonatedBy" text, "activeOrganizationId" text);
CREATE TABLE neon_auth.account (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), "accountId" text NOT NULL, "providerId" text NOT NULL, "userId" uuid NOT NULL, "accessToken" text, "refreshToken" text, "idToken" text, "accessTokenExpiresAt" timestamptz, "refreshTokenExpiresAt" timestamptz, scope text, password text, "createdAt" timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP, "updatedAt" timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE neon_auth.passkey (id text PRIMARY KEY, name text, "publicKey" text NOT NULL, "userId" text NOT NULL, "credentialID" text NOT NULL, counter integer NOT NULL, "deviceType" text NOT NULL, "backedUp" boolean NOT NULL, transports text, "createdAt" timestamptz, aaguid text);
CREATE TABLE neon_auth."twoFactor" (id text PRIMARY KEY, secret text NOT NULL, "backupCodes" text NOT NULL, "userId" text NOT NULL, verified boolean, "failedVerificationCount" integer, "lockedUntil" timestamptz);
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA neon_auth TO rout_app;

-- Mail+500 e2e seed (2026-12-19): real magic-link flow through Caddy
-- with the db/0334 CHECK above active. Owner e-mail so the admin
-- portal may receive sign-in mail; login_codes + OTP functions mirror
-- db/0232 semantics for the 6-digit code.
CREATE TABLE public.users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), auth_user_id uuid,
  email text NOT NULL DEFAULT '', email_normalized text GENERATED ALWAYS AS (lower(email)) STORED,
  email_confirmed_at timestamptz, last_sign_in_at timestamptz,
  user_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  app_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  is_disabled boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  account_status text NOT NULL DEFAULT 'active'
);
CREATE TABLE public.login_codes (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), email_hash text NOT NULL, code_hash text NOT NULL, link text NOT NULL, expires_at timestamptz NOT NULL, attempts int NOT NULL DEFAULT 0, created_at timestamptz NOT NULL DEFAULT now());
CREATE OR REPLACE FUNCTION public.rout_stateless_otp_issue(p_kind text, p_key text, p_code_hash text, p_payload text, p_ttl_sec int)
RETURNS text LANGUAGE plpgsql AS $$
BEGIN
  IF p_kind <> 'login_code' THEN RAISE EXCEPTION 'unknown code kind'; END IF;
  DELETE FROM public.login_codes WHERE email_hash = p_key OR expires_at < now();
  INSERT INTO public.login_codes (email_hash, code_hash, link, expires_at, attempts)
  VALUES (p_key, p_code_hash, p_payload, now() + make_interval(secs => p_ttl_sec), 0);
  RETURN 'issued';
END $$;
CREATE OR REPLACE FUNCTION public.rout_stateless_otp_verify(p_kind text, p_key text, p_code text)
RETURNS TABLE (outcome text, payload text, attempts_left int) LANGUAGE plpgsql AS $$
DECLARE l public.login_codes; v_hash text; v_attempts int;
BEGIN
  v_hash := encode(sha256(convert_to(p_key || ':' || p_code, 'UTF8')), 'hex');
  DELETE FROM public.login_codes c WHERE c.email_hash = p_key AND c.code_hash = v_hash
    AND c.expires_at > now() AND c.attempts < 5 RETURNING * INTO l;
  IF l.id IS NOT NULL THEN outcome := 'ok'; payload := l.link; RETURN NEXT; RETURN; END IF;
  UPDATE public.login_codes c SET attempts = c.attempts + 1
   WHERE c.email_hash = p_key AND c.expires_at > now() RETURNING c.attempts INTO v_attempts;
  IF v_attempts IS NULL THEN outcome := 'missing'; RETURN NEXT; RETURN; END IF;
  IF v_attempts >= 5 THEN
    DELETE FROM public.login_codes c WHERE c.email_hash = p_key;
    outcome := 'locked'; attempts_left := 0; RETURN NEXT; RETURN;
  END IF;
  outcome := 'wrong'; attempts_left := 5 - v_attempts; RETURN NEXT;
END $$;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.users, public.login_codes TO rout_app;
GRANT EXECUTE ON FUNCTION public.rout_stateless_otp_issue(text,text,text,text,int), public.rout_stateless_otp_verify(text,text,text) TO rout_app;
INSERT INTO neon_auth."user" (id, name, email, "emailVerified", "twoFactorEnabled")
VALUES ('00000000-0000-4000-8000-0000000000aa', 'CI Owner', 'hallo@rout.be', true, false);
INSERT INTO public.users (id, auth_user_id, email, email_confirmed_at, user_metadata)
VALUES ('00000000-0000-4000-8000-0000000000aa',
        '00000000-0000-4000-8000-0000000000aa', 'hallo@rout.be', now(),
        '{"neon_auth_id":"00000000-0000-4000-8000-0000000000aa","full_name":"CI Owner"}'::jsonb);
-- Passkey-signup member whose e-mail is NOT verified yet (2026-12-22):
-- magic-link verify for this row takes Better Auth's
-- revokeUnprovenAccountAccess reserve path, which 500'd live when the
-- deterministic reserve id reached the uuid primary key as base64url.
INSERT INTO neon_auth."user" (id, name, email, "emailVerified", "twoFactorEnabled")
VALUES ('00000000-0000-4000-8000-0000000000bb', 'CI Unverified', 'unverified@rout.be', false, false);
INSERT INTO public.users (id, auth_user_id, email, user_metadata)
VALUES ('00000000-0000-4000-8000-0000000000bb',
        '00000000-0000-4000-8000-0000000000bb', 'unverified@rout.be',
        '{"neon_auth_id":"00000000-0000-4000-8000-0000000000bb","full_name":"CI Unverified"}'::jsonb);
CREATE TABLE public.altcha_used (signature text PRIMARY KEY, expires_at timestamptz NOT NULL);
CREATE TABLE public.signin_throttle (identity_hash text PRIMARY KEY, failures int NOT NULL DEFAULT 0, window_started_at timestamptz NOT NULL DEFAULT now());
CREATE OR REPLACE FUNCTION public.rout_altcha_verify_and_burn(p_signature text, p_expires_at timestamptz)
RETURNS text LANGUAGE plpgsql AS $$
DECLARE v text;
BEGIN
  IF p_signature IS NULL OR p_signature !~ '^[0-9a-f]{64}$' OR p_expires_at IS NULL THEN RETURN 'invalid'; END IF;
  IF p_expires_at <= now() THEN RETURN 'expired'; END IF;
  IF p_expires_at > now() + interval '1 day' THEN RETURN 'invalid'; END IF;
  INSERT INTO public.altcha_used (signature, expires_at) VALUES (p_signature, p_expires_at)
  ON CONFLICT (signature) DO NOTHING RETURNING signature INTO v;
  RETURN CASE WHEN v IS NULL THEN 'replayed' ELSE 'ok' END;
END $$;
CREATE OR REPLACE FUNCTION public.rout_altcha_purge() RETURNS int LANGUAGE plpgsql AS $$
DECLARE n int; BEGIN DELETE FROM public.altcha_used WHERE expires_at < now(); GET DIAGNOSTICS n = ROW_COUNT; RETURN n; END $$;
CREATE OR REPLACE FUNCTION public.rout_altcha_store_ready() RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN PERFORM 1 FROM public.altcha_used LIMIT 1; RETURN true; END $$;
CREATE OR REPLACE FUNCTION public.rout_signin_throttle_failures(p_identity_hash text)
RETURNS int LANGUAGE sql STABLE AS $$
  SELECT coalesce((SELECT t.failures FROM public.signin_throttle t
    WHERE t.identity_hash = p_identity_hash AND t.window_started_at > now() - interval '15 minutes'), 0)
$$;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.altcha_used, public.signin_throttle TO rout_app;
GRANT EXECUTE ON FUNCTION public.rout_altcha_verify_and_burn(text,timestamptz), public.rout_altcha_purge(), public.rout_altcha_store_ready(), public.rout_signin_throttle_failures(text) TO rout_app;

-- Logged-in dashboard chart fixture seed (2026-12-20): the auth e2e
-- gate client-navigates the real-mail session to /dashboard/assets
-- and the Studio analytics tab and asserts real chart content under
-- Trusted Types enforcement. Minimal baseline-shaped tables for the
-- owner above: one tracked QR with scans spread over the last days
-- (sparkline + recharts series) and profile visits on several days
-- (visitor day chart). Counts vary per day so bar heights differ.
CREATE TABLE public.tracked_qrs (
  id uuid PRIMARY KEY, user_id uuid, slug text NOT NULL,
  dashboard_token text NOT NULL, kind text NOT NULL, label text,
  target_type text NOT NULL, target_url text NOT NULL,
  custom_domain text, short_link_enabled boolean NOT NULL DEFAULT false,
  is_active boolean NOT NULL DEFAULT true, expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(), workspace_id uuid
);
CREATE TABLE public.qr_scans (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tracked_qr_id uuid NOT NULL, scanned_at timestamptz NOT NULL,
  country text, device text, browser text, os text, user_agent text
);
CREATE TABLE public.saved_qrs (
  id uuid PRIMARY KEY, user_id uuid NOT NULL, name text NOT NULL,
  qr_type text NOT NULL, qr_value text NOT NULL,
  config jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE public.profile_visits (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  profile_user_id uuid, handle text NOT NULL, space text NOT NULL,
  path text, locale text, country text, device text, visitor_hash text,
  created_at timestamptz NOT NULL DEFAULT now(), workspace_id uuid
);
CREATE TABLE public.profile_link_clicks (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  profile_user_id uuid, handle text NOT NULL, block_id text NOT NULL,
  label text, space text NOT NULL, visitor_hash text,
  created_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT, INSERT, UPDATE, DELETE ON public.tracked_qrs, public.qr_scans,
  public.saved_qrs, public.profile_visits, public.profile_link_clicks TO rout_app;
INSERT INTO public.tracked_qrs (id, user_id, slug, dashboard_token, kind, label, target_type, target_url)
VALUES ('00000000-0000-4000-8000-0000000000bb',
        '00000000-0000-4000-8000-0000000000aa',
        'ci-chart', 'ci-dashboard-token', 'link', 'CI chart QR',
        'url', 'https://rout.be/');
INSERT INTO public.saved_qrs (id, user_id, name, qr_type, qr_value)
VALUES ('00000000-0000-4000-8000-0000000000cc',
        '00000000-0000-4000-8000-0000000000aa',
        'CI saved QR', 'url', 'https://rout.be/');
INSERT INTO public.qr_scans (tracked_qr_id, scanned_at)
SELECT '00000000-0000-4000-8000-0000000000bb',
       now() - make_interval(days => d, hours => h)
  FROM (VALUES (0,1),(0,2),(0,3),(0,4),(0,5),(0,6),
               (1,1),(1,2),(1,3),
               (3,1),(3,2),(3,3),(3,4),(3,5),(3,6),(3,7),(3,8),
               (6,1),(6,2),
               (10,1),(10,2),(10,3),(10,4)) AS s(d,h);
INSERT INTO public.profile_visits (profile_user_id, handle, space, path, locale, country, device, visitor_hash, created_at)
SELECT '00000000-0000-4000-8000-0000000000aa', 'ci-owner', 'root', '/',
       'nl', 'BE', 'mobile', 'ci-visitor-' || n,
       now() - make_interval(days => d, hours => h)
  FROM (VALUES (0,1,1),(0,2,2),(0,3,3),(0,4,4),
               (2,1,5),(2,2,6),
               (5,1,7),(5,2,8),(5,3,9),(5,4,10),(5,5,11),(5,6,12)) AS s(d,h,n);
INSERT INTO public.profile_link_clicks (profile_user_id, handle, block_id, label, space, visitor_hash, created_at)
VALUES ('00000000-0000-4000-8000-0000000000aa', 'ci-owner', 'ci-block',
        'CI link', 'root', 'ci-visitor-1', now() - interval '1 day');

-- Session bridge for the logged-in fixture: bridgeIdentity resolves
-- the member through rout_resolve_account (db/0277 semantics) and
-- reads public.users; without these the post-auth landing answers
-- session_missing despite a valid session cookie, which the old
-- cookie-only assertion could not see.
CREATE TABLE public.profiles (
  id uuid PRIMARY KEY, username text, display_name text, blocks jsonb NOT NULL DEFAULT '[]'::jsonb
);
GRANT SELECT, INSERT, UPDATE, DELETE ON public.profiles TO rout_app;
INSERT INTO public.profiles (id, username, display_name)
VALUES ('00000000-0000-4000-8000-0000000000aa', 'ci-owner', 'CI Owner');
CREATE OR REPLACE FUNCTION public.rout_current_user_id() RETURNS uuid
  LANGUAGE sql STABLE
  AS $$ SELECT nullif(current_setting('rout.user_id', true), '')::uuid $$;
CREATE OR REPLACE FUNCTION public.rout_resolve_account(p_identifier text)
RETURNS TABLE(user_id uuid, email text, username text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
  SELECT u.id, CASE WHEN u.email_normalized = pg_catalog.lower(p_identifier) THEN u.email END, p.username
    FROM public.users u LEFT JOIN public.profiles p ON p.id = u.id
   WHERE public.rout_current_user_id() IS NOT NULL AND u.account_status = 'active'
     AND (pg_catalog.lower(p.username) = pg_catalog.lower(pg_catalog.ltrim(p_identifier, '@'))
          OR u.email_normalized = pg_catalog.lower(p_identifier))
   LIMIT 1
$$;
GRANT EXECUTE ON FUNCTION public.rout_current_user_id(),
  public.rout_resolve_account(text) TO rout_app;

-- Account row for the logged-in fixture: getMyAccount joins profiles
-- with user_roles and reads the private columns; the root-handle
-- gate reads identity_verifications. Without these the authenticated
-- layout never finishes its account check.
ALTER TABLE public.profiles
  ADD COLUMN email text, ADD COLUMN avatar_url text, ADD COLUMN tier text,
  ADD COLUMN status text, ADD COLUMN verified boolean NOT NULL DEFAULT false,
  ADD COLUMN verified_at timestamptz,
  ADD COLUMN is_early_believer boolean NOT NULL DEFAULT false,
  ADD COLUMN is_paid boolean NOT NULL DEFAULT false,
  ADD COLUMN show_email_publicly boolean NOT NULL DEFAULT false,
  ADD COLUMN forwarding_email text,
  ADD COLUMN forwarding_email_verified boolean NOT NULL DEFAULT false,
  ADD COLUMN forwarding_email_token text,
  ADD COLUMN forwarding_email_token_expires_at timestamptz,
  ADD COLUMN bluesky_did text, ADD COLUMN tagline text,
  ADD COLUMN favicon_url text, ADD COLUMN theme text, ADD COLUMN card_style text,
  ADD COLUMN verified_legal_name text, ADD COLUMN legal_first_name text,
  ADD COLUMN legal_last_name text, ADD COLUMN last_city text,
  ADD COLUMN last_country text, ADD COLUMN last_location_at timestamptz;
UPDATE public.profiles SET email = 'hallo@rout.be', tier = 'free', status = 'active'
 WHERE id = '00000000-0000-4000-8000-0000000000aa';
CREATE TABLE public.user_roles (user_id uuid NOT NULL, role text NOT NULL);
CREATE TABLE public.identity_verifications (
  user_id uuid PRIMARY KEY, is_verified boolean NOT NULL DEFAULT false,
  verification_provider text
);
GRANT SELECT, INSERT, UPDATE, DELETE ON public.user_roles,
  public.identity_verifications TO rout_app;
INSERT INTO public.user_roles (user_id, role)
VALUES ('00000000-0000-4000-8000-0000000000aa', 'member');

-- Onboarding gate: without KYC the member may not hold a root
-- handle, so the name-onboarding dialog sends anyone without an
-- alias handle to /claim. Seed the finished alias onboarding.
CREATE TABLE public.alias_profiles (
  user_id uuid PRIMARY KEY, handle text NOT NULL, display_name text,
  tagline text, bio text, avatar_url text, favicon_url text,
  theme text NOT NULL DEFAULT 'default', card_style text NOT NULL DEFAULT 'default',
  blocks jsonb NOT NULL DEFAULT '[]'::jsonb,
  display_prefs jsonb NOT NULL DEFAULT '{}'::jsonb,
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  profile_descriptions jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE TABLE public.profile_drafts (
  user_id uuid NOT NULL, space text NOT NULL,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  revision bigint NOT NULL DEFAULT 1, published_revision bigint NOT NULL DEFAULT 1,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(), published_at timestamptz,
  PRIMARY KEY (user_id, space)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON public.alias_profiles,
  public.profile_drafts TO rout_app;
INSERT INTO public.alias_profiles (user_id, handle, display_name)
VALUES ('00000000-0000-4000-8000-0000000000aa', 'ci-owner', 'CI Owner');
INSERT INTO public.profile_drafts (user_id, space, published_at)
VALUES ('00000000-0000-4000-8000-0000000000aa', 'alias', now());

-- Public-profile read (wallet payload, identity card): the fallback
-- query still needs these profile columns or it throws through.
ALTER TABLE public.profiles
  ADD COLUMN bio text, ADD COLUMN profile_descriptions jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN created_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN is_suspended boolean NOT NULL DEFAULT false,
  ADD COLUMN is_banned boolean NOT NULL DEFAULT false,
  ADD COLUMN url_style text, ADD COLUMN show_total_reach boolean NOT NULL DEFAULT false,
  ADD COLUMN total_reach_count bigint NOT NULL DEFAULT 0,
  ADD COLUMN display_prefs jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN country_code text, ADD COLUMN subdomain_alias text,
  ADD COLUMN is_business boolean NOT NULL DEFAULT false, ADD COLUMN business_name text,
  ADD COLUMN is_influencer boolean NOT NULL DEFAULT false;

-- Dashboard widget sources: every CommandCenter/assets panel reads
-- its own table; missing ones surface as uncaught DB exceptions in
-- the browser, which the zero-exception verdict rightly rejects.
-- Minimal query-shaped tables, empty for the CI owner.
CREATE TABLE public.notifications (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL,
  kind text, title text, body text, read_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE public.profile_questions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), owner_id uuid NOT NULL,
  body text, answer text, is_quarantined boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE public.guestbook_entries (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), owner_id uuid NOT NULL,
  body text, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE public.bookings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), host_user_id uuid NOT NULL,
  start_utc timestamptz NOT NULL, status text NOT NULL DEFAULT 'confirmed',
  guest_name text, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE public.oauth_consents (
  user_id uuid NOT NULL, client_id text NOT NULL,
  revoked_at timestamptz, granted_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE public.identity_relays (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL,
  status text NOT NULL DEFAULT 'active'
);
CREATE TABLE public.oauth_clients (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), client_id text NOT NULL, name text
);
CREATE TABLE public.identity_disclosure_logs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL,
  client_id text, disclosed_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE public.lead_captures (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), handle text NOT NULL,
  name text, message text, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE public.oauth_email_forwarding_rules (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid, client_id text
);
CREATE TABLE public.oauth_email_deliveries (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), rule_id uuid,
  status text, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE public.user_presence_connections (
  user_id uuid NOT NULL, provider text, show_on_profile boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE public.user_integrations (
  user_id uuid NOT NULL, provider text, visible boolean NOT NULL DEFAULT true,
  connection_status text, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE public.workspaces (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text, slug text,
  avatar_url text, icon text, category text, plan text
);
CREATE TABLE public.workspace_members (
  workspace_id uuid NOT NULL, user_id uuid NOT NULL, role text NOT NULL DEFAULT 'member'
);
ALTER TABLE public.users ADD COLUMN sunset_at timestamptz,
  ADD COLUMN migrated_to_workspace_id uuid;
CREATE OR REPLACE FUNCTION public.rout_accept_workspace_invites(p_email text)
RETURNS void LANGUAGE sql AS $$ SELECT NULL::void $$;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.notifications,
  public.profile_questions, public.guestbook_entries, public.bookings,
  public.oauth_consents, public.identity_relays, public.oauth_clients,
  public.identity_disclosure_logs, public.lead_captures,
  public.oauth_email_forwarding_rules, public.oauth_email_deliveries,
  public.user_presence_connections, public.user_integrations,
  public.workspaces, public.workspace_members TO rout_app;
GRANT EXECUTE ON FUNCTION public.rout_accept_workspace_invites(text) TO rout_app;

-- LanguageSync reads the account language on every signed-in page;
-- its hook has try/finally without catch, so a missing column is an
-- uncaught rejection on every route.
ALTER TABLE public.profiles ADD COLUMN preferred_language text;

-- Assets panels read notifications.severity and badge_events
-- through the db gateway.
ALTER TABLE public.notifications ADD COLUMN severity text;
CREATE TABLE public.badge_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid,
  badge_slug text, action text, source text, serial_number text,
  created_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT, INSERT, UPDATE, DELETE ON public.badge_events TO rout_app;

-- IdentityCard reads the studio profile on the assets overview;
-- profileQuery selects root_subdomain_status.
ALTER TABLE public.profiles ADD COLUMN root_subdomain_status text;

-- Vercel-exit fase 2 u/r edge fixture: enabled member with DID.
ALTER TABLE public.profiles
  ADD COLUMN subdomain_enabled boolean NOT NULL DEFAULT false,
  ADD COLUMN subdomain_tier text,
  ADD COLUMN redirect_target text,
  ADD COLUMN bluesky_handle text;
UPDATE public.profiles
   SET subdomain_enabled = true, subdomain_alias = 'ci-owner',
       subdomain_tier = 'pro', bluesky_did = 'did:plc:ciownerexample',
       verified = true, is_paid = true
 WHERE id = '00000000-0000-4000-8000-0000000000aa';
