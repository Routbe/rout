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
CREATE TABLE public.users (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), auth_user_id uuid, user_metadata jsonb NOT NULL DEFAULT '{}'::jsonb);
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
INSERT INTO public.users (auth_user_id) VALUES ('00000000-0000-4000-8000-0000000000aa');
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
