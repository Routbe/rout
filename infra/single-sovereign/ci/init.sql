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
CREATE TABLE neon_auth.session (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), "expiresAt" timestamptz NOT NULL, token text NOT NULL, "createdAt" timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP, "updatedAt" timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP, "ipAddress" text, "userAgent" text, "userId" uuid NOT NULL, "impersonatedBy" text, "activeOrganizationId" text);
CREATE TABLE neon_auth.account (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), "accountId" text NOT NULL, "providerId" text NOT NULL, "userId" uuid NOT NULL, "accessToken" text, "refreshToken" text, "idToken" text, "accessTokenExpiresAt" timestamptz, "refreshTokenExpiresAt" timestamptz, scope text, password text, "createdAt" timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP, "updatedAt" timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE neon_auth.passkey (id text PRIMARY KEY, name text, "publicKey" text NOT NULL, "userId" text NOT NULL, "credentialID" text NOT NULL, counter integer NOT NULL, "deviceType" text NOT NULL, "backedUp" boolean NOT NULL, transports text, "createdAt" timestamptz, aaguid text);
CREATE TABLE neon_auth."twoFactor" (id text PRIMARY KEY, secret text NOT NULL, "backupCodes" text NOT NULL, "userId" text NOT NULL, verified boolean, "failedVerificationCount" integer, "lockedUntil" timestamptz);
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA neon_auth TO rout_app;
