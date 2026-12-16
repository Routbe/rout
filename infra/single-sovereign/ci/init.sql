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
