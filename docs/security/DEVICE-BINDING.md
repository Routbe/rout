# Device-bound sessions + side-channel shaping (CEILING-6)

Status: implemented behind `ROUT_DEVICE_BINDING=1` (enforcement off by
default; enrolment endpoints always live). No migration, no raw token
storage. Companion audit: `docs/security/SESSION-BINDING-AUDIT.md` (S1/S2).

## Model

A bound session must periodically prove possession of a device private key
that cannot be exported:

- **Native DBSC** (W3C Device Bound Session Credentials draft): Chrome
  generates a hardware-backed ES256 key (TPM/Secure Enclave where
  available), registers at `/api/v1/auth/dbsc/register` after a
  `Secure-Session-Registration: (ES256);path=…;challenge=…` header on the
  post-login landing (`/auth/continue`) or the device-binding status
  answer, and refreshes the short-lived bound cookie (600 s) at
  `/api/v1/auth/dbsc/refresh` by signing a `Secure-Session-Challenge`
  (`dbsc+jwt` proof, key in the header only at registration).
- **WebCrypto fallback** (every other browser): ECDSA P-256 generated with
  `extractable: false`, stored as a CryptoKey in IndexedDB
  (`src/lib/auth/device-binding-client.ts`). Only the public JWK leaves the
  browser. Challenge-response rounds run against
  `/api/v1/auth/device-binding` for `enroll`, `refresh` and `sensitive`.

The server stores nothing: the binding credential is an HMAC-signed token
(own label `device-binding:`) carrying member id, an HMAC binding of the
sign-in session (never the raw session token), the public JWK, method and
a fixed 30-day expiry. Challenges are signed, purpose-bound, valid 120 s,
and their nonce is spent once through the existing `rout_card_token_use`
definer, fail-closed. A stolen binding token alone is useless without the
private key; a stolen session cookie alone cannot refresh the bound
cookie or pass a sensitive gate once bound.

## Enrolment and fallback (no silent downgrade)

- Enrolment requires a session created ≤300 s ago (fresh login) or a fresh
  step-up proof, so a stolen long-lived session cannot enrol an attacker's
  key and lock the member out.
- Bound session + missing/invalid proof ⇒ `401 step_up_required`. Fresh
  step-up always satisfies the gate (the recovery path for a lost device:
  step up, enrol the new key). Unbound + enforcement on ⇒ step-up/enrol
  required for sensitive actions. Enforcement off + never bound ⇒ legacy
  path unchanged.
- Sensitive integration: with enforcement on, `ensureSudo` additionally
  requires a live bound cookie for the same member/session, which exists
  only if a device proof succeeded within the last 600 s.

## Side-channel shaping

JSON answers on `/api/auth/*`, `/api/profiles/check-handle`,
`/api/v1/auth/sudo`, `/api/v1/auth/device-binding` and the DBSC endpoints
are bucket-padded (trailing JSON whitespace to 512/1024/2048/4096/8192/
16384 bytes, whole top-bucket steps above) and held to a timing class
(200 ms floor, 100 ms quanta, no hold past 2 s) —
`src/lib/security/side-channel.ts`, proven by `side-channel.test.ts`:
free/taken/invalid/error lookup answers are byte-length identical, and
fast/slow paths inside one class finish together.

## Honest limits

- **Browser support:** native DBSC is Chrome-only and hardware-dependent
  today; Safari/Firefox never register and use the WebCrypto fallback.
  DBSC is still a W3C draft — header/JWT shapes follow the draft and the
  Chrome developer guide, but no live Chrome/TPM run is claimed here.
- The Better Auth session cookie itself is **not** shortened or replaced;
  the bound cookie is the second-cookie pattern from the Chrome guide.
  Making the BA cookie itself short-lived belongs with the S1/S2 bridge
  enforcement (PR #107), after which session-token rotation will also
  invalidate bindings (session-binding mismatch ⇒ step-up + re-enrol).
- WebCrypto keys are non-extractable, not hardware-bound: resident
  malware/XSS can request signatures while it runs (short-lived,
  purpose-bound, single-use challenges limit the value), but cannot
  exfiltrate the key to another device. DBSC has the same resident-
  attacker residual by design.
- No revocation list: a binding dies with its session binding, at its
  30-day expiry, or when the auth secret rotates. Per-device revocation
  needs a stored registry (future migration, own akkoord).
- Redirects and non-JSON answers are timed but not padded; work slower
  than the 2 s cap is not held further. Both are documented classes, not
  claimed indistinguishability.
- Client wiring: `deviceProofRound()` is the enrol/refresh/sensitive
  client; calling it from the post-login UI flow is a follow-up so this
  PR changes no sign-in UX while enforcement is off.
