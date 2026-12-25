# Admin edge: YubiKey PIV mTLS runbook (staging gate)

Three independent factors, any one alone insufficient:
1. WireGuard key possession (network reachability, /32-pinned).
2. YubiKey PIV client certificate (non-exportable key, PIN + touch).
3. WebAuthn step-up inside the admin app for mutations, with
   YubiKey-signed payloads for critical actions (separate track).

## Enrollment (per operator key, minimum two keys registered)

- Slot 9a (PIV Authentication) holds the mTLS client key. Generate
  the key **on-device** (`ykman piv keys generate --algorithm
  ECCP384 --pin-policy always --touch-policy always 9a`), never
  import a software key: import destroys the non-exportability claim.
- CSR from the device (`ykman piv certificates request`), signed by
  the offline admin-client CA. Certificate policy: CN = operator
  identity (one CN per human, not per key; both keys carry the same
  CN so revocation is per-certificate serial), EKU clientAuth only,
  validity 12 months, no SANs needed (client cert).
- The CA key stays offline. The admin node only ever holds the CA
  certificate (`/etc/rout/admin-client-ca.crt` in the Caddyfile).
- Record serial + fingerprint in the operator register at
  enrollment; that register is what revocation acts on.

## Daily use

Browser or CLI presents the PIV certificate via PKCS#11
(`pkcs11-provider` / OpenSC). PIN always, touch always: a stolen
unlocked laptop without the key, or the key without PIN+touch,
cannot open the admin edge. WireGuard must be up first; the mTLS
listener is unreachable from the internet (nft/admin.nft).

## Revocation and loss

- Lost key: remove its serial from the trust pool. Caddy
  `trust_pool file` has no CRL checking in this config, so
  revocation = issuing a new trust bundle without that
  certificate chain or rotating the intermediate. **Honest gap:**
  per-certificate revocation needs either short-lived certs
  (preferred: 90-day validity + re-enrollment ritual) or a CRL
  distribution the edge actually checks. Decide at staging; do not
  claim revocation that the config cannot execute.
- Both keys lost: break-glass is the offline recovery procedure in
  ../staging/PCR-RESEAL-RECOVERY.md, not a password fallback. There
  is no password fallback.
- CA compromise: rotate CA, re-enroll both keys, treat all admin
  sessions since the suspected window as untrusted in the audit log.

## Staging proof required before production

1. Real YubiKey (both keys) completes mTLS through WireGuard.
2. Wrong-CA, expired, and no-cert clients refused (CI proves the
   TLS half with software keys; staging repeats with hardware).
3. Touch/PIN policy actually prompts on every connection.
4. Revocation drill: revoke key 2, prove refusal, re-enroll.
