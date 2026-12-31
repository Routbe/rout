# Handleiding — Owner device-enclave Leg2 (1 pagina) · ROUT / Delplanche

**Principe:** je private key verlaat je toestel nooit. De enclave
(WebAuthn platform-authenticator of TPM 2.0) tekent; `rout-enclave-leg2`
verifieert alleen. Het tool weigert private-key materiaal aan de deur.
`hardware_claim` blijft `false` tot de attestation-keten apart geverifieerd is.

## 1. Challenge maken (coördinator, max. 600 s geldig)
```sh
rout-enclave-leg2 challenge --purpose genesis-v0-leg2 \
  --digest-hex <sha256-van-wat-je-autoriseert> \
  --nonce-hex <32 verse random bytes, hex> --expiry-unix <now+300>
```
De challenge bindt purpose + digest + nonce + expiry (domein
`ROUT-ENCLAVE-LEG2-v1`). Hergebruik = replay = afkeuring.

## 2a. Tekenen met WebAuthn (telefoon/laptop-enclave)
1. Open `web/enclave-sign.html` via **https op het echte rpId-domein**
   (bv. `https://rout.be/...`); `file://` en andere origins werken niet —
   dat is de beveiliging, geen bug.
2. Eénmalig: *Credential aanmaken* (platform, user-verification verplicht,
   ES256). Bewaar credential-id + COSE public key als pin in de policy.
3. Plak de `challenge_b64url`, klik *Tekenen*, download `assertion.json`.
   Bevestig met biometrie/PIN op het toestel (UV-flag verplicht).

## 2b. Tekenen met TPM 2.0 (Linux, ECC AK)
```sh
tpm2_createak -C o -G ecc256 -g sha256 -n ak.name -u ak.pub   # eenmalig
tpm2_quote -c ak.ctx -l sha256:0,7 -q <challenge-hex> \
  -m quote.msg -s quote.sig -o quote.pcrs -g sha256
tpm2_pcrread sha256:0,7        # PCR-waarden voor de verifier
```
RSA-AK wordt geweigerd (alleen ECDSA P-256/SHA-256). EK/AK credential
activation blijft een aparte owner-stap buiten dit tool.

## 3. Verifiëren (fail-closed, exit 2 = afgekeurd)
```sh
rout-enclave-leg2 verify-webauthn --assertion assertion.json --policy policy.json
rout-enclave-leg2 verify-tpm-quote --attest quote.msg --signature quote.sig \
  --challenge-hex <hex> --ak-pub-sec1-hex <65-byte SEC1> \
  --pcr-values 0:<hex>,7:<hex> --required-pcrs 0,7
```
Policy bevat: `rp_id`, `allowed_origins`, `expected_challenge_hex`,
`pinned_credential_id_b64url`, `public_key_cose_b64url` (of SEC1-hex),
`prev_sign_count`. Na `VERIFIED`: bewaar de nieuwe `sign_count` als
`prev_sign_count` — een teller die niet stijgt = mogelijke kloon = stop.

## Nooit doen
- Geen private key/seed exporteren, plakken of aan het tool geven.
- Geen challenge hergebruiken, geen TTL > 600 s, geen UV uitschakelen.
- `fmt=none` of onbewezen keten nooit als "hardware-signed" labelen.
- Bij afkeuring niet "even versoepelen": oorzaak vinden, nieuwe challenge.
