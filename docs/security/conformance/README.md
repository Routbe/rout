# OIDF Conformance Suite — runbook

Doel: FAPI 2.0 Security Profile (Final) certificeringstraject, met
OIDC Basic als eerste trede en Message Signing daarna. Alleen tegen
staging draaien, nooit productie (consent/auditvervuiling).

## Stap 0 — discovery-check (lokaal, read-only)

```bash
bun scripts/conformance/check-discovery.ts https://eu-staging.rout.be
```

Rapporteert pass/gap/fail per eis. Gaps zijn de bekende roadmap
(PAR/JAR/JARM/per-client FAPI-profiel); fails eerst fixen.

## Stap 1 — test-clients registreren (staging, eigenaarshandeling)

Twee clients, verschillende sleutels, beide `private_key_jwt` (ES256,
inline JWKS), PKCE verplicht. Redirect-URI's exact, allebei:

- `https://www.certification.openid.net/test/a/<alias>/callback`
- `https://www.certification.openid.net/test/a/<alias>/callback?dummy1=lorem&dummy2=ipsum`

Plus een dedicated testgebruiker met passkey. Sleutels/secrets nooit in
de repo; templates hier bevatten alleen placeholders.

## Stap 2 — plannen in volgorde

| Plan | Variant | Voorwaarde |
|---|---|---|
| `oidcc-config-certification-test-plan` | — | discovery live op staging |
| `oidcc-basic-certification-test-plan` | code flow | test-client + testgebruiker |
| `fapi2-security-profile-final-test-plan` | private_key_jwt + DPoP + OIDC, `plain_fapi` | PAR + DPoP-verplichting + FAPI-clientprofiel |
| `fapi2-message-signing-final-test-plan` | + JAR op PAR + JARM | JAR/JARM gemerged |

Templates: `fapi2-security-profile.template.json`,
`oidcc-basic.template.json`. Consent- en review-modules vragen een
mens; reken op handmatige stappen en screenshots.

## Stap 3 — resultaten vastleggen

Exporteer per run de suite-JSON (secrets eruit), leg datum + commit +
plan/variant vast in een gedateerd bestand naast dit runbook, en maak
van elke failure een issue met module-naam. Een zelf-run is geen
certificering; dat verleent alleen de OpenID Foundation.

## Matrix (machine-checkbaar, in CI)

`fapi2-matrix.json` in deze map is de levende matrix: per eisgebied
(PAR/JAR/DPoP/PKCE/client-auth/anti-downgrade/…) wat lokaal bewezen is,
wat alleen de externe suite kan bewijzen en wat nog een gat is.
`bun scripts/conformance/check-matrix.ts` valideert hem tegen de
repository en draait in CI (workflow `FAPI2 conformance matrix`).
Een groene matrix is geen certificering.
