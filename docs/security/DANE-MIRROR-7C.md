# DANE-rollovercontroller + soevereine Git-mirror — code only

Status: **nul live mutaties**. Geen DNS gewijzigd, geen Git-remote
aangeraakt, geen workflow uitgevoerd tegen een echte mirror.

## DANE-controller (`infra/scripts/dane_rollover.py`)

Implementeert exact de transities uit `formal/mail-6a/DaneRollover.tla`
(PR #75): dual-publish → propagatiegate (oude TTL + marge én twee
onafhankelijke probes zien beide records) → node-switch alleen naar een
sleutel die published **én** propagated is (de TLC-vondst: propagated
alleen kan een node stranden na een abort) → oude TLSA verwijderen
alleen als geen node hem serveert en de set niet leeg wordt. De drie
model-invarianten worden na elke transitie gecontroleerd; alleen
TLSA 3 1 1 is toegestaan. DNS-as-code staat in `infra/dns/`; hashes zijn
placeholders tot de 6A-MX-hosts bestaan en de controller weigert op
placeholders te plannen. `plan` is read-only; `apply` vereist
`--execute` + `DANE_EXECUTE_CONFIRM=yes` + een HTTPS provider-contract
(Infomaniak/deSEC multi-signer is cutover-werk met eigen akkoord).

## Soevereine mirror (`.github/workflows/sovereign-mirror.yml`)

Dry-run default: bundle + SHA-256 van de exacte geschiedenis, geen
remote-contact. Uitvoeren vereist de repo-variable
`SOVEREIGN_MIRROR_ENABLED=true` (of handmatige dispatch), de protected
environment `sovereign-mirror`, een allowlisted remote-host en een
SSH-signing-key-secret; de bundle-checksum wordt gesigneerd, push is
nooit force (divergentie faalt luid), en de remote-head wordt tegen de
lokale HEAD geverifieerd. Zo kan de Europese Forgejo straks
build-primary worden met GitHub als spiegel, zonder dat deze PR al iets
pusht of een remote aanmaakt.

## Eerlijke gaps

- Provider-adapters (Infomaniak/deSEC API) zijn bewust een contract,
  geen verzonnen API-calls; invullen bij cutover tegen de echte API's.
- De mirror-remote, allowlist en signing key bestaan nog niet; de
  workflow blijft dry-run tot Jona ze provisiont.
- Browsers dwingen DANE voor HTTPS niet af; dat wordt nergens anders
  beweerd.
