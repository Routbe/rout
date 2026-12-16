# #104 ephemere Zwitserse runner-kit (Golf 7)

Doel: composition-Tamarin van 49/52 naar 52/52. De 3 falende shards
zijn revocation-shards die op 16 GB CI-runner OOM/timeout gaan; geen
falsificatie. Besluit (Jona, 2026-12-15): geen betaald GitHub
Team-plan; tijdelijke Zwitserse 8-core/32 GB ephemere runner zodra
Level 2 + dc4-a-antwoorden binnen zijn.

## Kit

- `main.tf`/`variables.tf` — OpenTofu, provider gepind zoals staging
  (openstack 3.5.1). `enable_apply=false` (default) plant **nul**
  resources. `true` is de akkoord-stap en eist image/network/keypair
  uit dc4-discovery (precondition, fail-closed). Geen FIP, geen
  inbound poorten: outbound-only.
- `cloud-init.yaml.tftpl` — deadman-timer (90 min) als eerste runcmd,
  vóór elke download/build.
- `run.sh` — tweede deadman-muur, gepinde toolchain (Tamarin 1.12.0
  sha256 `201be06f…`, Maude 3.5.1 sha256 `72ed1ca8…`, identiek aan
  `tamarin-composition.yml` op #104-head `fb537adb`), checkout-tarball
  met operator-gepinde sha256 (geen GitHub-token op de VM),
  run-budget 75 min, daarna artefacten tekenen.
- `sign-artefacts.sh` / `verify-artefacts.sh` — sha256-manifest +
  handtekening (minisign → cosign → openssl Ed25519, fail-closed als
  geen signer). Lokaal echt getest incl. tamper-weigering.
- `tests/runner.tftest.hcl` — mock-provider `tofu test`, plan-only:
  0 resources default, exact 1 runner + deadman in user_data/metadata
  als enabled, fail-closed zonder discovery-inputs. CI bewijst dit;
  lokaal ontbreekt tofu (tool-audit), dus lokaal alleen bash/python.

## Kosten + grenzen

a8-ram32 ≈ €92,30/maand (2027-tarief) → 90 min ≈ **€0,19 excl. btw**
(+ FIP/volume pro-rata < €0,05). De ≥16 GB ×3-prijs is hier
irrelevant; de ≤8 GB-guard geldt permanente nodes.

GAPs vóór vertrek (allemaal expliciet, geen theatre):
1. Level 2-switch + dc4-a-antwoorden + apart akkoord voor de apply.
2. Exacte flavor/image/network-namen uit live discovery (nu defaults/
   leeg + precondition).
3. Provider-side VM-delete na artefact-export: shutdown stopt
   billing niet overal; delete is de echte stop.
4. 52/52 is pas bewezen als de run dat toont; deze kit bewijst alleen
   dat de runner veilig en begrensd kan starten.
