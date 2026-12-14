# Scaleway exit naar Infomaniak Object Storage — staged, fail-closed

Status: code/tests/script only. **Nul live mutaties**: geen data verplaatst,
geen bucket aangemaakt, geen env gewijzigd. Default (`STORAGE_PROVIDER`
unset) is exact het huidige gedrag.

## Wat er na deze PR bestaat

1. **Provider-selectie** (`src/lib/storage/s3.server.ts`):
   `STORAGE_PROVIDER=infomaniak` vereist `INFOMANIAK_S3_*` credentials,
   endpoint (HTTPS, alleen `*.infomaniak.cloud`/`*.infomaniak.ch`),
   region, buckets én OpenBao Transit — ontbreekt iets, dan is storage
   "niet geconfigureerd" en weigert elke write. Buckets vallen nooit
   terug op Scaleway-namen. Onbekende provider-waarde faalt gesloten.
2. **Verplichte envelope-encryptie** (`src/lib/storage/envelope.ts`):
   per object een verse AES-256-GCM DEK, gewrapt door OpenBao Transit
   (`OPENBAO_ADDR`/`OPENBAO_TOKEN`/`OPENBAO_TRANSIT_KEY`), AAD bindt
   kind+key, plaintext-SHA-256 in metadata. `publicRead`, presigned PUT
   (browser-direct plaintext) en presigned GET (ciphertext uitleveren)
   worden op deze provider geweigerd. `getObject` decrypt transparant;
   een plaintext-object op de Infomaniak-provider is een
   policy-schending en antwoordt 502.
3. **Migratiescript** (`scripts/storage-migrate.ts` +
   `src/lib/storage/migration.ts`): dry-run default; uitvoeren vereist
   `--execute` én `STORAGE_MIGRATE_CONFIRM=yes`. Checksum-idempotent,
   resume via JSONL-statefile, conflicten worden nooit overschreven,
   bron wordt nooit verwijderd, elk object wordt envelope-versleuteld
   geschreven en na write geverifieerd.

## Cutover-volgorde (later, elk eigen akkoord)

1. Infomaniak-buckets + credentials aanmaken (staging eerst), Transit-key
   `rout-storage` provisioneren, endpoint/region uit het account halen
   (niet raden — het script en de resolver eisen expliciete waarden).
2. Migratie dry-run per bucket-kind, plan reviewen, dan execute +
   verify; re-run moet 100% skip zijn.
3. Callers die presigned/publicRead gebruiken omzetten naar
   server-side streaming (`getObject`) of een expliciet publiek bucket-
   ontwerp voor avatars/badges — dit is een echte cutover-blocker,
   geen detail: avatars, badges, shared-files en asset-downloads
   gebruiken die paden vandaag.
4. `STORAGE_PROVIDER=infomaniak` zetten, rooktest upload/download/
   prekey-bundle/booking-key, daarna pas Scaleway-credentials intrekken
   en in een deletie-PR de Scaleway-namen/code verwijderen.

## Eerlijke gaps

- Endpoint/region/bucketnamen zijn bewust niet ingevuld: die komen uit
  het echte Infomaniak-account bij cutover, niet uit een aanname.
- De Transit-client hier is storage-scoped; PR #95 introduceert de
  algemene OpenBao Transit-client — convergeren zodra beide landen.
- Grote objecten worden in het geheugen versleuteld (huidige uploads
  zijn ≤ 5 MB); streaming-envelope is nodig vóór video-grote objecten.
