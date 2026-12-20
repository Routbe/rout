# Reproducible builds + Assurance Graph

Doel: van één commit cryptografisch kunnen aantonen wélke productie-container
eruit gebouwd wordt en wélke bewijzen (formeel, database, browser) op exact
die commit groen waren — zonder signing secrets in de repo en zonder
vertrouwen in losse CI-logs.

## Reproduceerbare productie-container

`.github/workflows/assurance.yml` bouwt de `runtime`-target van de
`Dockerfile` twee keer schoon: aparte BuildKit-builders, `--no-cache`,
digest-gepinde base images, `linux/amd64`, `SOURCE_DATE_EPOCH` = commit-tijd,
export met `rewrite-timestamp=true`, en géén in-build SBOM/provenance
attestaties (die embedden run-metadata en breken bit-voor-bit gelijkheid;
SBOM en provenance worden extern gegenereerd, zie hieronder). De twee
OCI-tars moeten byte-identiek zijn (`cmp` + gelijke SHA-256) en dezelfde
image-digest opleveren, anders faalt de workflow.

Determinisme aan de bron (gemeten: vóór deze fixes verschilden 2 van de 3109
`dist/`-bestanden tussen twee builds):

- Nitro embedt de mtime van elke gekopieerde publieke asset in het
  manifest in `dist/server/index.mjs` (het schrijfmoment tijdens de build;
  de etags ernaast zijn content-hashes en al deterministisch).
- Nitro stempelt `dist/nitro.json` met de wandklok en negeert
  `SOURCE_DATE_EPOCH`. `scripts/normalize-dist.mjs` (onderdeel van
  `bun run build:selfhost`) herschrijft beide naar `SOURCE_DATE_EPOCH`,
  strikt binnen het Nitro-manifestsegment, en faalt gesloten als bestand,
  veld of segment ontbreekt. De builder `touch`t daarnaast de bronboom en
  `dist/` naar `SOURCE_DATE_EPOCH` zodat ook layer-timestamps stabiel zijn.
- De docs-catalogus in `vite.config.ts` sorteert `readdir`-resultaten op
  codepoint; directory-volgorde is filesystem-afhankelijk.
- Builder-omgeving pinnt `TZ=UTC`, `LC_ALL=C`, `LANG=C`.
- `bun install --frozen-lockfile --ignore-scripts`, Bun 1.3.3 digest-gepind.

Lokaal reproduceren (vereist Docker/BuildKit):

```sh
SDE=$(git log -1 --format=%ct)
# Exporteren is verplicht: rewrite-timestamp en de config-"created"
# lezen SOURCE_DATE_EPOCH uit de buildx-client-env, niet de build-arg.
export SOURCE_DATE_EPOCH=$SDE
docker buildx build --no-cache --platform linux/amd64 --target runtime \
  --build-arg SOURCE_DATE_EPOCH=$SDE --provenance=false --sbom=false \
  --output type=oci,dest=rout-app.tar,rewrite-timestamp=true .
sha256sum rout-app.tar
node scripts/assurance-graph.mjs oci-digest --tar rout-app.tar
```

## SBOM en SLSA provenance

- CycloneDX SBOM (Syft via `anchore/sbom-action`) van de geladen image,
  waarvan eerst wordt bewezen dat de image-config-digest gelijk is aan de
  config-digest in de reproduceerbare OCI-tar. De SBOM beschrijft dus exact
  de image met de geattesteerde digest, geen derde afwijkende build.
- SLSA provenance v1 statement (in-toto) via
  `node scripts/assurance-graph.mjs provenance`: subject = image-digest,
  `resolvedDependencies` = git-commit. Op pull requests is dit statement
  **ongetekend**; de graaf legt dat vast (`attested: false`).
- Op pushes naar `main` attesteert `actions/attest-build-provenance`
  keyless (GitHub OIDC → Sigstore/Fulcio/Rekor) zowel de image-digest als
  het graafbestand. Er bestaat geen signing secret in deze repo en er wordt
  niets naar een registry gepusht. Eerlijke grens: dit is GitHub-hosted
  provenance, geen claim van een hermetische SLSA L3-builder; de
  reproduceerbaarheid (twee onafhankelijke schone builds, bit-identiek) is
  het aanvullende bewijs dat een derde de digest zelf kan narekenen.

## Assurance Graph

Elke bewijs-workflow eindigt — alleen bij succes — met een
`assurance-evidence-<kind>` artefact: `evidence.json` plus de rapporten.
Het record bindt commit-SHA, workflow/run, conclusie, SHA-256 + grootte van
elk rapport en van de bronbestanden waar het bewijs over gaat (formele
modellen, `db/`-migraties + snapshot, Chromium-gate-script, workflow-bestand
zelf). Verplichte kinds, elk exact één keer:

| kind                | bewijs                                                 |
| ------------------- | ------------------------------------------------------ |
| `tla-recovery-v4`   | TLC Recovery v4 (modellen, mutanten, witnesses)        |
| `tla-mail-6a`       | TLC mail 6A                                            |
| `tamarin-fapi2`     | Tamarin FAPI 2.0 (theorieën, mutanten, gap-witness)    |
| `pg18-replay`       | PG18 replay van alle migraties + rol/TLS-probes        |
| `definer-601`       | SECURITY DEFINER-inventaris exact 601, geclassificeerd |
| `chromium-auth-e2e` | echte Chromium auth-gate op lokale build               |

De assurance-workflow roept die workflows als reusable workflows aan
(zelfde commit, zelfde run) en de graaf-job bouwt
`assurance-graph.json` (`rout.assurance-graph/v1`): nodes voor commit,
image (met beide build-digests en OCI-tar-hashes), SBOM, provenance en elk
bewijs, edges ertussen, een SHA-256 per node over de canonieke JSON en een
root-hash over schema + commit + image-digest + alle node-hashes.

Fail-closed, overal: ontbrekend of dubbel bewijs, een andere commit, een
niet-`success` conclusie, afwijkende build-digests/tar-bytes, een
niet-CycloneDX SBOM, een definer-telling ≠ 601, een ontbrekend/leeg
rapport of een hash-mismatch bij het opnieuw hashen van rapporten,
bronnen, SBOM, provenance en evidence-records laat
`scripts/assurance-graph.mjs build|verify` met exit 1 falen. Er wordt geen
partiële graaf uitgegeven.

Verifiëren van een gedownload artefact:

```sh
node scripts/assurance-graph.mjs verify \
  --graph assurance-graph.json \
  --sbom sbom-rout-app.cyclonedx.json \
  --provenance provenance.json \
  --evidence-dir <map met assurance-evidence-* artefacten>
# bronnen worden opnieuw gehasht vanuit deze checkout (zelfde commit)
```

## Kosten en grenzen

- Op `main` draait de volledige assurance (incl. PG18/Chromium/Tamarin als
  reusable calls) bij elke push; die gates draaien ook standalone, dus er
  is bewuste duplicatie in ruil voor één run die alles aan één commit
  bindt. Op PR's draait assurance alleen als build/assurance-bestanden
  wijzigen; de afzonderlijke gates blijven daar de poort.
- De graaf bewijst dat de genoemde checks op deze commit groen waren en
  dat de container reproduceerbaar uit deze commit bouwt. Hij bewijst niet
  dat een gedeployde omgeving deze digest draait; dat blijft een
  deploy-/runtime-attestatie (Phase 5) en wordt hier niet geclaimd.
- Artefacten worden 90 dagen bewaard; de root-hash in de job-summary en
  (op main) de Sigstore-attestatie blijven langer verifieerbaar dan de
  artefacten zelf.
