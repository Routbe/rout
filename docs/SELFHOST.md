# ROUT zelfstandig hosten — Fase 5

Deze optionele opzet verandert de automatische Vercel-uitrol niet. De gewone bouwopdracht en de Lovable-preview behouden hun bestaande doel. `bun run build:selfhost` kiest expliciet een zelfstandige Node-compatibele server in `dist/server/index.mjs`; de container voert die uit met Bun. API's en SSR gebruiken al standaard Request/Response; er zijn geen Vercel-handlerwrappers om te vervangen.

## Grenzen en veilige ingebruikname

- Geen productiemigratie. Neon blijft standaard de database. De optionele PostgreSQL-container is **geen** automatisch werkende kopie van Neon: rollen, Neon Auth-schema, functies, migratiegeschiedenis en gegevens vragen een gecontroleerde export/restore en aparte GO.
- Bestaande cryptografische sleutels moeten ongewijzigd worden overgenomen via de geheime configuratie op de eigen host, nooit via git of chat. Ze willekeurig vervangen zou bestaande gegevens onleesbaar maken. Preview houdt afzonderlijke instellingen.
- Compose deelt alleen noodzakelijke geheimen met de app. Voeg voor gebruikte mail-, opslag-, betaal- en identiteitsdiensten expliciet hun bestaande instellingen toe; zonder die instellingen zijn die diensten niet volledig beschikbaar. Geef de app nooit de ownerverbinding.
- Valkey bewaart niets op schijf (`save ""`, `appendonly no`, alleen tmpfs). Het vervangt **niet** de PostgreSQL-tellers, replayledger of beveiligingsbewijzen. Er is bewust nog geen applicatieafhankelijkheid van Valkey.
- Alle processen in de containers draaien als niet-root zonder capabilities. Voor ook een rootless Docker-daemon moeten de host en poorten 80/443 apart worden ingericht.

## Voorbereiding

1. Installeer Docker met Compose op de EU-host. Open alleen 80/443; app, PostgreSQL en Valkey hebben geen publieke poorten.
2. Bewaar runtime-instellingen **buiten de repository**, alleen leesbaar voor de beheerder. Vereist: `PUBLIC_ORIGIN` (HTTPS), `PRIMARY_DOMAIN`, `ACME_EMAIL`, `DATABASE_URL` (login `rout_app`, TLS), onafhankelijke `CRON_SECRET` en `BETTER_AUTH_SECRET` van minstens 32 tekens, plus bestaande `ROUT_EVIDENCE_KEK`, `ROUT_VAULT_KEK` en `ROUT_SUBJECT_MASTER_KEY`. Bewaar bestaande sleutelformaten; roteer niet als onderdeel van deze verhuizing.
3. Maak `selfhost-data/caddy` en `selfhost-data/caddy-config` aan, eigendom 1000:1000, modus 0700. Deze mappen bevatten certificaatsleutels en mogen niet in git of een openbare back-up. Zet ze vóór gebruik in de uitsluitingen van de repository op de doelhost; deze omgeving beheert die uitsluitingen zelf.
4. Controleer met `docker compose --env-file /veilig/pad/runtime.env config --quiet` (gebruik nooit de gewone uitvoer in gedeelde logs: die bevat ingevulde geheimen).
5. Bouw op de doelhost: `docker compose --env-file /veilig/pad/runtime.env build app`. Start daarna `up -d`. De app weigert op te starten met een owner-login, eigenaarlidmaatschap, superuser/BYPASSRLS, ontbrekende TLS of ongeldige noodzakelijke instellingen.
6. Na DNS en certificaatuitgifte: `docker compose --env-file /veilig/pad/runtime.env exec app bun scripts/verify-selfhost.ts`. Deze controleert ook het publieke HTTPS-certificaat en de healthstatus met de verwachte schemaversie. Pas overschakelen na registratie-, sessie-, kaart-, herstel- en betaalproeven op de doelhost.

## TLS en domeinen

`/api/internal/tls-allow?domain=…` werkt uitsluitend met `SELFHOST_ENABLED=true`; anders altijd 403. Een geldig domein wordt via de bestaande beperkte databasefunctie opgezocht en alleen toegelaten zolang de exacte werkruimte-domeinkoppeling geverifieerd is. Geen wildcards, subdomein-overerving, IP-adressen, URL's of positieve cache. Databasefouten geven 403. Dit controleert opgeslagen verificatiestatus, niet telkens opnieuw DNS-eigendom.

## Database-TLS met eigen interne CA

Zolang geen enkele `DATABASE_TLS_*`-instelling is gezet, verandert er niets: de app, de Omni-worker en de beheerscripts verbinden met `ssl: "require"` (TLS verplicht, zoals nu tegen Neon). Zodra `DATABASE_TLS_CA_PEM` is gezet, geldt voor diezelfde verbindingen verify-full tegen de eigen interne CA: het servercertificaat moet door die CA zijn uitgegeven én passen bij de host in `DATABASE_URL` (of bij `DATABASE_TLS_SERVERNAME` als de verbindingshost een intern alias of PgBouncer-naam is die niet in het certificaat staat). Er is geen terugval: een gedeeltelijke, ongeldige of verlopen configuratie, een clientcertificaat zonder sleutel (of omgekeerd), of een `sslmode` in `DATABASE_URL` die niet `verify-full` is, weigert de verbinding vóór er een socket opengaat. Zet `sslmode=verify-full` in de URL of laat `sslmode` weg; `sslcert`/`sslkey`/`sslrootcert` in de URL zijn naast deze instellingen niet toegestaan.

- `DATABASE_TLS_CA_PEM` — PEM-bundel van de interne CA (één of meer CA-certificaten; een bundel maakt CA-rotatie met overlap mogelijk). Geen geheim, wel integriteitskritiek: alleen via de geheime runtime-configuratie (SOPS/tmpfs), nooit in git.
- `DATABASE_TLS_CERT_PEM` + `DATABASE_TLS_KEY_PEM` — optioneel mTLS-clientcertificaat en bijhorende onversleutelde private key; samen zetten of allebei leeg laten, en alleen samen met de CA. De key is een geheim en volgt dezelfde levering als `DATABASE_URL`. Aan PostgreSQL-kant hoort hier `clientcert=verify-full` in `pg_hba.conf` bij, anders wordt het certificaat alleen aangeboden en niet afgedwongen.
- `DATABASE_TLS_SERVERNAME` — optionele exacte DNS-naam waartegen het servercertificaat wordt geverifieerd als die afwijkt van de host in `DATABASE_URL`; geen wildcard, poort of IP-adres.
- In een env-bestand staan PEM-waarden op één regel met letterlijke `\n`-escapes. `docker-compose.yml` geeft de vier namen leeg door zolang ze niet zijn gezet, zodat de gate uit blijft. De Omni-worker leest dezelfde namen uit zijn eigen omgeving.
- `bun scripts/verify-selfhost.ts` controleert met dezelfde instellingen: zonder interne CA eist het verify-full tegen de publieke roots, met `DATABASE_TLS_CA_PEM` tegen de interne CA; een ongeldige combinatie geeft een vaste `database_tls_*`-foutcode en verbindt niet zwakker.

Caddy vraagt dit uitsluitend via het interne netwerk en blokkeert publieke toegang tot `/api/internal/*`. Het hoofddomein heeft een expliciete Caddy-site; andere certificaten vallen onder de allowlist. Een al uitgegeven certificaat wordt door loskoppelen niet ingetrokken: het endpoint voorkomt nieuwe uitgifte/vernieuwing. Certificaten en verkeer op eigen domeinen moeten bij acceptatie op de doelhost worden getest.

## Nachtelijke opruiming zonder Vercel Cron

Plan één taak per nacht via systemd of de hostplanner:

```sh
docker compose --env-file /veilig/pad/runtime.env exec -T app bun scripts/cleanup-nightly.ts
```

De zelfstandige CLI gebruikt de bestaande geauthenticeerde HTTP-opruimtaak op het interne appadres; er draait geen tweede, afwijkende implementatie. `attestationSweep()` blijft daarin opgenomen. HTTP 500, een onware `ok`, netwerkfouten of ontbrekende configuratie geven exitcode 1 met alleen `cleanup_failed`. Geen geheim in de URL en geen automatische redirect of retry. Herhaald uitvoeren gebruikt de bestaande verval-/statusvoorwaarden van de opruimtaken; dit is geen exactly-once-transactie over alle externe diensten. Laat de planner met een lock overlappende runs voorkomen, bewaak niet-nul exitcodes en schakel de oude Vercel-planning pas uit bij de daadwerkelijke verhuizing.

## Optionele lokale PostgreSQL

Activeer alleen na een expliciet restoreplan het profiel `local-db`. Lever een ownerwachtwoord in `secrets/postgres_owner_password` en een geldig servercertificaat/sleutel in `secrets/postgres-tls/` (sleutel alleen leesbaar voor uid 70). Gebruik voor de app een afzonderlijke `rout_app`-login en een vertrouwde CA; sla certificaatcontrole nooit over. De applicatie blijft TLS afdwingen. Dit document voert geen rol-, schema- of datamigratie uit. Bewaar alle geheimen buiten git.

## Verificatiegrens

Tests dekken domeinweigeringen, loskoppeling, fail-closed gedrag, sleutelvoorwaarden, live-rolbeoordeling en CLI-foutstatus. Containerbouw, Caddy-certificaatuitgifte, back-upherstel en volledige doelhostacceptatie vereisen Docker en de ingerichte host. Een groene previewbouw bewijst die zaken niet.