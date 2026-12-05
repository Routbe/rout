# Agendakoppelingen: fundament en acceptatiegrenzen

## Wat deze stap levert

Een kleine, afzonderlijke Wasm-projector zonder allocator of cryptografische
primitieven. Hij verwerkt alleen UTC-tijdsintervallen in de bestaande
crypto-werker. De invoer is altijd 16.384 bytes, het werkergeheugen 65.536 bytes
(niet uitbreidbaar), de uitvoer 384 bytes voor 32 UTC-dagen. Iedere gedeeltelijke
overlap blokkeert het hele kwartier. **1 betekent vrij**, overeenkomstig de
bestaande SQL- en TypeScript-code; het eerdere voorstel met 1 = bezet was onjuist.

Het masker is alleen een agenda-beperking: werkuren, buffers, limieten,
boekingen en andere agenda's moeten er nog mee worden gecombineerd. Ongeldige
of onvolledige invoer geeft een fout, nooit een nieuw vrij masker.
Invoer en de gehele Wasm-arena worden bij succes én fouten gewist.

De WAT-bron wordt met de reeds vastgezette wabt-versie tweemaal identiek
gecompileerd. Een SHA-384-controle gaat vóór compilatie in de werker.
`bun scripts/build-calendar-bitmap.ts --check` en CI bewaken bron/artifact-pariteit.
Dit verandert de bestaande cryptografische Rust-modules of hun pins niet.

## Geen onbewezen veiligheidsgaranties

- Een Web Worker is geen hardware-enclave en beschermt niet tegen een
  gecompromitteerde browser, extensie of kwaadaardige appcode.
- De projector doet voor geldige invoer een vast aantal controles in Wasm;
  dat bewijst geen constante netwerktijd of afwezigheid van alle tijdlekken.
  Jitter en vertraging zijn geen bewijs van zulke eigenschappen.
- Beschikbaarheid zelf is gevoelige metadata. Een publiek bitmasker verbergt
  namen, maar niet iemands patroon van vrije en bezette tijden.
- Wissen geldt voor de buffers die deze code bezit, niet voor browser-,
  provider-, engine- of garbagecollector-kopieën.
- Encryptie van een refresh-token onder een sleutel die de server kan openen
  is encryptie bij opslag, **geen** zero-server-knowledge.
- Hybride post-quantumversleuteling en begrensde modelcontroles geven geen
  garantie van eeuwige onkraakbaarheid of een bewijs over alle productiestaten.

## Nog niet geactiveerd

Er is geen nieuwe Google/Microsoft-koppelknop, providerverzoek, tokenopslag,
maskerupload of productiemigratie. De huidige agendastromen blijven intact.
De werkerbewerking is bereikbaar voor toekomstige provideradapters, niet
automatisch onderdeel van het huidige boekingspad.

Vóór providerkoppeling moeten we de werkelijke toestemmingsmethode en
vertrouwensgrenzen vastleggen. De aangeboden per-gebruiker-connectors voeren
providerverzoeken via een server/gateway uit en zijn dus niet serverblind.
Er wordt geen stille terugval naar die architectuur gebouwd. Providerapps,
toestemmingsschermen en toegestane adressen moeten eerst ingericht zijn.

## Verplichte vervolgacceptatie

1. Minimale scopes en liefst uitsluitend free/busy-gegevens, nooit titels,
   deelnemers of locaties wanneer de provider die kan weglaten.
2. Single-use toestemming gebonden aan account en aanvraag, strikte
   callbackcontrole en bescherming tegen accountwissels en replay.
3. Alle geselecteerde agenda's en pagina's volledig ophalen; limieten,
   mislukte verzoeken of ontbrekende pagina's maken de snapshot onbruikbaar.
   Maximaal 1.024 geclipte intervallen: overschrijding weigeren, niet afkappen.
4. Getekende snapshots met eigenaar, namespace, venster, versie, geldigheid
   en monotone volgorde; veroudering, intrekking en rollback moeten dicht falen.
5. Beschikbaarheid combineren met de bestaande databaseautoriteit; geen
   clientmasker als zelfstandig bewijs dat een slot geboekt mag worden.
6. Echte ingelogde koppeling, verversen, intrekken en verlopen toestemming
   testen op Google/Microsoft én mobiele browsers; offline actualiteit apart
   beoordelen. Browser-only sync kan niet garanderen dat een gesloten browser
   nieuwe afspraken blijft ophalen.