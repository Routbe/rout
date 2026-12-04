# Vertrouwenszegels — verificatie en acceptatie

## Reikwijdte

Deze controle omvat domeinbewijzen, organisatie-registercontroles, versleutelde bewijsstukken,
mandaattickets en de bestaande beheerders- en opruimgrenzen. Er zijn geen productiemigraties,
nieuwe gekwalificeerde handtekeningen of extra identiteitsclaims toegevoegd.

## Geautomatiseerd bewezen

- DNSSEC is verplicht voor positieve én negatieve DNS-antwoorden. Een niet-gevalideerd
  antwoord is een opzoekfout, geen reden om een bestaand zegel te laten vervallen.
- VIES weigert ongeldige antwoordtypen en tegenstrijdige geldigheidsvelden.
- GLEIF vereist een geldig antwoord voor precies het aangevraagde LEI, zowel in de
  record-id als in het LEI-veld. Verkeerde entiteiten en ongeldige antwoordvormen worden
  geweigerd; de bestaande actieve-statusvoorwaarden blijven behouden.
- Het ophalen van een domeinbewijs gebruikt de bestaande uitgaande adrescontrole,
  weigert interne bestemmingen en volgt geen doorverwijzingen. De inhoud wordt tijdens
  het lezen begrensd op 4.096 bytes, ook zonder betrouwbare lengteheader.
- Bewijsstukken gaan alleen als REV2 naar de opslagaanvraag. De tijdelijke invoerbytes
  worden vóór die aanvraag gewist, ook wanneer de opslag daarna mislukt.
- Andere werkruimtes, dossiers, gewijzigde inhoud en ontbrekende sleutels kunnen een
  bewijsstuk niet openen; sleutelrotatie vereist de juiste vorige sleutel.
- Een gebroken auditketen blokkeert een beheerdersbesluit. De bestaande ingangen behouden
  hun sessiecontrole en verplichte passkeybevestiging voor openen en beslissen.
- De offline databaseproef weigert hergebruikte, verlopen en toekomstige mandaattickets.
- Een falende vertrouwenszegel-opruimtaak geeft de dagelijkse taak HTTP 500 met een vaste,
  persoonsgegevensvrije foutcode; andere opruimtaken worden alsnog geprobeerd.

## Nog nodig voor echte praktijkacceptatie

Een volledige ingelogde aanvraag en goedkeuring is niet bewezen door bovenstaande tests.
Hiervoor zijn een bevoegde werkruimtebeheerder, een beheerder met passkeybevestiging,
een ingericht testdomein met DNSSEC en de bestaande bewijs-/identiteits-/ondertekengeheimen
nodig. Die configuratie wordt niet vervangen door zwakkere testtoegang.

1. Vraag een domeinbewijs aan en publiceer het op het eigen testdomein.
2. Verifieer het bewijs; controleer het zegel op de openbare werkruimtepagina.
3. Controleer een eigen geldig registerrecord en de afzonderlijke naam-publicatiekeuze.
4. Dien een veilig bewijsstuk in, open het als bevoegde beheerder na passkeybevestiging
   en keur het goed; controleer het resultaat via de openbare pagina.
5. Herhaal met een onbevoegd account, een onjuist bewijs en een verlopen mandaatticket.
6. Controleer intrekking, de bestaande vervaltermijn en verwijdering van gesloten bewijsstukken.

De uitgaande adrescontrole valideert DNS vóór het ophalen, maar pint de verbinding niet
aan het gecontroleerde adres. Netwerk-egressbeperkingen op de doelhost blijven nodig
tegen DNS-rebinding; deze wijziging claimt daarvoor geen volledige bescherming.

Geautomatiseerde tests bewijzen de genoemde grenzen, niet dat iedere externe dienst
of iedere productieconfiguratie correct werkt, en vervangen geen penetratietest.