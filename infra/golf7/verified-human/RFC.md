# RFC: Verified Human — ICAO 9303 NFC + ZK, EUDI OpenID4VP/SD-JWT-VC

Status: ontwerp-RFC (Golf 7), geen code-claim. Bestaand in repo:
`src/lib/eudi/` (OID4VCI + OID4VP server, SD-JWT-VC, DPoP RFC 9449,
status-list) en het Didit-KYC-pad. Dit document legt de twee routes,
de nullifier/commitment-schema's en de NLnet-scope vast zodat
implementatie geen ad-hoc keuzes meer hoeft te maken.

## 1. Doel en niet-doelen

Doel: één mens = één ROUT-identiteit (Sybil-weerstand) en
leeftijds-/mens-predicaten, zonder documentnummers, MRZ, foto of
PID-attributen op de server te bewaren. Alleen een commitment en
per-dienst nullifiers worden opgeslagen.

Niet-doelen: geen eigen wallet, geen eigen NFC-stack claimen vóór
test met echt document, geen "ZK" als marketingwoord — elk predicaat
noemt het circuit/protocol en de vertrouwensaanname.

## 2. Route A (primair): EUDI wallet, OpenID4VP + SD-JWT-VC

- Juridische klok: lidstaten leveren wallets per **24 dec 2026**
  (eIDAS 2, Vo. 2024/1183 art. 5a); private partijen met
  sterke-auth-plicht moeten accepteren per **24 dec 2027** (art. 5f).
  Relying-party-registratie (art. 5b, uitvoeringsverordening
  2025/848, toepasselijk vanaf 24 dec 2026) komt vóór elk verzoek:
  geen registratie = geen access certificate = geen wallet-respons.
  Alleen geregistreerde attributen mogen gevraagd worden; de wallet
  waarschuwt bij overvragen.
- Protocol: OpenID4VP 1.0 (Final, 9 jul 2025) onder het OpenID4VC
  High Assurance Interoperability Profile (HAIP 1.0), via redirect
  én Digital Credentials API; formaten SD-JWT VC (PID-type
  `urn:eudi:pid:1`) en ISO mdoc (`eu.europa.ec.eudi.pid.1`) — beide
  ondersteunen, per uitvoeringsverordeningen 2026/1730-1731 (ETSI
  TS 119 472-2 profielen). Verifier identificeert zich met het
  access certificate (ETSI TS 119 411-8/119 475).
- Minimaal vragen: alleen het predicaat dat nodig is (bv. ≥18,
  uniek mens), selective disclosure, key-binding verifiëren,
  Token Status List checken, daarna alleen commitment/nullifier
  bewaren (§4). Geen PID-attributen loggen of opslaan.
- ROUT-stap: RP-registratie in BE is een juridische/administratieve
  stap (Jona), geen code. Code-stap: bestaande `src/lib/eudi/`
  uitlijnen op HAIP + DC-API en interop-testen tegen een
  referentiewallet zodra die er is. GAP tot dan: geen echte
  wallet-interop bewezen.

## 3. Route B (fallback): ICAO Doc 9303 eMRTD via NFC + ZK

Voor wie geen wallet heeft. Alles op het toestel; de server ziet
alleen een ZK-bewijs van het predicaat + nullifier.

1. Toegang: PACE (BAC alleen legacy-fallback), daarna EF.SOD,
   DG1/DG2 alleen lokaal lezen.
2. Passive Authentication verplicht: EF.SOD CMS-handtekening →
   Document Signer Certificate → CSCA via ICAO PKD. PA bewijst dat
   de data authentiek en onveranderd is — niet dat de houder de
   persoon is.
3. Active/Chip Authentication waar aanwezig (anti-cloning);
   AA/CA zijn optioneel in Doc 9303, dus niet elk document kan
   anti-cloning bewijzen. Ontbreken = lager assurance-niveau
   registreren, niet stilzwijgend gelijkstellen.
4. Persoonsbinding: face-match + liveness op het toestel tegen DG2;
   foto verlaat het toestel niet.
5. ZK-laag: bewijst alleen (a) document geldig + PA-keten klopt,
   (b) predicaat (≥18 / niet-verlopen), (c) nullifier correct
   afgeleid (§4). MRZ/documentnummer gaan nooit naar de server.
6. Eerlijke grenzen: CSCA-vertrouwen is staatsvertrouwen; een
   gestolen echt document + lookalike blijft een restrisico;
   ZK-circuit voor RSA/ECDSA PA-verificatie is zwaar op mobiel —
   eerst meten, dan beloven. Geen claim vóór: test met echte BE
   eID/paspoort, negatieve tests (gekopieerde DG's moeten falen,
   verlopen document, verkeerde CSCA), en onafhankelijke review
   van het circuit.

## 4. Commitment/nullifier-schema (het enige dat de server bewaart)

- `unique_human_id` = HMAC/pepper-commitment over het
  document-/PID-anker, pepper buiten de database (bestaand:
  `ROUT_SYBIL_PEPPER`). Eén mens → één commitment, geen
  documentnummer herleidbaar uit de opslag.
- Per-dienst nullifier = PRF(commitment, dienst-id): dezelfde mens
  is binnen één dienst herkenbaar als duplicaat, over diensten heen
  niet linkbaar.
- Assurance-niveau wordt naast het commitment bewaard
  (`eudi-pid` / `icao-pa+aa` / `icao-pa-only` / `didit`), zodat
  beleid per niveau kan differentiëren in plaats van één vage
  "verified" vlag.
- Eigen RFC-publicatie is pas zinvol als dit schema generiek blijkt
  buiten ROUT; tot dan is dit document de normatieve bron.

## 5. Standaarden-ankers

OpenID4VP 1.0 + HAIP 1.0, SD-JWT VC (draft-ietf-oauth-sd-jwt-vc),
RFC 9449 (DPoP, al in repo), Token Status List, ISO/IEC 18013-5/-7
(mdoc), ICAO Doc 9303 delen 10/11/12, eIDAS 2 (2024/1183) +
2025/848 + 2026/1730-1731, ETSI TS 119 472-2 / 119 411-8 / 119 475.

## 6. NLnet-scope (Restack, deadline 3 jan 2027 12:00 CET)

NGI Zero is gesloten; opvolger Open Internet Stack / Restack:
tweede call geopend 3 nov 2026, deadline **3 jan 2027 12:00 CET**,
€5.000–€50.000 per eerste voorstel, open source verplicht,
€7M totaal t/m 2030 (nlnet.nl/restack). Passende scope:
rout-core + Verified-Human-verifier als open component.
Mijlpalen die eerlijk bewijsbaar zijn: (1) EUDI-RP interop tegen
referentiewallet, (2) ICAO-PA testvectoren + negatieve tests,
(3) nullifier/commitment-schema als open specificatie.
Indienen is Jona's handeling; dit RFC is de voorbereiding.
AI-projecten vallen buiten Restack-scope — dit voorstel is
infrastructuur/crypto, geen AI, en moet zo geframed worden.

## 7. GAPs

- Geen RP-registratie, geen access certificate, geen wallet-interop.
- Geen ICAO-NFC-test met echt document; geen ZK-circuit gekozen/
  gemeten; assurance-niveaus nog niet in schema/code afgedwongen.
- NLnet-voorstel nog niet geschreven/ingediend (deadline 3 jan 2027).
