# Fase 0 draaiboek — PQ-ceremonie en einde van de live-freeze (ROUT / Delplanche)

Status: **ontwerp/draaiboek, geen uitvoering.** Productie blijft
gen59-frozen (HARDE STOP: 0 deploys, 0 merges, 0 tokens/revokes,
0 DNS/live-mutaties) tot de eigenaar Fase 0 zelf uitvoert en per
stap expliciet GO geeft. Dit document voert niets uit en autoriseert
niets; het maakt de dag zelf mechanisch en controleerbaar.
Companions: `SPEC-2OF3-ROOT.md`, `CEREMONY-RUNBOOK.md`,
`crates/rout-ceremony-vss/` (Feldman VSS, transcript, root policy).

## 0. Waarom Fase 0 de enige deur is

Alle Draft-werk (o.a. #339, #343, #345–#354, Blok B #371–#377) is
voorbereiding. Niets daarvan mag live zolang de custody-keten nog
door agent-RAM of legacy-recipients loopt. Fase 0 levert de twee
ontbrekende ankers waar elke latere stap op steunt:

1. een **air-gapped PQ-recipient** (age ML-KEM-768 + X25519) waarvan
   de private helft nooit op een online machine heeft gestaan;
2. **hardware public keys** (2-of-3 hybrid root, zie spec) waarmee
   releases/commits hardware-gesigneerd kunnen worden.

Zonder beide: geen gen60+. Met beide: nog steeds niets automatisch —
elke generatie hieronder is een aparte GO.

## 1. Voorbereiding (dagen vooraf, online, geen geheimen)

- [ ] Hardware aanwezig en genoteerd: TKey, Nitrokey 3, stalen plaat
      + reserveplaat, tamper-evident seals geteld, firmwareversies
      vastgelegd. ML-DSA-65 bestaat niet in stock hardware (spec §2):
      Ed25519 op token, ML-DSA-seed VSS-gedeeld/air-gapped. Wie op de
      dag "ML-DSA in hardware" claimt, stopt de ceremonie.
- [ ] Live-Linux ISO/USB geverifieerd tegen een offline genoteerde
      fingerprint (nooit vanaf het medium zelf). Tweede USB met de
      ceremonie-kit op een gepinde commit; hashes vooraf genoteerd.
- [ ] Fake-seed volledige drill op exact deze setup, binnen 12
      maanden, met dit draaiboek letterlijk gevolgd; bevindingen
      verwerkt. Geen drill = geen echte ceremonie.
- [ ] Getuigen, kamer zonder telefoons/radio's, air-gapped machine
      met fysiek afwezige/uitgeschakelde radio's en verse schijf.
- [ ] Print: dit draaiboek, runbook-checklist, abort-condities,
      rotatie/revocation-contacten. Papier is het fallback-kanaal.

## 2. Ceremoniedag — PQ-recipient (eigenaar, air-gapped)

- [ ] PQ-keypair genereren op de air-gapped machine. **Nooit** op de
      online Windows-laptop, nooit in agent-context, nooit in chat.
- [ ] Private helft fysiek 2-of-3 splitsen (Feldman VSS, spec §5):
      dealen, commitments publiceren in het transcript, elke
      custodian verifieert de eigen share met `verify_share`
      (nul-reconstructie) vóór ondertekening. Eén falende share =
      abort, vernietigen, nieuwe ceremony-id. Nooit repareren.
- [ ] Transcript-digest hardop/QR vergelijken over apparaten; elke
      custodian hybride signeert (Ed25519 AND ML-DSA-65);
      `count_valid_signers == 3` op de dag (drempel is 2).
- [ ] Alleen de **public** recipient + transcript + commitments
      verlaten de kamer. Seed/coëfficiënten zeroizen, machine wissen.
- [ ] Eigenaar levert daarna, buiten agent-RAM om: PQ public
      recipient + hardware public keys. Dat is het startschot-signaal,
      geen GO voor enige generatie op zichzelf.

## 3. Na Fase 0 — generatieketen (elke stap eigen GO)

Volgorde vast, nooit bundelen, één live-mutatie tegelijk, runtime-
bewijs op v9 vóór de volgende stap ("code+CI groen" is geen gate):

1. **gen60** — slot-code inert live (alleen allowlist-slots kennen,
   niets activeren). Bewijs: health 200 + generatie zichtbaar,
   gedrag ongewijzigd.
2. **gen61a** — v9 genereert interne secrets in v9-RAM, exporteert
   alleen ciphertext + gesigneerd manifest naar de PQ-recipient;
   eigenaar bewijst decryptie met nonce (counts only, geen
   plaintext richting agent). Geen activatie.
3. **gen61b** — activatie van de nieuwe secrets. Bewijs: health,
   auth-redeem op schoon niet-admin testadres, timers/OOM gecontroleerd.
4. **gen62** — PQ-custody definitief: dual-recipient bundle
   (PQ + v9), legacy-recipients nooit mengen met PQ, oude
   KEK/pepper/audit-key pas weg na blinde decryptie-proof.
5. Daarna pas, elk eigen GO: #339 mail-relay, #326 Vercel-teardown,
   #325 EU-PostgreSQL-cutover. PQ-day PRs in de afgesproken
   merge-volgorde, één per topic, signed squash.

Bij elke stap: rollback-generatie benoemd vóór uitvoering, stop +
rollback bij rood, ROLLOUT-STATE bijgewerkt, PASS/FAIL/UNVERIFIED
strikt gescheiden (NOT RUN is nooit PASS).

## 4. Abort-condities (één is genoeg)

Share-verificatie faalt · transcript-digest mismatch · signer-count
< 3 op de dag · onverwachte radio/netwerk · firmware niet als
genoteerd · getuige afwezig · hardware-claim die de spec tegenspreekt
(ML-DSA-in-token) · druk om een stap over te slaan of te bundelen.
Herstart is goedkoop; een slechte root is voor altijd.

## 5. Bewijs dat Fase 0 klaar is (en wat het niet bewijst)

Klaar = public recipient + hardware public keys aangeleverd,
transcript met 3 hybrid-signatures gepubliceerd, commitments
verifieerbaar zonder reconstructie, drill-log bijgewerkt.
Niet bewezen door Fase 0: dat enige Draft live mag, dat vTPM/SEV-SNP
op de cloudhost echt is (UNVERIFIED tot staging-test), of dat
ML-DSA-hardware bestaat. Die gates blijven apart en expliciet.
