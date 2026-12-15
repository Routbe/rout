# Exit D — backup diode (eenrichtings-backups, nul publieke egress vanaf DB)

Status: **engine + design + CI-bewijs, niets live.** Geen bucket, geen
OpenBao-key, geen share, geen netwerkregel en geen deployment is door
deze PR aangeraakt of aangemaakt. Activatie is een apart akkoord per
stap onderaan. Code: `crates/rout-crypto-core/src/backup.rs` achter
feature `backup` (default uit, zodat de validatie-core, wasm-build,
Kani en fuzz hun exacte dependency-set houden).

## Probleem

Een backup-pad is klassiek het zwakste pad: de DB-node heeft
schrijftoegang tot de backup-store, dus ransomware of een gecompromitteerde
DB-node kan backups lezen, overschrijven of wissen — precies op het
moment dat je ze nodig hebt. Tegelijk mag een DB-node nooit publieke
egress hebben (exfiltratiekanaal), maar moet WAL/backup er wel uit.

## Ontwerp: diode, geen deur

```
DB-node (data-net, geen router, geen publieke egress)
  │  alleen interne SG-regels: peers/witness/edge-relay
  ▼
sealing-service (app-net) ── Transit encrypt-only ──► OpenBao (app-net)
  │  ciphertext chunks + gesigneerd manifest, put-if-absent
  ▼
diode-relay (edge) ── S3 PUT-only, allowlist-endpoint ──► Object-Lock store
                                                              ▲
restore-host (apart, alleen tijdens DR/drill) ── GET + Transit decrypt-only
                                                of 2-van-3 Shamir-shares
```

Capability-scheiding is type-niveau, niet conventie:

- Writer houdt `PutStore` + `TransitEncrypt`. Die traits hebben **geen**
  get, delete of decrypt-methode; een gecompromitteerde writer kan
  bestaande backups niet lezen, wissen of openen.
- Restore houdt `GetStore` + `TransitDecrypt` (aparte OpenBao-identiteit)
  **of** twee Shamir-shares. Restore draait niet continu en niet op een
  DB-node.
- De diode-relay op de edge doet alleen S3 `PUT` naar het allowlist-
  endpoint met put-if-absent-semantiek; de store is Object Lock
  COMPLIANCE (bestaande storage-module), dus zelfs de relay-credentials
  kunnen binnen de retentie niets overschrijven of wissen.

## Cryptografie per backup-object

Een object is een pgBackRest/WAL-segment of dump-stream.

1. **Per-object DEK**: verse 32-byte sleutel uit de caller-CSPRNG,
   zeroized na gebruik. Zelfde plaintext tweemaal sealen geeft andere
   chunk-adressen en wraps (geen equality-lek tussen objecten).
2. **Chunking**: 1 MiB plaintext per chunk (configureerbaar 16 B–16 MiB
   voor tests/kleine objecten). Per chunk een BLAKE3-afgeleide subkey
   (`derive_key`, context `rout backup diode chunk subkey v1`, materiaal
   DEK‖object-id‖alg‖index) en nonce = chunk-index. AEAD-keuze per
   object: **AES-256-GCM-SIV** (default, nonce-misuse-resistant) of
   **XChaCha20-Poly1305**. AAD bindt object-id, algoritme, index,
   final-chunk-vlag en plaintext-lengte: geen truncatie, geen
   herordening, geen transplant tussen objecten.
3. **Content-adressering + Merkle-DAG**: chunk-adres =
   `chunks/<BLAKE3(ciphertext)>`; manifest bevat alle chunk-hashes,
   BLAKE3-Merkle-root erover (oneven node wordt gepromoveerd, aantal
   chunks is gesigneerd), plaintext-BLAKE3, totale lengte en de
   Merkle-root van het vorige snapshot-manifest (`prev_root`) — een
   DAG-keten van snapshots waarin een verdwenen of vervangen voorganger
   zichtbaar is.
4. **Dubbele DEK-wrap**:
   - **OpenBao Transit**: key `rout-backup` (`aes256-gcm96`,
     `derived=true`, `exportable=false`,
     `allow_plaintext_backup=false`), context =
     `rout-backup-diode/v1‖epoch‖object-id‖alg`. Writer-policy:
     alleen `encrypt` op die key; restore-policy: alleen `decrypt`;
     expliciete deny op rewrap/key-admin/export/`sys/*` zoals de
     bestaande Transit-policies. OpenBao sealed/onbereikbaar = fail
     closed, geen env-KEK-fallback.
   - **DR-root-wrap**: dezelfde DEK gewrapt onder een DR-rootkey
     (XChaCha20-Poly1305, sleutel+nonce afgeleid van root‖epoch‖
     object-id). Zo blijft restore mogelijk als OpenBao zelf verloren
     is — de backup hangt nooit aan één custody-systeem.
5. **Hybrid manifest-handtekening**: Ed25519 **én** ML-DSA-65
   (FIPS 204, context `rout-backup-diode-v1`) over de canonieke
   manifest-bytes, beide verplicht, geen classical-only fallback —
   zelfde regel als `docs/security/PQ-HYBRID.md`. Signing-seeds horen
   in HSM/enclave-custody van de sealing-service, nooit op een DB-node
   en nooit in de store; restore-hosts pinnen alleen de verifying keys.
6. **2-van-3 Shamir over de DR-rootkey** (GF(2⁸), polynoom 0x11b,
   shares x=1,2,3, per epoch): één share per jurisdictie — voorstel
   CH (Infomaniak-regio, offline), EU/EEA (tweede operator/kluis) en
   BE (offline bij Jona) — nooit twee op één plek, nooit in de
   backup-store, nooit digitaal naast elkaar. Eén share is
   informatie-theoretisch onafhankelijk van de rootkey; twee
   reconstrueren; drie worden kruislings gecontroleerd. Elke share
   draagt epoch + index + BLAKE3-corruptie-tag (bit-rot-detectie);
   authenticiteit bewijst de AEAD-DR-wrap: een vervalste share geeft
   een verkeerde root en de unwrap faalt zonder plaintext.
   Epoch-rotatie = nieuwe rootkey + nieuwe shares + oude shares
   vernietigen volgens ceremonie; oude manifests blijven onder hun
   epoch openbaar zolang die epoch-shares bestaan (retentiebeleid
   beslist wanneer een epoch sterft).

## Restore-volgorde (bindend)

1. Manifest ophalen op Merkle-root-adres, strikt parsen (trailing
   bytes, parser-differentialen en oversized counts zijn malformed).
2. **Beide** hybrid-handtekeningen verifiëren tegen gepinde keys.
3. Merkle-root herberekenen; elke chunk ophalen en content-hash +
   lengte verifiëren. Eén afwijking = stop, geen partial plaintext.
4. Pas dan DEK unwrappen (Transit-decrypt of 2 shares van de juiste
   epoch) en chunks decrypteren met dezelfde AAD-binding.
5. Plaintext-lengte + BLAKE3 verifiëren vóór vrijgave.

## Nul publieke egress vanaf DB-nodes

Bestaande netwerkmodule blijft de waarheid en wordt hier alleen
vastgepind met tests (`infra/tests/test_backup_diode_egress.py`, draait
mee in de infra pre-apply gate):

- app-net en data-net hebben **geen router-interface** (alleen edge
  v4/v6): geen internet-route by construction, niet by policy.
- Elke data-SG egress-regel wijst naar een interne security group
  (edge-relay/proxy, data-peers, witness-etcd) — nooit `0.0.0.0/0` of
  `::/0`. De enige uitzondering is private-endpoint-mode: 443 naar een
  operator-opgegeven S3-endpoint-CIDR, nooit een default route.
- Backup-bucket: Object Lock aan, public-access-block aan, COMPLIANCE.

Eerlijke restrisico's: de generieke egress-proxy op de edge blijft een
gedeeld kanaal voor relay-verkeer (apt/DNS/NTP); de diode-relay moet
daarom een **aparte** allowlist-identiteit krijgen die alleen S3 PUT
naar het backup-endpoint mag, zodat proxy-compromis geen backup-lees-
of wisrecht geeft. Hostname-allowlisting kan OpenStack niet uitdrukken;
dat blijft proxy-/relay-configuratie plus deze SG-grens.

## Wat CI bewijst (mock S3 + mock OpenBao, nul netwerk/secrets)

`crates/rout-crypto-core` met `--features backup`, workflow
`.github/workflows/backup-diode.yml`:

- Roundtrip beide AEADs over meerdere chunks via mock-Transit +
  mock-S3 (Object-Lock-semantiek: overwrite geweigerd).
- Restore via elk paar van de 3 shares, via alle 3, en via
  geserialiseerde shares; 1 share, duplicaat, verkeerde epoch,
  corrupte share en vervalste share worden geweigerd.
- Tamper-detectie: chunk-byte, manifest-byte, ontbrekende chunk,
  Ed25519-leg, ML-DSA-leg, verkeerde verifier, truncatie en trailing
  garbage falen allemaal vóór plaintext-vrijgave.
- Per-object DEK (zelfde plaintext → andere adressen/wraps),
  leeg object en exacte chunk-grens, verkeerde Transit-key faalt.
- Egress-policytest hierboven tegen de echte OpenTofu-modules.

De mocks vervangen alleen transport/custody (S3, Transit-HTTP); alle
cryptografie in de tests is de echte productiecode.

## Activatie (elk eigen akkoord, niets hiervan is gedaan)

1. OpenBao Transit-key `rout-backup` + writer/restore-policies op
   staging provisioneren; echte Transit-client achter
   `TransitEncrypt`/`TransitDecrypt` (mTLS, AppRole-file-custody zoals
   bestaande Transit-integratie).
2. S3-client achter `PutStore`/`GetStore` met put-if-absent
   (`If-None-Match: *`) tegen de Object-Lock-bucket; diode-relay op de
   edge met eigen allowlist-identiteit.
3. DR-ceremonie epoch 1: rootkey genereren in enclave/HSM, 3 shares
   offline verdelen over de jurisdicties, restore-drill met 2 shares
   op staging vóór eerste echte backup.
4. Hybrid signing-seeds in custody, verifying keys pinnen op
   restore-hosts; pgBackRest/WAL-stroom als objectbron aansluiten.
5. Restore-drill als terugkerende gate (RTO meten), daarna pas
   retentie/Object-Lock-duur definitief zetten.
