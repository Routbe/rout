# Exit F — kernel (eBPF XDP/LSM) + geparametriseerde OpenTofu

Status: **voorbereiding in code, niets gedeployed, niets toegepast.**
Dit verandert niets aan live DNS, Vercel, Neon of Infomaniak.
De €300 credits zijn schriftelijk bevestigd (2026-12-15, tot
31/03/2027) en support antwoordde inhoudelijk op ticket
INK-WZY-83648-794, maar live Infomaniak-verbruik blijft strikt €0
tot de Level 2-switch bevestigd is, de dc4-a-antwoorden in tfvars
staan, een credential-route werkt (vault kan het app-credential-
secret niet in de Keystone-JSON-body injecteren; 401 gereproduceerd
2026-12-16) en expliciet akkoord per apply er is, met de pre-apply
gate en de mirror/Cosign/SBOM-gate groen. Credits zijn geen akkoord.

Doeltopologie (`infra/opentofu/environments/exit-f/`, 11 nodes):
edge-paar active-active, 3 datanodes (PostgreSQL 18 + Patroni +
etcd-voter per node, strict `remote_apply`, watchdog-fencing, RPO 0
voor geackte commits, writes overleven één nodeverlies), 3
vault-nodes (OpenBao Raft, mlock, alleen app-net), admin-paar,
1 mailnode (Stalwart, backup alleen via de egress-diode). Staging
(`environments/staging/`, 2 data + witness) blijft het bewijspad;
dezelfde modules dragen beide vormen, defaults reproduceren staging
exact.

## Sizing: `single_sovereign` vs `lean_ha` vs `full_ha` — exacte breakdown en kosten

`sizing_profile` is verplicht zonder default, net als de zeven
dc4-a-variabelen. `lean_ha`/`full_ha` zijn **dezelfde 11-node
HA-topologie** (edge-paar, 3 data, admin-paar, 3 vault, 1 mail);
`lean_ha` verkleint alleen flavors en volumes. Er bestaat geen
HA-profiel dat een quorumlid, de witness-vervanging of strict
`remote_apply` wegbezuinigt. `single_sovereign` is het expliciete
niet-HA-profiel hieronder; de gewirede 1-node-topologie staat in
`infra/opentofu/environments/single-sovereign/` (`ram_gb` verplicht
4 of 8, geen default), terwijl deze exit-f-root het profiel blijft
weigeren omdat de compute-module hier 11 nodes bouwt. Opschalen
naar `lean_ha`/`full_ha` is een verhuis naar de exit-f-environment
met eigen state, geen variabele-flip in dezelfde state.

**Prijs-preconditie (bindend): elke permanente node ≤ 8 GB RAM.**
Infomaniak FAQ 2944: vanaf 2027-01-01 stijgt ≤8 GB RAM circa ×1,3
op compute, maar ≥16 GB RAM ×3. Alle drie de profielen blijven
daarom per node op of onder 8 GB (max: a4-ram8 in `full_ha`-data);
een `check`-blok in de exit-f omgeving weigert elk profiel met een
node boven 8 GB RAM.

### `single_sovereign` — 1 node, alle lagen, geen HA

Eén geharde node `a2-ram4-disk50-perf1` (2 vCPU/4 GB, root-disk
only, 1 publieke IPv4 gedeeld edge+MX) draagt alle lagen: Envoy/
Caddy (PQ-TLS + DANE), rout, rout-admin, PG18, OpenBao, Stalwart,
eBPF XDP/LSM. rout en rout-admin blijven strikt gescheiden via
eigen Linux-namespaces + Landlock + seccomp; de vault-KEK blijft
buiten admin. **Expliciete trade-off:** geen HA, geen quorum, geen
`remote_apply`-partner; nodeverlies is downtime tot restore uit de
Object-Lock-backup. Dat is de prijs van circa €13,79 tegenover
€107,56 (`lean_ha`).

**Topologie gewired, hostbewijs blijft GAP:** de
`single-sovereign`-environment plant exact 1 instance, 1 netwerk,
1 router, 1 security group, 1 gedeeld floating IPv4+IPv6-paar en
drie Object-Lock-buckets (48 resources in mock-provider `tofu
test`, 4 GB én 8 GB, negatieve runs per variabele; de pre-apply
gate draait deze environment mee). Wat dat niet bewijst: dc4-a
zelf (credential geblokkeerd, exacte flavor-namen zijn plan-namen
tot live discovery), en de host-isolatie (namespaces/Landlock/
seccomp rout vs rout-admin, KEK buiten admin, single-role
nftables/harden-node) - die moet als `host_isolation_proof_ref`
benoemd worden vóór apply, net als alle dc4-a-variabelen verplicht
zonder default zijn. Een mock-plan is geen dc4-a-plan.

| Profiel | Nodes | Vast 2027 excl. btw | Incl. 21% BE-btw |
|---|---:|---:|---:|
| `single_sovereign` 4 GB disk50 + 1 IPv4 | 1 | **€13,79/maand** | €16,69 |
| `single_sovereign` 4 GB disk20 + 1 IPv4 (krap) | 1 | €11,45/maand | €13,85 |
| `single_sovereign` 8 GB disk20 + 1 IPv4 (niet selecteerbaar, krap) | 1 | €18,32/maand | €22,17 |
| `single_sovereign` 8 GB disk50 + 1 IPv4 (`ram_gb=8`) | 1 | **€20,67/maand** | €25,02 |
| `lean_ha` | 11 | €107,56/maand | €130,15 |
| `full_ha` | 11 | €181,57/maand | €219,70 |

Eerlijke noot bij het doel €11–€13: haalbaar alleen als 4 GB-node,
root-disk-only, 1 gedeelde IPv4, excl. btw. 8 GB (€20,67 disk50),
incl. btw of aparte Cinder-volumes (50 GiB = +€4,02) breken het
doel. 4 GB vs 8 GB is een RAM-budgetbeslissing zonder gemeten RSS
op staging (GAP): 4 GB/2 vCPU is de vloer voor PG18 + OpenBao +
Stalwart + Envoy/Caddy + rout + rout-admin op één host, 8 GB/4 vCPU
geeft soak-headroom; meet RSS tijdens de 24–48u staging-soak en
kies daarna pas definitief, een flavor-wissel is herbouw/downtime.
Credits-rekenwerk: €300 dekt de vaste posten van 4 GB circa 21,7
maand en van 8 GB circa 14,5 maand, maar vervalt 31/03/2027;
object-storage-verbruik is daarin niet inbegrepen.
Object-storage/egress/IPv6-FIP uitgesloten (gebruik-afhankelijk);
volumes/IPv4 hebben geen gepubliceerde 2027-grid en zijn
doorgerekend met de 2026-12-03-snapshot. De `sizing_breakdown` output van de
exit-f omgeving toont dezelfde cijfers machineleesbaar per plan;
`tofu test` assert ze exact.

| Rol | Aantal | `lean_ha` flavor | `full_ha` flavor | Volumes/node lean | Volumes/node full |
|---|---:|---|---|---:|---:|
| edge | 2 | a2-ram4-disk20-perf1 (2 vCPU/4 GB) | a2-ram4-disk20-perf1 | — | — |
| data (PG+Patroni+etcd) | 3 | a2-ram4-disk20-perf1 (2/4) | a4-ram8-disk50-perf1 (4/8) | DB 50 + WAL 20 GiB | DB 100 + WAL 50 GiB |
| admin | 2 | a1-ram2-disk20-perf1 (1/2) | a2-ram4-disk20-perf1 (2/4) | — | — |
| vault (OpenBao Raft) | 3 | a1-ram2-disk20-perf1 (1/2) | a2-ram4-disk20-perf1 (2/4) | 10 GiB | 20 GiB |
| mail (Stalwart) | 1 | a1-ram2-disk20-perf1 (1/2) | a2-ram4-disk20-perf1 (2/4) | 50 GiB | 100 GiB |
| **Totaal** | **11 nodes** | **16 vCPU, 32 GB RAM, 220 GB root** | **28 vCPU, 56 GB RAM, 310 GB root** | **290 GiB** | **610 GiB** |

Vaste kosten per maand (730 uur, excl. btw, `dns-active-active`
met 4 publieke IPv4-lijnen: 2 edge-FIP + mail-MX + router
gateway; single-pair failover is één IPv4-lijn minder, −€3,00):

| Post | `lean_ha` | `full_ha` | Bron |
|---|---:|---:|---|
| Compute, tarief 2026 | €59,55 | €98,33 | Infomaniak FAQ 2944, gecontroleerd 2026-12-15 |
| Compute, tarief vanaf 2027-01-01 | €72,28 | €120,59 | idem (a1 €0,00686/u, a2 €0,01157/u, a4-disk50 €0,02421/u) |
| Volumes CEPH_1_perf1 (€0,00011/GiB/u) | €23,29 | €48,98 | prijscatalogus-snapshot 2026-12-03; geen 2027-wijziging gepubliceerd |
| Publieke IPv4 (€0,00411/u = €3,00/stuk) | €12,00 | €12,00 | idem |
| **Totaal vast, 2027-tarieven** | **€107,56/maand** | **€181,57/maand** | |
| Totaal vast, 2026-tarieven | €94,83/maand | €159,32/maand | |

Niet inbegrepen (gebruik-afhankelijk of ongeprijsd, dus niet
geraden): object-storage GiB/egress voor de drie backup-buckets,
IPv6 floating IPs, snapshots. Ter oriëntatie: €300 credits dekt
alleen de vaste posten van `lean_ha` circa 2,8 maand en van
`full_ha` circa 1,7 maand; live verbruik blijft €0 tot de
schriftelijke creditbevestiging er is. `lean_ha` is de
startvorm zodra quota/credits rond zijn (data op 2 vCPU/4 GB is
de bewuste beperking; groei is een flavor-wijziging per rol,
geen topologiewijziging), `full_ha` de doelvorm onder echte
load. De keuze blijft een expliciete beslissing in tfvars,
nooit een default.

## Wat deze PR toevoegt

- **eBPF XDP** (`host/kernel-sandbox/ebpf/rout_xdp.bpf.c` + loader):
  SYN-flood per bron + globaal, ongeldige TCP-flags en fragmenten
  droppen, UDP/443 dicht tot UDP bewezen is; daarna alleen
  structureel geldige QUIC (Initial ≥1200 bytes, bekende versie,
  strikte Initial-rate per bron). Native XDP verplicht, generic
  alleen met expliciete staging-toelating.
- **eBPF LSM target-bescherming** (`rout_lsm.bpf.c`): `openbao`,
  `rout-app` en `rout-admin` zijn protected targets. Geen andere
  thread group — root en CAP_SYS_PTRACE inbegrepen — kan ze ptracen
  of `/proc/<pid>/mem|maps|smaps|environ` lezen (ptrace-hook op
  cgroup-niveau + file_open als tweede muur). Core dumps staan uit.
- **Fail-closed egress-diode**: data/vault/mail mogen alleen
  TCP/443 naar de gepinde `object_storage_cidrs`
  (`scripts/render-egress-diode.py` + security-group-regels). Lege
  lijst = geen regel = diode dicht. Object Storage is vanuit dc4-a
  alleen publiek bereikbaar (bevestigd 2026-12-15, geen private
  S3-link), dus dit zijn publieke CIDR's. App-net heeft geen
  router: het handhavingspunt is de edge egress-proxy (FQDN-
  allowlist plus de gerenderde diode-sets in zijn forward-chain),
  de security-group-regels op data/vault/mail zijn de tweede muur.
  TLS-verificatie en bucket-policy blijven verplicht erboven.
- **OpenBao 3-node Raft** (`secrets/openbao/`): mlock verplicht
  (`disable_mlock=false`, alleen CAP_IPC_LOCK), Shamir 5/3, geen
  auto-unseal tot een hardware-root bewezen is, snapshots via diode
  naar eigen Object-Lock-bucket.
- **Active-active edge**: Envoy-variant met X25519MLKEM768 op alle
  legs (bestaand), gedeelde RAM-only session-ticket keys uit
  OpenBao met uurlijkse rotatie (`scripts/ticket-key-rotation.py`,
  80-byte keys, tmpfs-only, vorige key één interval behouden),
  DANE TLSA 3 1 1 rollover via de bestaande controller
  (`scripts/dane_rollover.py`) voor `_443._tcp` en MX.
- **Stalwart backup-diode**: mailbackup client-side versleuteld,
  alleen via diode naar `rout-stalwart-backup-exit-f`
  (Object Lock COMPLIANCE), restore-drill als staging-gate.
- **Supply chain**: `openbao`, `envoy`, `stalwart`,
  `postgres-patroni` en `etcd` staan als REQUIRED in
  `supply-chain/pins.json`; de mirror-gate weigert deploy/apply tot
  elk linux/amd64-digest-gepind, gespiegeld, Cosign-gesigneerd en
  CycloneDX-SBOM-geattesteerd is. Geen fallback naar tag of
  upstream registry.

## dc4-a beslismatrix — niets geraden, alles geparametriseerd

Ticket `INK-WZY-83648-794` heeft tot nu toe alleen de
ontvangstbevestiging van 2026-12-12; geen inhoudelijk antwoord.
Elke variabele hieronder is in `environments/exit-f/` verplicht
zonder default, zodat een apply zonder antwoord onmogelijk is in
plaats van afgeraden. Staging-defaults houden onbewezen
capabilities dicht.

| Variabele | Vraag aan Infomaniak (dc4-a) | Waarden | Als het antwoord tegenvalt |
|---|---|---|---|
| `edge_failover_mode` | Werken Neutron allowed-address-pairs + VRRP, of alleen FIP-API-reassociatie? Anti-DDoS-gedrag op floating IPs? | `dns-active-active` (beide nodes serveren, DNS publiceert beide A+AAAA-paren, health verwijdert paar samen) / `vrrp-allowed-address-pairs` (één VIP-paar zweeft via VRRP; allowed-address-pairs op beide edge-ports is een bootstrap-stap, in OpenTofu niet uitdrukbaar zonder port-recreate, dus staging-bewijs) / `fip-api-move` (één FIP-paar, API-move door health-controller) / `octavia-paired` (alleen met Q7-bewijs) | DNS active-active werkt zonder providerfeature en is de veilige terugval; TTL 60s + health-gate begrenzen het venster. Nooit een apply als failover-mechanisme tijdens een incident. |
| `private_mtu` | Wat is de MTU op private netwerken (VXLAN-overhead? jumbo?) | Gemeten waarde 1280–9000, DF-ping-bewijs op staging | 1500-placeholder op staging; te grote MTU geeft blackhole bij fragmentatie, te klein kost alleen overhead. Meten wint altijd van raden. |
| `hw_attestation_mode` | vTPM 2.0? AMD SEV-SNP? UEFI Secure Boot + custom Glance dm-verity-image? `hw_watchdog_action`? | `vtpm2-quote` / `sev-snp` (productie); `none-staging-only` alleen staging, exit-f weigert het | Zonder hardware-root: Shamir-unseal blijft handmatig, dm-verity-root-hash alleen zo vertrouwd als build+bootpad (bekende grens), watchdog-fencing blijft staging-bewijs. Geen cloud-KMS auto-unseal als vervanging. |
| `object_storage_cidrs` | Stabiele, gecommitteerde CIDR-ranges van Object Storage + interne routering? | Lijst beide families, nooit /0, max /16 (v4) / /32 (v6) | Diode blijft dicht: backups starten niet liever dan breder egress openen. WAL blijft via allowlist-proxy (`s3.gva2.infomaniak.cloud:443`) tot CIDR's gecommitteerd zijn. |
| `cinder_wal_type` | Beste Cinder-volumetype voor WAL-fsync-latency? | Ticket-bevestigd type; `CEPH_1_perf1` was 2026-12-12 het enige geverifieerde type | Expliciet `CEPH_1_perf1` benoemen als beslissing (aparte WAL-volumes isoleren de queue al), latency meten onder `remote_apply`-load op staging. |
| `ipv6_mode` | Directe IPv6/dual-stack? UDP 443 (QUIC) door anti-DDoS op floating IPs, beide families? | `dual-stack` / `dual-stack-udp443` (QUIC-ingress beide families + XDP-loader aanzetten) | QUIC blijft dicht in XDP en security group; HTTP/2 over TCP blijft volledig paritair. Geen AAAA vóór pariteitsbewijs, geen IPv4-only modus bestaat. |
| `mail_port25_enabled` | Uitgaand TCP/25 toegestaan? Custom PTR/rDNS op floating IPs? | `true` alleen na bewijs; `false` = submission/IMAPS alleen, MX dicht | Mail blijft op Infomaniak/ImprovMX-pad tot bewijs; geen MX-cutover op hoop. DKIM/SPF/DMARC/DANE blijven voorbereid en inactief. |

Aanvullende ticketvragen zonder eigen variabele, wel als gate
vastgelegd: virtio-net multi-queue + native XDP (loader weigert
generic als productiefallback), anti-affinity/multi-AZ-gedrag
(az-1/2/3 selecteerbaar geverifieerd, gedrag niet), quota Level 2
(100 ports, 50 subnets, bredere compute; aangevraagd 2026-12-15,
onbevestigd — de exit-f `quota_budget` output toont het
Level-1-tekort: 11 instances nodig, 10 toegestaan), en de
schriftelijke creditbevestiging (€300 tot 31/03/2027 op het
rout-staging-project; support zei algemeen dat gratis credits
opgeschort zijn).

## Wat CI bewijst — en wat niet

Bewijst: XDP- en LSM-objecten compileren met alle hooks/sections
én passeren de kernel-verifier in een QEMU-microVM
(`host/kernel-sandbox/ebpf/verify-bpf-qemu.sh` +
`verify_bpf.c`, libbpf-load tegen echte kernel-BTF, geboot met
`lsm=...,bpf`): alle 8 LSM-hooks laden en attachen, een als
protected target geregistreerd proces is voor root niet te
ptracen en `/proc/<pid>/mem|maps|environ` is geweigerd terwijl
een onbeschermd controleproces wel leesbaar blijft,
`deny_connect|deny_bind` geeft EPERM, en XDP test-run-verdicts
(SYN pass, SYN+FIN drop, UDP/443 dicht beide families, geldige
QUIC-Initial pass zodra aangezet) plus generic attach op
loopback. Deze gate vond twee echte load-time bugs die
compile-only CI miste (LSM-verdict-range door clang-optimalisatie
en een variabele-offset QUIC-headerread); beide zijn gefixt in
deze PR en de gate blijft als regressiebewijs draaien;
policy-check invarianten (protected set exact, QUIC default dicht,
diode-regels aanwezig, mlock aan, 3-node strict-sync, ticket-keys
op beide Envoy-listeners, beslismatrix dekt alle variabelen);
`tofu fmt/validate/test` met mock providers voor staging én exit-f
inclusief negatieve runs per variabele; diode-renderer weigert
leeg//0/documentatie/privé-zonder-bewijs; ticket-key validatie
weigert verkeerde lengte, stale en rollback; supply-chain static
gate + mirror-gate weigert ongepinde REQUIRED-images.

Bewijst niet (staging-gates, eerlijk): XDP native attach op
virtio-net in dc4-a (de QEMU-gate bewijst verifier + generic
loopback-attach, geen driver-pad), LSM-load met de
productie-kernelcmdline op een echte node (de guest bewijst
load/attach/gedrag op een Ubuntu-kernel met `lsm=...,bpf`),
Patroni-failover met watchdog-reset,
OpenBao-Raft kill/quorum en snapshot-restore, QUIC end-to-end
beide families, MTU-meting, attestation-quote verificatie.

## Coördinatie met Exit-PRs #121–#124 en #126

Bestandseigendom, de exacte overlapmatrix (121↔125 mail-README,
124↔125 edge/policy/policy-check, 123↔126 crypto-core) en de
voorgestelde merge-volgorde (#126 → #123 → #121 → #124 → #122 →
#125 als laatste, gerebased, met semantische controles zoals
11 policy-services en ticket-keys op de blue/green listeners)
staan in `infra/exit-f/MERGE-ORDER.md`. Deze PR wijzigt geen
branch van een andere PR.
