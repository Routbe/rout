# Exit F — kernel (eBPF XDP/LSM) + geparametriseerde OpenTofu

Status: **voorbereiding in code, niets gedeployed, niets toegepast.**
Deze PR verandert niets aan live DNS, Vercel, Neon of Infomaniak.
Live Infomaniak-verbruik blijft strikt €0 tot de schriftelijke
creditbevestiging er is; apply vraagt daarna nog steeds expliciet
akkoord per actie, de pre-apply gate groen, en de
mirror/Cosign/SBOM-gate groen.

Doeltopologie (`infra/opentofu/environments/exit-f/`, 11 nodes):
edge-paar active-active, 3 datanodes (PostgreSQL 18 + Patroni +
etcd-voter per node, strict `remote_apply`, watchdog-fencing, RPO 0
voor geackte commits, writes overleven één nodeverlies), 3
vault-nodes (OpenBao Raft, mlock, alleen app-net), admin-paar,
1 mailnode (Stalwart, backup alleen via de egress-diode). Staging
(`environments/staging/`, 2 data + witness) blijft het bewijspad;
dezelfde modules dragen beide vormen, defaults reproduceren staging
exact.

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

Bewijst: XDP- en LSM-objecten compileren met alle hooks/sections;
policy-check invarianten (protected set exact, QUIC default dicht,
diode-regels aanwezig, mlock aan, 3-node strict-sync, ticket-keys
op beide Envoy-listeners, beslismatrix dekt alle variabelen);
`tofu fmt/validate/test` met mock providers voor staging én exit-f
inclusief negatieve runs per variabele; diode-renderer weigert
leeg//0/documentatie/privé-zonder-bewijs; ticket-key validatie
weigert verkeerde lengte, stale en rollback; supply-chain static
gate + mirror-gate weigert ongepinde REQUIRED-images.

Bewijst niet (staging-gates, eerlijk): XDP native attach op
virtio-net in dc4-a, LSM-load met productie-kernelcmdline en
root-ptrace-proof, Patroni-failover met watchdog-reset,
OpenBao-Raft kill/quorum en snapshot-restore, QUIC end-to-end
beide families, MTU-meting, attestation-quote verificatie.
