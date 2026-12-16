# dc4-a decision matrix (gegenereerd, niet handmatig bewerken)

Bron: **fixture** — FIXTURE/MOCK, geen live waarheid.
Regel: wat de API niet toont blijft GAP-variabele (null in tfvars),
nooit een geraden waarde. Ticket: INK-WZY-83648-794.

| Vraag | Status | Bewijs / volgende stap |
|---|---|---|
| Permanente flavors <=8 GB RAM (2027-prijsguard) | API-bewijs aanwezig | a2-ram4-disk50-perf1, a4-ram8-disk20-perf1 |
| #104 runner-flavor >=8 vCPU/32 GB | API-bewijs aanwezig | a8-ram32-disk50-perf1 |
| UEFI/Secure-Boot images | API-bewijs aanwezig | Debian 13 UEFI (fixture) |
| Availability zones / anti-affinity basis | API-bewijs aanwezig | dc4-a-fixture |
| Externe netwerken / FIP-pool | API-bewijs aanwezig | ext-fixture |
| Volume types (WAL-keuze) | API-bewijs aanwezig | ceph-hdd-fixture, ceph-ssd-fixture |
| Quota/limits (Level 2 zichtbaar?) | API-bewijs aanwezig | quota-keys=['floating-ips', 'instances'] limits-keys=['maxTotalInstances', 'maxTotalRAMSize'] |
| VRRP + allowed-address-pairs vs FIP-API failover | GAP | ticket INK-WZY-83648-794 / staging-test; API-list bewijst dit niet |
| Private MTU | GAP | ticket/staging; subnet-list toont geen MTU-garantie |
| virtio-net multi-queue / native XDP | GAP | ticket/staging op echte node |
| Anti-DDoS op FIP incl. UDP/443 | GAP | ticket; geen API-veld |
| vTPM 2.0 / AMD SEV-SNP | GAP | ticket; image-properties alleen deels |
| Object Storage CIDRs + interne routing (alleen dc4-a publiek) | GAP | ticket; stabiele CIDRs nodig voor diode-pinning |
| Outbound TCP/25 + custom PTR | GAP | ticket; cutover-gate voor Stalwart |
| Direct IPv6/dual-stack op FIP | GAP | deels API (subnet ip_version) + ticket voor FIP-gedrag |
