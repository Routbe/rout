# dc4-a read-only discovery (Golf 7)

`discovery.py` vervangt het eerdere bash-concept (`golf1-5/
dc4-discovery.sh`, alleen syntax-getest) door een geteste pipeline:

- `--fixture-dir fixtures/` — parseert gelabelde FIXTURE/MOCK
  API-responses (elke fixture draagt `"_fixture": true`; ongemarkeerde
  mock-data wordt geweigerd). Output is gestempeld `source=fixture`.
- `--live` — draait alleen de read-only allowlist
  (`flavor/image/network/subnet/volume type/availability zone/limits/
  quota/server/keypair/endpoint/catalog/region list|show`, `-f json`).
  Alles daarbuiten wordt vóór executie geweigerd. Vereist een werkende
  credential-route + Level 2/dc4-a-antwoorden + operator-akkoord.
  List/show = €0, geen mutatie, geen tofu, geen VM.
- Redactie: token/secret/password/credential-keys vallen recursief weg;
  project/account/user-ID's worden `REDACTED`.
- Output: `dc4-discovery.json` (geredigeerd + provenance),
  `dc4.auto.tfvars.json` (na menselijke review bruikbaar; ticket-GAPs
  als expliciete `null`, nooit geraden), `DECISION-MATRIX.md`
  (per open vraag: API-bewijs of GAP).

Wat discovery **niet** beantwoordt (blijft ticket INK-WZY-83648-794 /
staging-bewijs): VRRP/allowed-address-pairs, private MTU, native XDP
op virtio, anti-DDoS op FIP/UDP443, vTPM/SEV-SNP, Object-Storage-
CIDR's + interne routing, outbound TCP/25 + PTR, FIP-IPv6-gedrag.

Stand 2026-12-16: Level 2 + dc4-antwoorden pending, credits (€300 t/m
31/03/2027) schriftelijk bevestigd, kCheck finished. Tot Level 2 +
antwoorden: €0, discovery niet live draaien.
