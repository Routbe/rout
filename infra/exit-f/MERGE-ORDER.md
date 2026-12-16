# Exit-PRs #121–#126 — bestandseigendom en merge-volgorde

Status 2026-12-15: alle zes open, basis `main` `de841026`, geen
enkele gemerged. Dit document is de coördinatieafspraak zodat de
zes PRs elkaar niet breken; het verandert zelf geen code van een
andere PR. Overlap hieronder is live geverifieerd via de GitHub
API (bestandenlijsten per PR), niet geschat.

## Overlapmatrix (alleen echte bestandsoverlap)

| Paar | Gedeelde bestanden | Aard |
|---|---|---|
| #121 ↔ #125 | `infra/mail/README.md` | Beide voegen een sectie toe (#121 Stalwart desired state, #125 backup-diode). #125-sectie staat bewust niet meer aan EOF, zodat de append van #121 schoon merged. |
| #124 ↔ #125 | `infra/edge/README.md`, `infra/edge/envoy.yaml`, `infra/host/kernel-sandbox/policy.json`, `infra/scripts/policy-check.py`, `infra/tests/test_kernel_sandbox.py` | Semantisch, zie hieronder. |
| #123 ↔ #126 | `crates/rout-crypto-core/Cargo.lock`, `Cargo.toml`, `README.md`, `src/lib.rs` | #126 consolideert de crate (nieuwe modules/deps), #123 voegt `backup.rs` + deps toe. |
| alle andere paren | — | Geen bestandsoverlap (#122 raakt geen bestand van #121/#123/#124/#125/#126). |

## Bestandseigendom (wie is leidend per bestand)

- `infra/mail/**` — **#121** (Stalwart desired state, cutover).
  #125 raakt alleen de backup-diode-sectie in de README en de
  mailnode/diode in OpenTofu; bij conflict wint #121's tekst en
  blijft alleen de diode-sectie van #125 staan.
- `infra/edge/envoy.yaml`, `infra/release/**` — **#124**
  (blue/green canary, release engine). #125 voegt alleen
  `session_ticket_keys` + `session_timeout` toe aan de twee
  downstream listeners; na #124 moeten die op de blue/green
  listeners landen, niet op de oude listener-vorm.
- `infra/host/kernel-sandbox/policy.json` — gedeeld, additief:
  main heeft 8 services, #124 voegt `envoy` toe (9), #125 voegt
  `openbao` + `stalwart` toe (10). Gemerged eindbeeld: **11
  services**. Niemand verwijdert elkaars service; de JSON is één
  regel, dus resolutie is handmatig samenvoegen, nooit "ours/
  theirs" kiezen. `test_kernel_sandbox.py` assert in #125 daarom
  een subset (`openbao`, `stalwart`) in plaats van een exact
  aantal.
- `infra/scripts/policy-check.py` — gedeeld, additief: #124 telt
  6 Envoy TLS-contexten (2 listeners + 4 blue/green clusters),
  #125 eist ticket-keys op 2 listeners. #125 assert daarom
  "elke TLS-context pint X25519MLKEM768" (aantallen gelijk,
  minimaal 4) in plaats van exact 4, zodat beide volgordes
  groen blijven en het gemergede beeld 6 contexten + 2
  ticket-key-listeners is.
- `crates/rout-crypto-core/**` — **#126** is leidend voor
  `lib.rs`-structuur, `Cargo.toml`-deps en README; #123 voegt
  daar `pub mod backup;` + zijn deps aan toe en regenereert
  `Cargo.lock` (`cargo update -w` of build), nooit handmatig
  lock-regels samenvoegen.
- `infra/opentofu/**`, `infra/host/kernel-sandbox/ebpf/**`,
  `infra/exit-f/**` — **#125** (kernel + substraat). Geen andere
  Exit-PR raakt deze paden.
- `infra/neon-exit/**`, `docs/security/NEON-*` — **#122**.
- `docs/security/BACKUP-DIODE.md` — **#123**; de egress-diode in
  #125 (OpenTofu security groups + renderer) is het netwerkpad
  waar #123's backup-stroom doorheen gaat, geen tweede
  implementatie.

## Merge-volgorde (voorstel, elk met expliciet akkoord per merge)

1. **#126** crypto-consolidatie — definieert de crate-vorm waar
   #123 op aansluit; grootste `lib.rs`/`Cargo.toml`-wijziging
   eerst voorkomt dat #123 twee keer rebased.
2. **#123** backup-diode — rebase op #126: `pub mod backup;`,
   deps samenvoegen, `Cargo.lock` regenereren, README-sectie
   toevoegen. CI: `rout-crypto-core` + `backup-diode` workflows.
3. **#121** Stalwart desired state — eigenaar van `infra/mail/`.
4. **#124** release engine / blue-green — eigenaar van
   `envoy.yaml`; voegt `envoy` aan `policy.json` toe.
5. **#122** Neon-exit engine — geen overlap, kan op elk moment;
   hier geplaatst zodat #125 als laatste het substraat onder
   alle consumenten legt.
6. **#125** Exit F kernel/OpenTofu — als laatste, gerebased op
   het gemergede geheel, met deze semantische controles:
   - `policy.json` heeft 11 services (8 + envoy + openbao +
     stalwart) en elke service heeft een systemd drop-in;
   - `envoy.yaml`: 6 TLS-contexten met X25519MLKEM768 én
     `session_ticket_keys` op beide downstream listeners;
   - `infra/mail/README.md`: #121-sectie én diode-sectie, geen
     duplicaten;
   - volledige CI groen op de gerebasede head, inclusief de
     QEMU BPF-verifier-gate en de pre-apply gate.

Elke merge blijft een aparte beslissing met eigen akkoord;
deze volgorde is coördinatie, geen merge-autorisatie. Wie een
PR rebased, raakt alleen de eigen branch en meldt semantische
conflicten in plaats van andermans PR te herschrijven.
