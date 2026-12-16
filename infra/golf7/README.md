# Golf 7 — dc4-discovery, #104-runnerkit, portabiliteit, Verified Human

Guardrails: €0, geen tofu apply, geen VM, geen DNS/Neon/live-mutatie.
Alles hier is plan-only/fixture-getest tot Level 2 + dc4-a-antwoorden
+ apart akkoord. Labels: PROVEN = echt gedraaid in tests/CI ·
FIXTURE = mock-data, expliciet gelabeld · GAP = eerlijk gat.

| Onderdeel | Wat | Bewijs |
|---|---|---|
| `dc4/` | read-only discovery → tfvars + decision matrix | fixture-tests, allowlist-weigering, redactie (CI) |
| `tamarin104/` | ephemere 8c/32GB runner-kit, 90-min deadman, getekende artefacten | mock-provider `tofu test` plan-only + sign/verify/tamper (CI) |
| `portability/` | Scaleway/Hetzner CX33-check | rekenkundige check; CX33 = niet bestelbaar (CI) |
| `verified-human/` | ICAO 9303 NFC+ZK / EUDI OpenID4VP/SD-JWT-VC RFC + NLnet-scope | ontwerp, geen code-claim (GAPs in RFC §7) |

CI: `.github/workflows/golf7.yml` (alleen bij golf7-paden).
Merge-volgorde-advies: na #122/#125 (billing-gate) en #127–#130;
geen bestands-overlap met die PR's behalve geen.
