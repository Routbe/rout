# Track C Fase1 rc2 + Genesis v0 (Draft, geïsoleerd)

Freeze gerespecteerd: gen59/main/PQ-dag-PRs/live onaangeroerd.
Alleen nieuwe paden onder `docs/track-c-fase1-rc2-genesis-v0-20261231/`
plus één workflow. Geen merge, geen deploy, geen echte keys.

## Kritieke invariant (aanscherping)
Geen machine/sandbox/agent mag >=2 FROST shares genereren of
bezitten. Legs: (1) GitHub OIDC/SLSA, (2) onafhankelijke 2e
build/EU-KMS, (3) owner device-enclave (TPM/WebAuthn/StrongBox)
buiten sandbox. `assurance_tier=cross-domain-genesis-v0`.
De eerdere in-één-proces DKG is verwijderd: alleen
single-participant API, per-leg proces (`genesis-leg`, weigert
multi-leg en sandbox-agent als holder), verzegelde dealing-shares,
coördinator ziet alleen publiek materiaal.

## Eerlijke status: Genesis BLOCKED/OWNER-ONLY
- Leg 1 GitHub OIDC: echt beschikbaar in CI (workflow haalt
  OIDC-token op, verifieert iss/repo-claims, print token nooit).
  Share-custody ná de runner blijft onopgelost zonder KMS/enclave.
- Leg 2 EU-KMS: BLOCKED, geen credential/domein beschikbaar.
- Leg 3 owner-enclave: OWNER-ONLY, per definitie buiten sandbox.
- Lokale/CI-simulatie met 3 leg-processen op één machine is
  expliciet GEEN genesis en wordt nergens zo gelabeld.
  `provenance.json`: hardware_claim=false, genesis_status
  BLOCKED/OWNER-ONLY tot echte legs geattesteerd zijn.

## rc1 BLOCKED gesloten (rehearsal-niveau)
- steel.sk 2x76 Bech32m roundtrip + tamper/mismatch-negatieven.
- Nitrokey GPG-bridge: simulatie met software-key in throwaway
  GNUPGHOME (interface bewezen, tamper faalt); echte kaart
  BLOCKED-HARDWARE (geen token aanwezig).
- USB-kit double-container CI: twee debian-containers bouwen
  deterministische tar, compare-job eist 0-byte diff (`cmp`).
- Dress-rehearsal: echte CI (run-ID in PR), Rust `rout-verify`
  Ed25519 strict (RFC 8032-vector + FROST-aggregaat), Playwright
  CLS exact 0 op statische pagina.

## Genesis v0 inhoud (pure Rust, forbid unsafe)
- FROST RFC 9591 subset 2-of-3: Feldman-DKG per leg, binding
  factors, Lagrange, share-verificatie, standaard Ed25519-
  aggregaat. Expliciet uitgesloten: preprocessing nonce-pools,
  HPKE-sealing (rehearsal ECDH+XOR, productie BLOCKED op legs).
- Split ML-DSA-65: 2-of-3 quorum van onafhankelijke keys,
  expliciet NIET threshold-ML-DSA; present-but-invalid vergiftigt.
- OIDC multi-builder quorum: >=2 builders én >=2 issuers, zelfde
  digest, expiry; JWT/JWKS-transport buiten scope v0.
- C2SP witness 2-of-3 + timelock + monotoniciteit.
- TUF root assurance_tier=cross-domain-genesis-v0, max 180 dagen,
  hardware-claim geweigerd, 2-of-3.
- Kani one-way ratchet v0->v1 alleen met hardware-2of3-attestatie,
  downgrade forever refused. Kani 0.68 lokaal: 2/2 harnesses
  VERIFICATION SUCCESSFUL.
- E2E rotatie op policy-niveau in tests (oude quorum autoriseert
  root v2); echte cross-domain rotatie BLOCKED met de legs.
- provenance.json kan hardware nooit claimen (hard-coded false).

## Tests lokaal
cargo test: 8/8 (steel.sk, single-participant, cross-domain
policy incl. co-locatie/sandbox-weigering, ML-DSA quorum,
policy-negatieven, ratchet exhaustief, provenance, RFC8032).
Simulatie: 3 paren PASS + status BLOCKED/OWNER-ONLY.
GPG-bridge simulatie PASS. Kit double-build lokaal 0-byte diff.
