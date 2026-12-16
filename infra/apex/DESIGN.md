# APEX Golf 2+3 — isolation / UKI-verity-AB / SPIFFE / edge rehearsal

Guardrails: €0, geen live infra/DNS/Neon, geen merge naar main voor deze
Apex-PR; push/PR + CI toegestaan binnen de keten. Zero theatre: alles
hieronder is PROVEN (echt gedraaid) of GAP (expliciet), nooit ertussen.

## Isolatie (gVisor / Firecracker)
- Onvertrouwde parsers/renderers: Firecracker microVM, eigen kernel, KVM,
  alleen vsock, geen netwerk, read-only rootfs, 256 MiB, geen KEK.
- Semi-vertrouwde workers: gVisor `runsc` (systrap) + seccomp + Landlock.
- rout-app / rout-admin: nooit co-sandboxed; admin draait geen parser;
  KEK komt in geen enkele sandbox (transit-only voor app).
- Fail-closed: runtime afwezig => parser start niet, nooit bare process.
- Lokaal bewezen: seccomp-kernelhandhaving + Landlock-ABI aanwezig.
  GAP: runsc/firecracker/KVM/SPIRE afwezig op deze VM; echte microVM- en
  gVisor-runs zijn staging/CI met KVM, na Level 2 + dc4-a.

## UKI / dm-verity / A-B
- Kernel cmdline-contract: `ro`, verity root data/hash per slot,
  `panic-on-corruption`, `lockdown=confidentiality`,
  `module.sig_enforce=1`, lsm incl. landlock+bpf; validator weigert
  `rw`, debug-shell, `nokaslr`, ontbrekende/ongeldige roothash.
- A/B: systemd-boot tries-left-semantiek; corrupte (verity-fail) slot
  boot nooit; tries uitgeput => rollback naar laatste good slot;
  geen bootbare slot => fail-closed, nooit onverifieerd booten.
- dm-verity hash-tree (SHA-256, salt, 4K-blokken) echt gebouwd/getamperd.
- QEMU: gegenereerde A/B-selectie echt geboot (boot-sector -> serial).
  GAP: echte UKI (geen ukify/kernel/stub lokaal), Secure Boot-signing,
  veritysetup/dm-target en kernel-boot zijn CI/staging.

## SPIFFE / mTLS / SO_PEERCRED / sockops
- SVID = X.509 met URI-SAN `spiffe://rout.be/<workload>`, TLS 1.3 mTLS,
  server autoriseert exact SPIFFE-ID (admin-ID op app-kanaal = DENY).
  Negatief bewezen: vreemde trust-domain-CA, geen cert, verkeerde ID.
  GAP: SPIRE agent/server + attestation (TPM/node) niet lokaal aanwezig.
- SO_PEERCRED: unix-socket gate op peer-uid, positief + negatief echt.
- sockops eBPF: compileert echt (clang -target bpf), cgroup-allowlist,
  vreemde cgroup wordt nooit geredirect. GAP: load/attach (CAP_BPF +
  cgroup-v2-delegatie op sovereign node).

## Edge rehearsal
- Padding-buckets (512..65536) verbergen exacte lengte; oversize weigert.
- SRI sha384 gen/verify + tamper-weigering.
- CAA desired-state validator (issue+accounturi+validationmethods,
  issuewild ";", iodef) en DANE TLSA 3 1 1 uit echte SPKI — offline;
  live DNS-publicatie/validatie = GAP (geen DNS-mutatie toegestaan).
- tlog witness: RFC6962-Merkle + Ed25519-checkpoints (openssl echt);
  equivocation (zelfde size, andere root, beide geldig gesigneerd)
  detecteerbaar en niet-ontkenbaar. GAP: externe witness-quorum 2-of-3
  live (zie infra/witness/README.md), geen sleutel gegenereerd voor prod.
- Soak: 5s lokale HTTP tegen gepadde edge, 0 errors; rollback-beslissing
  fail-closed bij ontbrekende/falende gate. GAP: 24-48u staging-soak.

## Vervolg (deze PR, op main b7cf4788)
- Firecracker-config (geen NIC, vsock-only, ro rootfs, 256MiB, SMT uit) en
  gVisor OCI-spec (systrap, network=none, non-root, 0 caps,
  noNewPrivileges, ro rootfs) als gegenereerde artefacten + validator die
  NIC/rw/root/netwerk/caps-mutaties weigert. PROVEN: generatie+negatieven.
  GAP: echte runsc/Firecracker-executie (KVM/staging).
- Auth-padding: constant 4096B voor elke auth-respons (succes=fout-lengte),
  oversize weigert. SRI-manifest build/verify met tamper/missing/extra-
  negatieven. tlog `verify()` hersteld (was kapot/ongebruikt) + negatief
  bewezen (verkeerde root, 1-bit sig-flip). Suite: 13 tests.
- CI: `.github/workflows/apex.yml` (PR-paths + dispatch, actions
  digest-gepind, apt clang/libbpf/QEMU op runner, fail-closed).
