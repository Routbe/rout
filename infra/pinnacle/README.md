# Pinnacle spoor 1 — immutable node, isolation, ARC, witness

Prepare-only (geen merge, €0, geen live infra/DNS/Neon/tofu apply).

## Ontwerp
- **Immutable zero-SSH UKI**: één gesigneerde Unified Kernel Image
  (kernel+initrd+cmdline+verity roothash in één EFI binary),
  dm-verity root read-only met `panic-on-corruption`, tmpfs-overlay
  (`systemd.volatile=overlay`) zodat runtime-mutaties bij reboot
  verdwijnen, state alleen op aparte versleutelde `/var`. Geen sshd,
  geen authorized_keys, geen poort 22 (`os/zero-ssh.conf`); beheer
  via gesigneerde A/B-update + admin-edge mTLS, break-glass alleen
  fysiek/serieel met Shamir-recovery.
- **A/B rollback**: systemd-sysupdate, 2 slots, tries-left=3;
  health-gate (rout-verify + passkey + witness-quorum) markeert
  goed, anders automatische rollback naar vorige slot.
- **Kernel/userspace hardening**: `lockdown=confidentiality`,
  module.sig_enforce, CFI_CLANG + LTO + shadow-call-stack in de
  kernel-fragment, `CONFIG_IO_URING=n` + sysctl + seccomp-deny van
  de io_uring-trio, `CONFIG_SWAP=n` + `MemorySwapMax=0`
  (cgroup `memory.swap.max=0`), hardened_malloc LD_PRELOAD in elke
  native unit, lege capability set, Landlock/BPF LSM.
- **Isolatie**: parser/untrusted workers in gVisor (runsc, systrap,
  network=none) of Firecracker microVM (vsock-only, geen NIC,
  ro rootfs) — keuze per worker-klasse in `os/isolation.md`.
- **ARC sidecar** voor Stalwart-forwarding (`arc/arc_seal.py`):
  valideert inkomende keten, sealt (RFC 8617), forwardt alleen
  geseald; fout = SMTP 421 hold.
- **Externe witness** (`witness/DESIGN.md`): log in CH
  (Infomaniak Genève), witnesses onder andere operators in NL + DE
  (tweede/derde EU-jurisdictie), quorum 2, anti-equivocation.
- **Stateright** (`crates/rout-stateright-models`): echte
  `stateright`-crate modellen voor A/B, witness en ARC, elk met
  mutant die een counterexample moet geven.

## PROVEN vs GAP
Zie PR-body; CI-workflow `pinnacle.yml` draait: python-tests
(ARC/witness/OS-contract), UKI-build + dm-verity tamper + QEMU-boot,
gVisor runsc echte executie, Firecracker als /dev/kvm aanwezig is
(anders expliciete GAP-regel), swap.max=0 + io_uring-seccomp +
hardened_malloc/CFI compile-proof, Stateright checker.
GAP staging: Secure Boot enrollment + echte hardware, systemd-boot
tries-left op echte ESP, Firecracker/KVM op Infomaniak-node,
witness-hosts in NL/DE echt enrolen, ARC DNS-publicatie.
