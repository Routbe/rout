# Cold-boot unlock design: TPM2 + systemd-creds split, 0 naked KEK

Status: **design + CI flow proof. Nothing here is installed, no
host was touched, no production key exists.** Activation is a
host change needing its own akkoord + generation, like every
broker zone.

CI proof (`ci/cold-boot-swtpm.py`, key-broker workflow job
`cold-boot-swtpm`): against **swtpm** (software TPM) the full
flow runs automated -- extend PCR 7+11+14 to an enrolled
measured state, seal bundle key K to that PCR policy, bundle
AES-256-GCM under K at rest (no naked KEK), PCR-check, unseal,
decrypt in RAM, pipe bundle to broker stdin fd, broker READY +
lockdown + typed pepper RPC serves; then PCR7 tamper and unseal
refuses with no K material produced. Honest label: swtpm proves
the flow, **not hardware trust**. Production still requires a
physical TPM2 (or staging-proven vTPM on the target host class),
signed PCR policy, the 2-of-3 share ceremony below, and the
locked-start helper as its own reviewed PR.

## Problem

The broker's provisioning bundle (signing seeds + slot material)
must reach broker RAM at boot and nowhere else. The failure modes
to design against, in order:

1. **Naked KEK on disk**: an unencrypted key file, env var or
   `LoadCredential=` plaintext that disk theft / snapshot / backup
   exfiltration turns into every zone key at once. This is the
   anti-pattern this design exists to prevent: **0 naked KEK**,
   no single on-disk artifact decrypts the bundle.
2. **Cold-boot RAM remanence**: attacker with physical access
   reboots into attacker media and reads residual RAM. Defence
   is not the unlock split (keys must be in RAM to serve) but
   the broker's existing posture (mlock, dumpable=0,
   coredump_filter=0, zeroize) plus firmware memory scrub /
   TME-MK where the platform offers it, and a short power-off
   window policy. Stated plainly: a running broker's RAM is
   the asset; this design protects the *at-rest* path.
3. **Evil maid / boot-chain tamper**: modified kernel/initrd/
   cmdline that auto-unlocks and exfiltrates. Defence is PCR
   binding: the TPM refuses to unseal under a measured state
   that differs from enrolment.
4. **Hypervisor snapshot/clone** (the v9 reality): a VM snapshot
   contains RAM and disk. A vTPM whose state is snapshotted
   with the VM gives **no** protection against the hypervisor;
   Infomaniak vTPM/Secure Boot support is support-reported and
   **UNVERIFIED** (2026-12-19 capability audit) until a staging
   test proves PCR behaviour across reboot/snapshot. Until
   then this design is proven only for bare metal / a host
   with a discrete TPM2, and v9 keeps the operator-unlock mode
   below. Never claim TPM protection on an unproven vTPM.

## Split unlock (2-of-3, no single artifact suffices)

The bundle is encrypted under a random 32-byte bundle key `K`
(XChaCha20-Poly1305 or age hybrid PQ, decided at activation;
the bundle format itself does not change). `K` is Shamir-split
2-of-3. Any two shares reconstruct; any one share is
information-theoretically useless.

| Share | Holder | Sealing |
|---|---|---|
| A | Host TPM2 | `systemd-creds encrypt --with-key=tpm2 --tpm2-pcrs=7+11+14` (Secure Boot state + UKI + shim policy), signed PCR policy via `--tpm2-public-key` so kernel updates re-sign instead of re-enrol |
| B | Host credential key | `systemd-creds encrypt --with-key=host` (`/var/lib/systemd/credential.secret`, on the LUKS volume, root-only 0600) |
| C | Operator (Jona custody) | age hybrid ML-KEM-768+X25519 recipient, air-gapped ceremony, physical 2-of-3 backup per the PQ custody rules; never on the host |

Modes:

- **Unattended reboot (A+B)**: shares A and B are both on the
  host, so this mode protects against disk theft and offline
  snapshot of the *disk only*, and against boot-chain tamper
  (PCR mismatch refuses A). It does **not** protect against an
  attacker who boots the intact measured chain and then attacks
  the running system, and it does not protect against a
  hypervisor that snapshots RAM+vTPM together. That limit is
  the price of unattended reboot; naming it is the point.
- **Operator cold boot (A+C or B+C)**: after a cold boot, a
  PCR change, or any suspected compromise, the broker starts
  **locked** (see below) and the operator presents share C.
  This is the required mode until vTPM behaviour on the actual
  host is staging-proven, and the required mode after every
  firmware/Secure Boot change.
- **Recovery (any 2)**: TPM death loses A, B+C still unlock;
  host-key loss loses B, A+C unlock; operator share loss is
  covered by the physical 2-of-3 custody backup of C itself.
  Loss of any two shares = bundle unrecoverable = re-provision
  zone keys (rotation ceremony), which is the intended
  fail-closed outcome, not a bug.

`systemd-creds --with-key=host+tpm2` alone (one credential
encrypted to both keys) is **not** this design: it is a single
artifact whose decryption needs both factors, which is good,
but it has no operator share and no recovery path when the TPM
dies. The split above keeps systemd-creds as the sealing
mechanism per share while adding the custody share.

## Locked start (broker change, not in this PR)

Today the broker reads the bundle from stdin before binding
sockets. The activation PR adds a locked state instead of
changing that contract silently:

1. systemd starts the broker with shares A+B available as
   encrypted credentials (`LoadCredentialEncrypted=`), never
   plaintext files. An `ExecStartPre` helper (separate small
   binary, own review) unseals A and B, reconstructs `K` in
   RAM, decrypts the bundle, and pipes it to the broker's
   stdin exactly as today. `K` and shares are zeroized in the
   helper; the bundle never touches disk or tmpfs.
2. If unseal fails (PCR mismatch, missing share), the broker
   must **not** start with partial material and must not fall
   back to env/file. It exits non-zero; systemd does not
   restart-loop it into a weaker path (`Restart=no` for the
   unlock failure unit state, alert via rout-alert).
3. Operator mode replaces the helper's B share with C,
   presented over an operator-only channel (console/SSH to a
   dedicated unlock unit, share decrypted in RAM by the
   operator's age key). The share never lands on disk; the
   unlock unit is not reachable from the app uid.

No unlock RPC is added to the broker sockets: an unlock opcode
on a zone socket would put share handling inside the broker's
attack surface and let a compromised caller probe it. Unlock
stays a boot-time, stdin-only, pre-LANDLOCK event.

## PCR policy

- Bind `7+11+14` (Secure Boot state, UKI measurement, shim
  MOK policy) with a **signed PCR policy**
  (`--tpm2-public-key` + `--tpm2-signature`): the release gate
  signs the expected PCR11 for each release, so a legitimate
  kernel/UKI update unseals and a tampered one does not.
  Fixed-hash PCR binding (`--tpm2-pcrs` alone) bricks unlock
  on every kernel update and trains operators to bypass it;
  that failure mode is designed out.
- Never bind PCR 0/2 (firmware code/config): firmware updates
  are routine and PCR7 already covers the Secure Boot policy
  that decides what firmware may run.
- Enrol only with Secure Boot in its final enforcing state;
  binding PCR7 with Secure Boot off seals to a state any boot
  media reproduces.
- Re-enrolment after Secure Boot key rotation is a ceremony
  with share C present, never an unattended script.

## What this does not claim

- No protection against a hypervisor reading guest RAM, a
  snapshot of RAM+vTPM, or a running-system compromise. The
  broker's zone/breaker/typed-RPC surface is the defence
  there, not unlock.
- No FDE design: LUKS2 on the host volume (TPM2+PIN via
  `systemd-cryptenroll`) is assumed as the layer under share B
  and is a host-provisioning decision, not specified here.
- systemd-creds host key and TPM sealing are only as strong as
  the host's root boundary: root on the running host can read
  broker RAM regardless. Dedicated broker uid + dumpable=0
  raise the bar for non-root; root is out of scope.
- **UNVERIFIED on v9**: vTPM presence, PCR stability across
  reboot, snapshot behaviour, and Secure Boot state on the
  Infomaniak VM all need a staging proof before mode A+B is
  claimed there. Until then: operator cold boot only.

## Activation checklist (each step its own GO)

1. Staging proof on the target host class: TPM2 present,
   PCR7/11/14 stable across reboot, tampered UKI refuses
   unseal, snapshot/clone behaviour measured and recorded.
2. Helper binary + unit changes as a Draft PR with e2e in a
   throwaway VM (swtpm for CI shape, real TPM for the gate).
3. Share ceremony: generate K + shares on an air-gapped
   machine, seal A/B on the host, C to operator custody,
   prove A+B, A+C and B+C unlock and single-share refusal,
   then destroy the ceremony machine's copies.
4. Locked-start failure drill: PCR mismatch and missing-share
   boots fail closed and alert, never fall back.
