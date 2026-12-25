# PCR sealing, reseal ceremony and offline recovery (runbook)

Scope: v10 nodes booting signed UKIs with dm-verity root and a
TPM2-encrypted /var (mkosi.repart/40-var.conf), credentials sealed
to the TPM. Nothing here runs during F0; this is the procedure the
staging gate executes and production repeats.

## What is sealed to what

- **Signed PCR policy, not literal PCR values.** Secrets (LUKS /var
  key via systemd-cryptenroll, service credentials via
  systemd-creds) enroll against the PCR signing public key
  (`--tpm2-public-key=`), defaulting to PCR 11. Each UKI carries
  `.pcrpkey` + `.pcrsig` (mkosi `SignExpectedPcr=yes`): ukify /
  systemd-measure pre-calculates the PCR 11 value the UKI will
  produce and signs it at build time. A new kernel therefore
  unseals without a reseal ceremony, as long as it was signed by
  the PCR key. Sealing to literal PCR values is forbidden: it
  breaks on every update and trains operators to bypass it.
- **PCR 7 (Secure Boot state)** is bound in addition where the
  tooling supports a combined policy, so disabling Secure Boot or
  enrolling foreign keys stops unsealing. PCR 0/2/4 (firmware) are
  recorded by verify-node.sh for drift detection but not sealed
  to: hypervisor firmware updates would brick nodes, and on a
  cloud vTPM they attest the provider, not us. **Honest limit:**
  vTPM sealing binds to the VM identity the provider presents; it
  is not bare-metal TPM assurance and not SEV-SNP.
- Three separate offline keys: Secure Boot signing, verity
  signing, PCR signing. Compromise of one must not imply the
  others. All Jona-only custody, pkcs11-provider sources at build.

## Update / reseal ceremony (per node role, A/B)

1. Build new UKI+verity image; PCR signature embedded at build.
2. Stage on the inactive slot; boot staging VM; verify-node.sh
   passes; confirm unseal with the new UKI and refusal with a
   UKI signed by a throwaway key (negative).
3. Roll to one production node (admin first), watch one full
   boot + service health, then the rest. Old slot stays bootable
   until the new slot has survived a reboot; rollback is slot
   selection, never in-place mutation of the verity root.
4. PCR key rotation is a re-enrollment event for every sealed
   secret on every node, planned like a CA rotation, never bundled
   with a kernel update.

## Offline recovery (the part that must exist before sealing)

Sealing without recovery is an availability trap. Before the first
production seal:
- LUKS recovery key and credential-store recovery material exist
  offline in two sealed envelopes / two YubiKey-protected copies
  at two locations. Recovery material is **not** weaker than the
  seal: using it requires physical access + the break-glass
  procedure, and every use is audit-logged after the fact.
- VM migration / vTPM loss = new TPM identity = reseal from
  recovery material on the new VM, then rotate the recovered
  secrets. Never "temporarily" enroll a password-only slot.
- Drill it on staging before production and quarterly after:
  destroy the staging vTPM state, recover from envelope, reseal,
  prove verify-node.sh green. An undrilled recovery is a hope,
  not a procedure.
- Break-glass console access (provider console + signed recovery
  image) is the last resort; there is no writable-root fallback
  boot entry and no SSH to fall back to, by design.
