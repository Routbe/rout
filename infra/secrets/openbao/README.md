# OpenBao 3-node Raft (Exit F) — configuration, not deployment

Nothing here is deployed. No cluster exists, no key was created, no
unseal share exists. Activation is a ceremony under the owner's
akkoord per action, after staging proof.

## Shape

- Three vault nodes (`rout-vault-1/2/3`, one per zone, anti-affinity)
  on app-net only: no edge-net, no public address. API 8200 is
  reachable from the edge app pair only; admin nodes hold no vault
  KEK and have no network path here at all.
- Raft integrated storage (`openbao.hcl.example`), peer mTLS with
  service-CA leaves, TLS 1.3 only, client certificates required.
- **mlock mandatory**: `disable_mlock = false`, systemd grants
  exactly `CAP_IPC_LOCK` (kernel-sandbox policy), swap off, core
  dumps disabled (`kernel.core_pattern=|/bin/false`). The LSM
  protected-target hooks deny ptrace and `/proc/<pid>/mem` to every
  other thread group, root included.
- Seal: Shamir 5 shares, threshold 3, human-held offline. No
  auto-unseal until a hardware root is proven in dc4-a
  (`hw_attestation_mode`: vTPM 2.0 quote or AMD SEV-SNP, or a
  PKCS#11 HSM later). A cloud-KMS auto-unseal is rejected: it moves
  the root of trust outside the sovereign boundary.
- Policies: transit policies live in `deploy/openbao/policies/`
  (app encrypt/decrypt only, admin denied, rewrap ceremony). This
  directory adds the edge ticket-key policies
  (`policies/rout-edge-ticket-read.hcl`,
  `policies/rout-ticket-rotator.hcl`).
- Snapshots: Raft snapshot on a timer, client-side encrypted,
  uploaded only through the object-storage egress diode to the
  `rout-openbao-snapshots-exit-f` Object-Lock bucket. Restore is a
  drill, not a hope: snapshot restore into a throwaway cluster is
  part of staging acceptance, without production shares.

## Activation gates (staging proof, not assumed)

1. Pinned OpenBao image by linux/amd64 digest in
   `infra/supply-chain/pins.json` (currently REQUIRED, unpinned),
   mirrored, Cosign-verified, CycloneDX SBOM attested.
2. Raft trio survives one node kill with quorum; sealed node fails
   closed (chaos script proves the contract in dev mode today).
3. mlock proven (`/proc/<pid>/status` VmLck, swap absent), LSM
   protected-target proof as root (ptrace and proc-mem refused).
4. Shamir ceremony rehearsed with throwaway shares; share custody
   recorded offline, never in this repo.
5. Snapshot + restore drill through the diode with fixture CIDRs.
