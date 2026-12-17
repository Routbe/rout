# GitOps pull deploy (management without inbound access)

Why: the assistant environment has no UDP egress and outbound SSH is off,
so WireGuard/SSH management of the staging VM is impossible from there, and
the Horizon console has no login (no keypair/password by design). The VM
therefore pulls its desired state outbound over HTTPS. There is no inbound
management at all: no WireGuard, no SSH; the security group and nftables
open only 80/tcp, 443/tcp and 443/udp.

## Flow

1. Cloud-init (v3) generates the age identity on the VM
   (`/etc/rout/secrets/age.key`, `0600`) and prints
   `ROUT_AGE_PUBLIC_KEY=age1...` to the
   console log. The private key never leaves the VM.
2. Secrets are SOPS-encrypted to that recipient off-VM and uploaded to a
   private Infomaniak Object Storage bucket. Production ciphertext is
   never stored in this public repo (no release assets). The VM fetches it
   via a presigned URL valid at most 3600s; the object is deleted after
   install. `rout-pull.py` refuses any secret URL that is not https,
   presigned and on an Infomaniak host.
3. A PR bumps `desired-state.json`: `generation` +1, `enabled: true`,
   `commit` = full SHA already merged to main, presigned secret URLs + sha256.
4. `rout-pull.timer` (2 min) runs `scripts/rout-pull.py`, which:
   - refuses generation rollback and same-generation content changes;
   - fetches the repo and refuses commits that are not ancestors of
     `origin/main`;
   - downloads secret ciphertext, verifies sha256 before install `0600`;
   - builds `rout`/`rout-admin` images locally from the pinned commit
     (no registry digest exists yet; `install.sh`'s signed-manifest +
     digest path remains for when a registry publish exists);
   - installs the bundle (manifest-verified), env file, systemd units,
     nftables; decrypts secrets to tmpfs via `rout-secrets.py`;
   - restarts `rout-single.service` (compose `--wait` healthchecks gate)
     and checks Caddy host routing locally (rout.be redirect, unknown
     host 421).
5. Status is minimal by design: `/var/lib/rout-pull/status.json` stays
   local on the VM (generation, commit, result, error class only; never
   secrets, env values or log excerpts) and is not served over HTTP.
   Externally observable is only the existing HTTPS health/passkey
   surface after DNS, or the HTTP redirect + 421 behaviour before DNS. Reboot proof: reboot in
   Horizon, timer + `rout-single.service` must return the same behaviour
   unaided; then the 24-48h soak clock starts.

## Trust root, honestly

TLS to GitHub + protected main (signed squash merges, no bypass). Anyone
who can merge to main can deploy to this VM. That is the same trust as the
code itself, but it is not a hardware root: a disk snapshot plus the
ciphertext decrypts the secrets (age identity on root disk), which is why
ciphertext stays in private storage behind a short-lived presigned URL.
TPM sealing and cosign-signed desired-state are later hardening gates.

## Proof classification

- `ci/test-pull.py`: real git ancestor check, real HTTP fetch, sha256
  tamper refusal, generation monotonicity, bundle/env/unit install.
  Docker/systemctl are stubbed at the argv boundary; container boot,
  health 0334, passkey, WASM and zero-IP are proven by `scripts/e2e.sh`
  in the single-sovereign workflow, not by the pull test.
- Not proven until the real VM runs it: first pull on dc4-a, image build
  time/RAM on `a4-ram8`, reboot recovery, soak.
