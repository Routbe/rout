# GitOps pull deploy (management without inbound access)

Why: the assistant environment has no UDP egress and outbound SSH is off,
so WireGuard/SSH management of the staging VM is impossible from there, and
the Horizon console has no login (no keypair/password by design). The VM
therefore pulls its desired state outbound over HTTPS. There is no inbound
management at all: no WireGuard, no SSH; the security group and nftables
open only 80/tcp, 443/tcp and 443/udp.

## Flow

1. Cloud-init (v6 for the blue/green v9 VM beside live v8; v5 is v8's
   as-booted template and stays untouched, v4/v3 likewise) generates the age identity on the VM
   (`/etc/rout/secrets/age.key`, `0600`) and prints
   `ROUT_AGE_PUBLIC_KEY=age1...` to the
   console log. The private key never leaves the VM. v6 also writes the
   instance pin `/etc/rout/instance-id` (`v9`, `0444`): that VM polls
   `desired-state-v9.json` only and refuses another instance's file
   before any secret download; v8 (no pin) keeps polling the legacy
   `desired-state.json`. Journald/docker log+GC caps and the daily
   prune timer are installed by cloud-init from the first boot,
   independent of any app build. `desired-state-v9.json` generation 1
   is `enabled: false`, `role: standby`, `caddy_mode: internal`,
   `secrets: null` -- the clean waiting state for a VM with no
   installed ciphertext yet (`enabled: true` + `secrets: null` would
   fail `install_secrets` every poll); generation 2 enables it with
   secrets presigned to v9's age recipient.
2. Secrets are SOPS-encrypted to that recipient off-VM in **binary mode**
   (`sops encrypt --age <recipient> --input-type binary --output-type
   binary`), so env names are inside the encrypted payload, not readable
   metadata. Ciphertext is uploaded to a private Infomaniak Object
   Storage bucket, never to this public repo (no release assets). The VM
   fetches it via a presigned URL valid at most 3600s (raw
   desired-state cache ~5 min + 2 min timer + secret download must fit;
   generate the URL immediately before merging the desired-state PR).
   `rout-pull.py` refuses any secret URL that is not https, presigned
   with strict `0 < expiry - vm_epoch <= 3600` (already-expired is its
   own `ExpiredSecretUrlError` class) and on an Infomaniak host
   (`s3.pub2.infomaniak.cloud` for TempURLs), verifies sha256, and persists the
   ciphertext on VM disk at `/etc/rout/secrets/*.sops` mode 0600 (dir
   0700). Plaintext exists only in tmpfs `/run/rout-{app,admin}/
   runtime.env` mode 0600, re-decrypted every boot by
   `rout-secrets.service` (fail-closed, tmpfs-checked), which prints
   `ROUT_STEP=secrets_ok boot_id=...` to the console as reboot proof.
3. A PR bumps `desired-state.json`: `generation` +1, `enabled: true`,
   `commit` = full SHA already merged to main, presigned secret URLs + sha256.
4. `rout-pull.timer` (2 min) runs `scripts/rout-pull.py`, which:
   - refuses generation rollback and same-generation content changes;
   - downloads secret ciphertext FIRST (60s timeout, IPv4-only retry;
     urllib has no Happy Eyeballs), verifies sha256 before install
     `0600`, so the presign window never burns on clone/fetch/build;
   - fetches the repo (explicit `+refs/heads/main:refs/remotes/origin/main`
     refspec, subprocess timeouts on git/docker/systemctl) and refuses
     commits that are not ancestors of `origin/main`;
   - builds `rout`/`rout-admin` images locally from the pinned commit
     (no registry digest exists yet; `install.sh`'s signed-manifest +
     digest path remains for when a registry publish exists);
   - installs the bundle (manifest-verified), env file, systemd units,
     nftables; decrypts secrets to tmpfs via `rout-secrets.py`;
   - restarts `rout-single.service` (compose `--wait` healthchecks gate)
     and checks Caddy host routing locally (rout.be redirect, unknown
     host 421).
5. After the VM confirms the apply (HTTPS health/passkey green, or
   console `ROUT_STEP=secrets_ok` + Caddy 421/redirect pre-DNS): delete
   the Object Storage objects and merge a follow-up generation+1 with
   `enabled: true`, same commit, `secrets: null`. The pull agent records
   it as a no-op (installed ciphertext stays the source), so the
   presigned URLs leave main HEAD; they are expired and the objects
   deleted, so history copies are useless.
5b. Rout-only overlay (fase-5 batch 1): instead of full bundles, a
   generation may carry `secrets: {"rout_overlay": {url, sha256}}` --
   a dual-recipient age file (node X25519 + operator ssh-ed25519,
   exactly those two stanzas) whose plaintext may set only
   `BREVO_API_KEY`, `SCALEWAY_ACCESS_KEY`, `SCALEWAY_SECRET_KEY` and
   unsets every `SMTP_PASS_*` in the rout env; any other key fails
   closed and `rout-admin` is never touched. The agent downloads it
   like bundle ciphertext, verifies sha256 + stanzas, then runs the
   installed bundle's `rout-secrets.py --check-overlay` (real decrypt
   of installed bundles + candidate, allowlist merge, full
   validation, writes nothing) before atomically installing it as
   `/etc/rout/secrets/rout-overlay.env.age` (0600); a refused overlay
   leaves installed state byte-identical. `rout-secrets.py` applies
   it on every activate/boot. Rollback is a generation with
   `secrets: {"rout_overlay": null}` (removes only the overlay; old
   provider keys stay active until live proof, so rout falls back to
   bundle values); the URL-removal generation after install is the
   usual `secrets: null` no-op, and a fresh full-bundle generation
   evicts any stale overlay. Two-step rule: the code generation
   (self-update, `secrets: null`) must land before the overlay
   generation, because the agent executing a generation is the
   previous bundle's agent and a pre-overlay agent refuses the
   `rout_overlay` shape.
5c. Rout-only overlay patch (Scaleway pair rotation): a generation
   may carry `secrets: {"rout_overlay_patch": {url, sha256}}` -- a
   dual-recipient age file whose plaintext may set only
   `SCALEWAY_ACCESS_KEY` + `SCALEWAY_SECRET_KEY` (empty `SMTP_PASS_*`
   allowed), stacked on top of the installed overlay at
   `/etc/rout/secrets/rout-overlay-patch.env.age` (0600). The overlay
   must already be installed, so its `BREVO_API_KEY` and SMTP unset
   survive a Scaleway-only rotation by construction; a patch alone,
   or carrying `BREVO_API_KEY`, fails closed and `rout-admin` is
   never touched. Pre-install gates, all before the candidate
   replaces the installed patch: sha256 + stanzas,
   `rout-secrets.py --check-overlay-patch` (stacked rout env
   validates), and the strict blind pair-test
   `rout-storage-check.py --pair-test-overlay-patch` (throwaway
   PUT/GET/DELETE in every production bucket with exactly the
   candidate pair, exit nonzero on any failure). A refused patch
   leaves installed overlay+patch byte-identical and the old pair
   live. Rollback is `secrets: {"rout_overlay_patch": null}`
   (overlay stays); overlay removal removes the patch too, and a
   fresh full overlay or full bundles evict it. Same two-step rule:
   the code generation lands before the patch generation.
5d. Rout-only audit overlay (#286 Ed25519 checkpoint signer): a
   generation may carry `secrets: {"rout_overlay_audit": {url,
   sha256}}` -- a dual-recipient age file whose plaintext may set
   exactly `ROUT_AUDIT_SIGNING_PRIVATE_KEY` (Ed25519 PKCS#8,
   base64/base64url), `ROUT_AUDIT_REQUIRE_ED25519=1` and
   `ROUT_AUDIT_UA_SALT` (>=32 chars), stacked last at
   `/etc/rout/secrets/rout-overlay-audit.env.age` (0600). It touches
   nothing else: the legacy `ROUT_AUDIT_SIGNING_SECRET` stays in the
   rout env as the retained HMAC verify key for pre-#286 checkpoints
   until a separate unset generation, and `rout-admin` is never
   touched. Pre-install gates: sha256 + stanzas, then
   `rout-secrets.py --check-overlay-audit` (real decrypt of installed
   bundles + overlay/patch when present + candidate, exact allowlist
   and value shapes, writes nothing); a refused audit overlay leaves
   installed state byte-identical and the previous signer live. The
   audit keys are disjoint from overlay/patch keys, so overlay or
   patch install/removal preserves the audit overlay -- silently
   dropping it would downgrade checkpoint signing to HMAC. Rollback
   is `secrets: {"rout_overlay_audit": null}` (only the audit overlay
   goes). A fresh full-bundle generation while an audit overlay is
   installed fails closed: remove the audit overlay in its own
   generation first, so new bundles can neither silently evict nor
   silently be overridden by the signer overlay. Same two-step rule:
   the code generation lands before the audit generation. The
   keypair is generated offline by the operator and the public key
   pinned out-of-band; only the dual-recipient ciphertext travels.
5e. Internal overlay (blind internal batch): a generation may carry
   `secrets: {"rout_overlay_internal": {url, sha256}}` -- a
   dual-recipient age file whose plaintext must set exactly
   `ALTCHA_HMAC_KEY`, `CARD_LIVENESS_SECRET`,
   `MASTODON_STATE_SECRET` and `CRON_SECRET` (each >=43 chars
   base64url, pairwise distinct, different from the installed
   values) and carry exactly `ADMIN_BOOTSTRAP_TOKEN`,
   `ALTCHA_HMAC_KEY_PREVIOUS` and `MASTODON_STATE_SECRET_PREVIOUS`
   empty (explicit unset, so no tainted dual-secret PREVIOUS
   survives), stacked after overlay/patch and before the audit
   overlay at `/etc/rout/secrets/rout-overlay-internal.env.age`
   (0600). Rout gets the 4 set + 3 unset; `rout-admin` is
   apply-if-present only (existing `ALTCHA_HMAC_KEY` replaced with
   the same new value, existing `ADMIN_BOOTSTRAP_TOKEN` removed,
   nothing ever added, and admin carrying `CARD_LIVENESS_SECRET`,
   `MASTODON_STATE_SECRET` or either PREVIOUS name fails closed).
   The cron env is derived from the rout `CRON_SECRET`, so app and
   timers flip atomically. Pre-install gates: sha256 + stanzas,
   then `rout-secrets.py --check-overlay-internal` (real decrypt of
   installed bundles + overlay/patch/audit when present +
   candidate, exact allowlist and value shapes, admin state
   marker, writes nothing); a refused internal overlay leaves
   installed state byte-identical and the old values live. The
   internal keys are disjoint from overlay/patch/audit keys, so
   their install/removal preserves the internal overlay --
   silently dropping it would restore the tainted bundle values
   and the bootstrap token. Rollback is
   `secrets: {"rout_overlay_internal": null}` (only the internal
   overlay goes; bundle values including bootstrap/PREVIOUS
   return, so re-rotation is required after). A fresh full-bundle
   generation while an internal overlay is installed fails closed:
   remove it in its own generation first. Same two-step rule: the
   code generation (slot in `rout-pull.py` + `rout-secrets.py`,
   `secrets: null`) lands before the install generation, because
   the previous bundle's agent refuses the `rout_overlay_internal`
   shape; slot-code and install are never the same generation.
6. Every pull phase emits a `ROUT_PULL vm_epoch= generation= phase=
   http_status=/exit_code=/error=` marker to BOTH journal and
   `/dev/console` (Nova console log), with URL query strings and
   signature/token values strictly redacted; env names/values are never
   logged. Desired-state fetch is cache-busted (`_rout_pull=<epoch>` +
   `Cache-Control: no-cache`). Bootstrap installs the `OnFailure=`
   `rout-alert@.service` unit and, before the first poll, logs
   `ROUT_DIAG` console markers: vm_epoch, chrony tracking/offset after a
   short NTP wait, timer active/next tick, and separate IPv4/IPv6 egress
   to raw.githubusercontent.com, github.com and s3.pub2.infomaniak.cloud.
   A VM still running the pre-fix agent caps presigns at 900s and has no
   console markers until its first successful apply self-updates
   `rout-pull.py`, so the first generation after the fix must still fit
   900s.
7. Status is minimal by design: `/var/lib/rout-pull/status.json` stays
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

## Foundation: hybrid manifest, epoch checkpoints, upload grants (inert)

`scripts/rout-manifest.py` + `ci/test-manifest.py` pin the schema and
refusal behaviour for the next trust step, without activating it:
rout-pull does not consult it, desired-state stays gen59
`secrets:null`, and no signature is verified yet (Python stdlib has
no Ed25519/ML-DSA verifier; a pinned library or the Rust core is the
activation gate, on its own GO).

- Schema-3 binary manifest (wave2 Task B; signed JSON schema 2
  removed): one canonical fixed-order frame (`ROUTMF03`, raw
  digests/keys/signatures, strictly ascending paths, exact EOF),
  BOTH signature legs mandatory — Ed25519 (32-byte key, 64-byte
  signature) and ML-DSA-65 (1952-byte key, 3309-byte signature,
  FIPS 204) with distinct kids over the frame body. Either leg
  alone, a JSON manifest, or one trailing byte refuses.
- Forward-secure epoch checkpoints: epoch advances by exactly 1,
  each checkpoint hash-chains to the previous manifest digest and
  pre-commits the next epoch's hybrid public-key hash, so a
  compromised epoch key cannot forge earlier or later epochs.
- Single-use write-only upload grants replace reusable presigned
  URLs for overlay slots: one slot, one object sha256, one size,
  PUT only, TTL <= 3600s, stored record holds only the token hash,
  second use / GET / DELETE / wrong object all refuse. The store
  must persist consumption atomically (CAS); the module is policy.

Rust split pull-chain design-start (`tools/rout-manifest-verify`,
same Draft PR, still inert): `rout-manifest-verify` performs the
real hybrid verification (Ed25519 `verify_strict` + torsion-free
key check AND ML-DSA-65 FIPS 204 via fips204, ACVP/Wycheproof
KAT subsets) and owns the anti-replay grant store. The pull core
is split (wave2 Task B) into `rout-fetch` — unprivileged,
network-only HTTPS staging (rustls/ring, webpki roots, host
allowlist, no redirects, exact content-length), never activates —
and `rout-activate` — networkless activation (<600 LOC bin +
activate module, `#![forbid(unsafe_code)]`, 0 rustls/ring/HTTP in
its graph, seccomp socket-deny installed before parsing,
fd-relative atomic activation with per-file digest, fsync,
`renameat(RENAME_NOREPLACE)`, `current` symlink flip, monotonic
binary state). Neither half trusts the other; activate
re-verifies the staged frame. Static musl PIE, reproducible
offline-vendor builds, and a Debian-vs-Alpine 0-byte-diff build
of `rout-activate` run in CI. Not wired into `rout-pull.py`, no
systemd/docker/secrets steps, no real signing keys or genesis
pin yet; wiring is its own GO.
