# Kernel sandbox: dm-verity, eBPF LSM, Landlock, seccomp, Wasmtime

The host layer for Phase 5 nodes (edge, data, witness, admin) and for
untrusted parser input. **Apply-ready, not applied.** Nothing here
touches live DNS, Vercel, Neon or Infomaniak; every profile must be
proven on staging with the real service before a production node
sees it. A missing syscall or path fails closed with EPERM on
staging, where it is added only with a recorded reason.

## Layers, outside in

1. **Immutable root.** dm-verity read-only rootfs
   (`../dm-verity/`): SHA-256 hash tree, `panic-on-corruption`
   required by `verify-verity.sh`, root hash in the signed release
   manifest, writable state only on the `fstab.example` mounts.
   Updates are image replacements, never in-place mutation.
2. **Kernel command line.** `lsm=lockdown,landlock,yama,apparmor,bpf`,
   `lockdown=confidentiality`, `module.sig_enforce=1`
   (`../dm-verity/kernel-cmdline.example`). Without `bpf` in the LSM
   list the eBPF loader refuses and services must not start.
3. **eBPF LSM** (`ebpf/rout_lsm.bpf.c`). Per-service cgroup deny
   flags from `policy.json`: mount, kernel module load, `bpf()`,
   ptrace for every service; socket connect/bind additionally for
   the parser sandbox (and connect for valkey). The loader
   (`ebpf/load-rout-lsm.sh`) checks `CONFIG_BPF_LSM` and the active
   LSM list, attaches every program, and fails if any service
   cgroup from the policy cannot be mapped — an unmapped service
   must never start. Ordering: systemd creates the cgroups, the
   loader populates the map, then services start (loader unit
   `Before=` the service units, services `Requires=` it).
4. **Landlock** (`landlock/landlock-exec.c`). systemd has no
   Landlock directive, so each `ExecStart` is prefixed with the
   launcher and the service's read/write/execute paths and TCP
   connect/bind ports from `policy.json`. ABI < 3 refuses; TCP
   rules on ABI < 4 refuse; a missing path refuses. Nothing starts
   unconfined as a fallback.
5. **systemd seccomp + socket + FS** (`systemd/*.50-kernel-sandbox.conf`).
   Explicit syscall allowlists per service with the dangerous sets
   subtracted, `RestrictAddressFamilies`, `IPAddressDeny=any` plus
   internal allowlist CIDRs where the service has no business on
   the internet, `ProtectSystem=strict`, empty capability set,
   `MemoryDenyWriteExecute` except where a JIT (Cranelift,
   Chromium) makes that impossible — recorded inline per unit.
   The omni-worker keeps `worker/seccomp.json` as its container
   profile; this is the host layer under it, and Chromium keeps
   its own sandbox (never `--no-sandbox`).
6. **Wasmtime parser isolation** (`tools/parser-sandbox/`).
   Untrusted CBOR WebAuthn attestation, SVG and PAdES PDF bytes are
   parsed by an import-free wasm guest in a fresh Wasmtime instance
   per input: no WASI (no filesystem, no network, no clock), hard
   fuel budget, epoch wall-clock deadline, 32 MiB memory ceiling,
   input caps per kind. Every trap is a rejection. The guest is a
   structural gate in front of the existing semantic parsers
   (SimpleWebAuthn, resvg, pdf.js) and signature verification; it
   removes the parser-exploit and resource-exhaustion surface, it
   does not replace attestation or CMS verification. The host runs
   under `rout-parser-sandbox@.service`: `PrivateNetwork`,
   `IPAddressDeny=any`, Landlock to its own directory only, no
   secrets mount.

## Single source of truth

`policy.json` holds, per service: user, address families, IP
allow/deny, Landlock paths and TCP ports, secret boundary and eBPF
flags. `infra/scripts/policy-check.py` cross-checks the systemd
drop-ins against it and fails on drift, on a missing hardening
directive, or on a parser profile that can reach the network or
the secrets tmpfs.

## Staging proof still owed (honest gaps)

- Boot the dm-verity image, corrupt one root block in a throwaway
  copy, confirm panic instead of serving. Without measured boot
  (TPM quote) the root hash is only as trustworthy as the image
  build and boot path; that remains a known boundary.
- Load the eBPF LSM on a node with the production kernel command
  line and prove each deny fires (connect from the parser cgroup,
  mount from the app cgroup, ptrace across services). CI compiles
  the object, verifies its sections, and loads/attaches every
  hook in a QEMU microVM booted with `lsm=...,bpf`
  (`ebpf/verify-bpf-qemu.sh`), including the root-ptrace/proc
  denial for protected targets; loading on a production node
  with the production kernel command line stays the staging gate.
- Run each service under its Landlock + seccomp profile and record
  every syscall/path addition with a reason.
- Wire the app at cutover so attestation, SVG upload and PAdES
  verification actually call the parser sandbox before the
  in-process parsers; on Vercel today they cannot, which is one
  more reason the cutover matters.
- Confirm Landlock ABI and `CONFIG_BPF_LSM` on the Infomaniak
  Debian 12 image; if the stock kernel lacks either, the image
  pipeline builds the kernel config in, it does not weaken this.
- Create the mirrored registry, mirror every linux/amd64 digest in
  `../../supply-chain/pins.json` into it, sign each digest and attach
  its CycloneDX SBOM attestation; until
  `supply-chain-check.py --require-mirror` passes, no node pulls an
  image and no apply happens. The pre-apply gate
  (`../../scripts/pre-apply-gate.sh`) is likewise mandatory and
  fail-closed before any `tofu apply`.

## Exit F: XDP flood filter and protected targets

`ebpf/rout_xdp.bpf.c` is the edge flood valve: per-source and
global SYN rate limits, invalid-flag and fragment drops, UDP/443
dropped until QUIC is proven on both families, then structurally
valid QUIC only (Initial at least 1200 bytes, known version,
strict Initial rate). The loader requires native XDP; generic mode
needs an explicit staging allowance. Rates come from `policy.json`
(`xdp` section), never from ad-hoc environment.

Services marked `protected` in `policy.json` (`openbao`,
`rout-app`, `rout-admin`) are LSM targets: no other thread group,
root and CAP_SYS_PTRACE included, may ptrace them or read
`/proc/<pid>/mem|maps|smaps|environ`. The cgroup-based
`ptrace_access_check` hook is primary; `file_open` on procfs
sensitive files of registered tgids is the second wall. Debugging
a protected service from a root shell is deliberately impossible
while the LSM is loaded; use logs/metrics/health, or a reviewed
unload in a maintenance window with the service stopped and sealed.
Staging must prove the root refusal, same-thread-group access, and
that unprotected services stay traceable by their owner.
