# Track 2B — ctgrind / seccomp / geiger / digest / SLSA / C2PA

ROUT / Delplanche. Isolated Draft proof track off `main`
(e4f4c75). Production gen59 frozen: 0 merges, 0 deploys, 0 live
changes, nothing wired into rout.be. TEST keys only.
Signing label everywhere: **v0-software, hardware_claim=false**.

| Job | Proof | Honest scope |
|---|---|---|
| ctgrind | Real Valgrind memcheck undefined-tracking (ctgrind method; no packaged ctgrind binary), leaky canary must flag, per-crate table in `ct/expected.tsv`, zeroize ASM on fat-LTO binary | Feldman = ristretto verify shape (kernel crate is Draft #371, not on main); ML-DSA-65 fips204 is flagged-ratchet, NOT claimed clean |
| seccomp | Allowlist artefact `seccomp/seccomp.json` + C harness: io_uring/ptrace/bpf/userfaultfd/mount/unshare/clone(CLONE_NEWUSER)/execve/openat/socket denied (EPERM; clone NEWUSER arg-rule KILL_PROCESS), allowed write proven, tampered policy rejected | x86_64 only |
| geiger-exports | cargo-geiger 0.14.0 on the 6 clean-room exports generated from pinned PR #388 head dc338aa, planted-unsafe fixture must count >0 | Rust surface of exports = 0-dep validator crate each; exports are mostly TS |
| repro-slsa | Digest-pinned rust container, double-build cross TZ/locale/user/path/umask, cmp 0-byte + diffoscope, in-toto/SLSA v1 provenance generate+verify+tamper-negative, GitHub attest-build-provenance | Provenance predicate unsigned v0-software; attestation is GitHub-hosted |
| c2pa | Pinned c2patool 0.29.1 (sha256-checked), manifest labelled v0-software/hardware_claim=false, verify + tamper negative | Bundled TEST cert untrusted by design; signature validated, trust chain not claimed |
