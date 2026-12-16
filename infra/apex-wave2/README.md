# Apex wave2 deep proof

Prepare-only proof slices on top of main `b7cf4788`. No merges, no
live infra, no spend. Each slice runs against a real binary/kernel
in CI or fails loudly; canaries prove the harnesses can fail.

## Slices

1. **Differential fuzz** (`fuzz/`) — 150k deterministic mutations per
   format (450k total) against two independently coded strict-profile
   parsers per format: CBOR deterministic attestation profile
   (RFC 8949, no tags/floats/indefinite), ASN.1 DER (X.690 strict),
   PDF structural profile (exact xref offsets, no active content).
   Accept/reject and canonical value must agree; a deliberately
   broken canary parser per format must be caught. Building this
   found and fixed 6 real parser divergences (crash instead of
   reject, spliced xref/trailer rescue, junk trailer fields,
   `obj\x1f` header, double `%%EOF`, truncated trailer).
2. **Envoy anti-abuse** (`envoy/` + `infra/edge/envoy.yaml`) — the
   production HCM had no HTTP/2 stream/frame bounds, no
   request/header timeouts or size caps. Both listeners now carry
   `max_concurrent_streams`, window/frame bounds,
   `request_timeout`, `max_request_headers_kb`,
   `headers_with_underscores_action: REJECT_REQUEST`,
   per-connection buffer cap. CI drives the digest-pinned Envoy
   with raw-socket Rapid Reset (600 HEADERS+RST_STREAM), Slowloris
   (150 partial-header connections), 200KB header flood and
   underscore headers, asserting upstream bounds, closure by
   timeout and liveness; config parity with production is asserted
   (only `request_timeout` scaled 10s→3s for CI observability).
3. **Soak** (same harness) — 3000 requests, 20 workers, latency
   p50/p95/p99/max, error count, Envoy RSS and fd count before/after
   (leak bound: fd delta ≤ 10).
4. **eBPF exfil block** (`ebpf/`) — cgroup/connect4+6 allowlist
   (loopback only) compiled with clang, loaded and attached inside
   a throwaway QEMU kernel (busybox initramfs, TCG), proving from
   inside the guarded cgroup that 127.0.0.1 connects and
   127.0.0.2 is refused in-kernel, with map counters. XDP ingress
   guard compiles and is section-checked.
5. **Supply ratchet** (`supply/` + `crates/rout-crypto-core/supply-chain/`)
   — `cargo vet check` with every third-party crate as an explicit
   unaudited exemption (debt register, not approval); a register of
   remaining US/non-EU pinned images, binaries, GitHub Actions and
   registries with jurisdiction + exit path; CI fails on any
   unregistered pin/action, non-SHA-pinned action, digest-less
   image, new crate in any of the 5 Cargo.lock files, or stale
   baseline entries.

## GAP (explicit, not proven here)

- Fuzz parsers are strict-profile reference implementations, not
  the production Rust parsers; wiring the same corpus into
  cargo-fuzz targets for `pades_cms`/COSE is the follow-up. This
  proves the profile and catches divergence classes, not production
  code paths.
- Envoy attack proof is loopback h2c/HTTP1 against the test config;
  TLS termination, XDP in front of Envoy, and dc4-a virtio behaviour
  are staging proof. Rapid Reset bound asserted is upstream/liveness,
  not a CPU-cost measurement.
- eBPF guard is proven in QEMU on the runner kernel; per-service
  cgroup wiring, LSM load and XDP attach on a real interface
  (native vs generic on virtio-net) remain the staging gate.
- cargo-vet exemptions are unaudited debt: zero human audits are
  recorded yet. Shrinking them needs audit criteria + reviewer time
  (own decision), starting with crypto crates.
- US-dependency register covers pinned infra/actions/registries;
  npm direct dependencies (~110) are not yet jurisdiction-classified
  per package.
