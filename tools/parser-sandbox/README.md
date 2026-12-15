# parser-sandbox

Ephemeral Wasmtime isolation for untrusted parser input: CBOR
WebAuthn attestation objects, SVG uploads and PAdES-signed PDFs.

```sh
parser-sandbox <cbor-attestation|svg|pades-pdf> < input
# {"kind":"svg","verdict":"accept","bytes":123}   exit 0
# {"kind":"svg","verdict":"reject","code":-3}     exit 2
# {"kind":"svg","verdict":"fault"}                exit 3
```

## Boundary

- The guest (`guest/`, zero dependencies) is compiled to
  `wasm32-unknown-unknown`, committed as `guest/rout-parsers.wasm`,
  rebuilt and byte-compared in CI (`guest/build.sh --check`), and
  hash-pinned in the host. It imports nothing: no WASI, so no
  filesystem, network, clock or host function exists to abuse.
- One input = one fresh Wasmtime `Store` + `Instance`, dropped
  afterwards. Hard limits per kind: input cap (64 KiB CBOR,
  1 MiB SVG, 8 MiB PDF), fuel budget, epoch wall-clock deadline,
  32 MiB guest memory ceiling, one instance/memory/table.
- Any import in a module refuses it before instantiation; every
  trap, fuel exhaustion, deadline or memory-limit hit is a
  rejection. `tests/escape.rs` proves this with hostile guests:
  WASI import, host import, infinite loop, memory bomb,
  out-of-bounds store, `unreachable`, garbage module bytes.
- The host process itself opens no files and no sockets and runs
  under `infra/host/kernel-sandbox/systemd/rout-parser-sandbox@.service`
  (PrivateNetwork, Landlock to its own directory, seccomp,
  no secrets mount). Ship it as a static musl binary so Landlock
  needs no loader paths.

## Scope, honestly

The guest is a bounded structural gate: canonical CBOR with the
exact attestationObject shape, SVG without DOCTYPE/entities/script/
event handlers/external references, PAdES PDF with a parseable
ByteRange and no JavaScript/OpenAction/embedded files/XFA, all with
depth, item, element and object budgets. It runs *before* the
existing semantic parsers and signature verification
(SimpleWebAuthn attestation verification, resvg rendering, PAdES
CMS verification), which stay authoritative. What it removes is
the parser-exploit and resource-exhaustion surface in front of
them. Wiring the app to call this at cutover is tracked in
`infra/host/kernel-sandbox/README.md`; on Vercel it cannot run,
which is part of why the self-host move matters.
