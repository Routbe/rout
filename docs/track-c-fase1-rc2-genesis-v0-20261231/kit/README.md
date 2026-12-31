# Genesis v0 USB-kit (rc2)

Deterministic kit payload. `build-kit.sh` packs this directory
into a byte-reproducible tar (sorted names, owner 0, mtime 0).
CI builds it in two independent containers and requires a
0-byte difference (`cmp` clean). Contents are rehearsal-only:
fake seeds, `cross-domain-genesis-v0`, no hardware claim.
