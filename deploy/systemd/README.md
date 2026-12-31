# systemd units (draft)

Draft units for the Track B kernel zero-disk design. Nothing
here is installed by the change that adds them; production
stays frozen (gen59) and installation is a separate GO.

- `rout-mail-engine.socket` — socket activation on :25 so
  the daemon needs no `CAP_NET_BIND_SERVICE`; listen socket
  arrives as fd 3, the one inherited fd the in-process
  sandbox keep-list preserves.
- `rout-mail-engine.service` — DynamicUser, empty capability
  bounding set except ambient `CAP_IPC_LOCK` (mlockall under
  `ROUT_REQUIRE_MLOCKALL=1`), `ProtectSystem=strict` with no
  writable path, no state/cache/log directory, `MemorySwapMax=0`,
  `LimitCORE=0`, AF_INET/6 only, `IPAddressDeny=any` until
  upstream MX addresses are reviewed in.
- `rout-edge-activate.service` — oneshot, no capabilities,
  `PrivateNetwork=yes`, `RestrictAddressFamilies=none`,
  read-only staging view.

Layering note: systemd's `SystemCallFilter=@system-service`
contains neither `landlock_*` nor `seccomp`, so both units
add them explicitly or the outer filter would block the
in-process sandbox from installing itself. `@resources`
(setrlimit) and `@privileged`/`@memlock` (mlockall) stay
allowed for the same reason; `systemd-analyze security`
flags them and the exposure score accepts that trade
(mail 1.2 OK, activate 0.4 SAFE at time of writing, systemd
255). execve is allowed at the systemd layer because the
filter is installed before the daemon is exec'd; the
in-process seccomp filter denies every later execve.
