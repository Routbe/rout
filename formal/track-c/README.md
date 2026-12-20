# Track C — formal models (TLA+ / ProVerif)

Design models for five mechanisms that are **not live yet**: ADR-13
slot-drain (draft PR #241), prio-1 hard TOTP lockout, the
transactional audit outbox, standard-client "Login with ROUT", and
YubiKey-signed admin mutations (north-star eis 4). The models pin the
transitions/properties the implementations must follow; a change to
any of those designs updates the model first and keeps both runners
green. Nothing here exercises production code, and a green run proves
properties of the *models*, not of any implementation.

CI: `.github/workflows/formal-track-c.yml` on every pull request and
push to `main`. Toolchain pinning: tla2tools v1.7.4 / TLC 2.19 by
SHA-256 (same pin as `tla-recovery-v4.yml`); ProVerif 2.05 exact
version via opam (source hash verified by opam) inside the
digest-pinned `ocaml/opam:debian-13-ocaml-5.4` container — no Linux
ProVerif binary is published, the runner image's apt has no OCaml
candidate, and the manual tarball build hard-fails without the GTK
interactive simulator's lablgtk2.

Discipline, same as `formal/recovery-v4` and `formal/auth`: main
models must hold, every mutant (exactly one protection switched off)
must break on its named property, and every `W_*` witness / `==> false`
reachability query must be reached, so a green run is not vacuous.

| Model | Runner | Main | Mutants | Witnesses |
|---|---|---|---|---|
| `formal/slot-drain/SlotDrain.tla` | `formal/track-c/run-tlc.sh` | + `_live` liveness | 5 | 5 |
| `formal/totp-lockout/TotpLockout.tla` | idem | incl. `LockoutEnds` | 4 | 4 |
| `formal/audit-outbox/AuditOutbox.tla` | idem | incl. `EventuallySettled` | 5 | 5 |
| `formal/proverif/login_with_rout.pv` | `formal/proverif/run-proverif.sh` | 6 queries + witness | 4 | 1 |
| `formal/proverif/yubikey_admin_mutation.pv` | idem | 4 queries + witness | 4 | 1 |

## What each model pins

**SlotDrain** (ADR-13): readiness is sustained probes, never one lucky
sample; the switch is one atomic edge render; the previous slot is
never stopped inside the observation window, and only after drain or
deadline afterwards; fallback is a config flip to the still-running
previous slot — and if that slot is itself not sustained-ready the
edge publishes MAINTENANCE instead of declaring a dead slot ONLINE;
one switch at a time; fail-closed disk/RAM/schema gate; no OTP mail
outside ONLINE and no expiry extension; ONLINE never points at an
unready slot. Two slots on one node: this is deploy-time drain safety,
**not HA** — kernel/Docker/Caddy/disk/DB shared fate is outside the
model, as are Caddy reload semantics, TCP connection behaviour and
real probe contents (schema level, enclave, mail transport).

**TotpLockout** (prio-1): the counter is per account+factor in the
database, never per challenge — a fresh first factor replacing the
challenge must not reset it; check-and-increment is one atomic step
before the verifier, so parallel guesses cannot exceed `MaxFails`
verifier reaches per window; at the bound the challenge dies and an
exponential, capped cooldown blocks only the second-factor verify;
passkey sign-in is never blocked by the cooldown and clears it
(lockout must not become a victim DoS). No IP exists anywhere in the
model, by zero-IP design. Outside the model: response shape/timing
indistinguishability, TOTP window (±1 step) guess probability, and
the gateway/DB implementation of atomicity.

**AuditOutbox**: a security-critical action and its outbox row commit
in one transaction (enqueue failure rolls the action back);
telemetry-class events may drop, visibly; the relay claims with
SKIP LOCKED, writes the hash chain, and only then acks; delivery is
at-least-once with dedupe on the outbox id, so crash-between-write-
and-ack is safe; dead-letter after `MaxAttempts` is loud (alert),
never silent; a checkpoint signs only over a drained outbox.
Liveness: every committed critical event reaches the chain or a loud
dead-letter. Outside the model: hash-chain cryptography itself,
checkpoint signing/anchoring, relay scheduling, payload contents.

**login_with_rout** (ProVerif, Dolev-Yao): the standard-client class
the FAPI 2.0 Tamarin model deliberately does not cover — a public
client where PKCE S256 is load-bearing (a confidential client's
secret only adds a check; the secret is not modelled). Accepted
sessions trace to consent for the same user+nonce; a token for the
honest user is issued only to the holder of the session's PKCE
verifier; codes are single-use and issued only for the registered
redirect URI; the AS signing key stays secret. Channel abstraction,
named in the file: authorize initiation is browser→AS over TLS
(private channel, so state/nonce/challenge are not attacker-readable)
and the callback reaches only the registered redirect; the attacker
starts its own flows, consents with its own account, phishes consent
for attacker-shaped requests, and injects on the public channel.
Outside the model: TLS itself, consent UX, PAR/JAR/DPoP (FAPI model),
refresh rotation, and any claim about the current provider code.

**yubikey_admin_mutation** (ProVerif, Dolev-Yao): cookie alone never
authorises; the platform challenge binds actor+target+action+
target-state version+single-use nonce; the key signs payload+origin+
UV flag only after user verification; executed mutations trace
injectively to an issued challenge, a UV event, and a signature on
the admin origin over exactly the executed payload. Named limit in
the file: no trusted display, so this proves signed payload ==
executed payload, not that the human saw that payload. WebAuthn
assertion vs PIV signature is an open choice abstracted as
`sign(payload, key)`; key loss/recovery, the ≥2-keys rule and the
stale-version race between challenge issue and execution are
operational/TLA territory, not proved here. FROST M-of-N is
deliberately absent (one operator).

## Findings while modelling (kept as regressions)

TLC found three design holes in first drafts, each now pinned by an
invariant/mutant pair rather than papered over: (1) the active slot
failing *during preparation* left the edge ONLINE pointing at a dead
slot — MAINTENANCE must publish in the same step whenever the active
slot fails outside the observation window; (2) fallback to a previous
slot that had itself failed during preparation would declare it
ONLINE without sustained readiness — fallback requires sustained
probes, otherwise MAINTENANCE + probe recovery; (3) requests during
DRAINING could route to a failed active slot before fallback — the
edge routes only to a declared-ready slot and otherwise serves the
degradation contract itself. In TotpLockout, TLC found the cooldown
expiry boundary could strand a stale counter; expiry is its own
transition, not a side effect of the clock tick.

## Honest model limits (all five)

- Bounded state spaces / symbolic attacker: TLC checks the stated
  bounds (slots, probes, ticks, events, attempts), ProVerif the
  Dolev-Yao abstraction. Neither proves the implementation, the
  cryptography, timing side channels, or availability under load.
- Ghost variables (`reaches`, `trafficToUnready`, …) are specification
  counters, not implementation state; they exist so mutants cannot
  reset the very quantity an invariant bounds.
- A mutant breaking proves the property guards that protection in
  the model. It does not prove the implementation has the protection.
- These models must be re-checked against the real implementations
  (slot agent, lockout migration/gateway, outbox relay, provider,
  admin mutation path) when those land; until then they are design
  contracts, not evidence about production.
