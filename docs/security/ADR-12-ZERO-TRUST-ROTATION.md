# ADR-12 — Zero-trust secret rotation

Status: **Proposed, design-only.** Harness in PR #315 (Draft, not
wired). Taint debt in `TAINT-LEDGER.md`. Nothing here authorises a
merge, generation or revocation; each step keeps its own akkoord/GO.

## Context: what gen40–gen49 actually taught

1. **Install without proof breaks live silently.** The gen41 overlay
   installed a mismatched Scaleway pair; storage failed from gen41
   until gen44–gen46 diagnosis and the gen48 corrected patch. The
   fix that worked was a *pre-install* blind pair-test (Put/Get/
   Delete + get-missing on every bucket) gating the install.
2. **Stacking preserves, and also buries.** The gen48 patch preserved
   the Brevo key and SMTP unset by construction — and left the
   orphan pair underneath (ledger T-02). Preservation mechanisms
   need an explicit fold-in step or they become archaeology.
3. **Plaintext exemptions are debt.** Bridging keys through agent
   context (T-01/T-02) were scoped and necessary; they are still
   tainted and must rotate out. The corrected pair (T-03) proves
   the blind route works: dual-recipient age, no values in context,
   proof before install.
4. **Counters lie when shared.** Release generations, custody
   exports and diag generations consumed one numbering space
   (gen36→49), making "which generation proved what" hard to read.

## Decision

Rotation is a transaction with a shadow slot, a canary gate and a
rollback window — never an in-place overwrite, never a blind swap.

### 1. Shadow slot (`_NEXT` / `_PREV`)
- Stage the candidate as `<NAME>_NEXT` beside the active `<NAME>`;
  promote moves active to `<NAME>_PREV` and candidate to active;
  verify drops `_PREV`; rollback inside the window restores `_PREV`
  (or drops `_NEXT` pre-promote) with no custody bundle and no
  provider console.
- State is derived from slot presence; both slots present is
  ambiguous and refused. Harness: `rout-rotation.py` (PR #315).
- A slot is per-credential, not per-bundle: pair credentials
  (access+secret) rotate as one slot group or not at all — the
  gen41 failure was a pair mismatch, and half-rotated pairs are
  the same bug wearing a procedure.

### 2. Canary gate before promote
- Promote requires a fresh (≤15 min) provider canary against the
  *candidate* value on a throwaway resource: storage pair-test,
  transactional send to a controlled mailbox + redeem, DB login
  with the new role, etc. The canary is a real call by the caller;
  the harness gates on its recorded verdict `{slot, result, probe,
  checked_at}` and refuses missing/failing/stale/wrong-slot.
- No canary, no promote, file byte-identical. This is the gen48
  pattern made mechanical instead of remembered.
- Verify after promote repeats the proof against the *active*
  value in the real flow before `_PREV` is dropped and before any
  revocation.

### 3. Zero plaintext in agent context — no new exemptions
- Definitive keys are created outside agent context and travel
  only as dual-recipient age ciphertext (host + operator custody).
  Names, counts, hashes of ciphertext, probe verdicts: yes.
  Values: never, including "just to check the format".
- Any future exemption is a taint-ledger entry written *before*
  the value moves, with scope and rotation-out named.

### 4. Strict parsing, atomic install
- CR, duplicate keys, export prefixes, surrounding whitespace and
  malformed quoting are hard fails. No shell-sensitive parsing of
  critical keys. Writes are atomic (tempfile+fsync+rename, 0600);
  inputs must be regular non-symlink files no wider than 0600.
- Bounded reads everywhere a checker touches env/log data
  (gen39 OOM lesson: a 64M-cgroup checker reading an unbounded
  file is a self-inflicted outage).

### 5. Environ drift is part of rotation proof
- After promote/verify, `/proc/<pid>/environ` must equal the
  installed runtime env (names + equality, names-only output):
  `rout-environ-drift.py` (PR #315). A file/process mismatch means
  the rotation proof describes a process that is not running.
- As a timer (own GO/generation) it also catches stale-container
  and hand-edited-runtime drift between rotations. The ignore list
  for container-injected names can never hide a changed secret.

### 6. Revoke last, on proof, with custody
- Old credential revocation only after: verify green, environ
  drift OK, custody bundle refreshed dual-recipient, operator
  decrypt proof where the gate applies, and a negative test that
  the old value is refused. Revocation is its own GO.
- Provider key inventories are reconciled against the secrets
  ledger periodically; an unknown provider key is an alert and a
  taint-ledger entry, not a curiosity.

### 7. Separate counters
- Release generations, backup/export artefacts and diag runs get
  separate numbering/naming so a proof can name exactly what it
  proved. A diag generation is never a silent release.

### 8. Expiry is a system, not a calendar
- Every credential carries rotate-by + last-used alerting in the
  secrets ledger (capsule manifest). A key expiring unused
  (provider auto-disable) or expiring in use are both defects
  the ledger must surface before the date, not after.

## Red-team

- **Canary passes, live fails** (scope/bucket/plane mismatch):
  canary must exercise the same operations, buckets and sender
  identity as live; verify repeats in the real flow. A canary on
  a different resource proves a different thing.
- **Rollback resurrects taint** (T-02 orphan under patch):
  rollback plans check the taint ledger; fold-in of stacked
  patches is a scheduled step, not an eventual hope.
- **Slot leakage**: `_NEXT`/`_PREV` values in the runtime env are
  visible to the app process. Slots live in the install path,
  and the promoted runtime env must not carry `_PREV` longer than
  the verify window; environ-drift names make a lingering slot
  visible. Long windows need a named reason.
- **Harness as theatre**: a harness that accepts a self-written
  "pass" without a real probe is worse than none. The probe name
  and freshness are recorded precisely so review can ask "what
  did this probe actually call?" — CI proves the gate, the
  operator proves the probe.
- **Pair half-rotation**: slot groups for pairs (§1); a canary
  that tests only one half is refused in review.

## Consequences / sequencing

1. PR #315 harness lands (own generation) unwired; first real use
   is the T-02 fold-in re-issue or the relay credential install,
   whichever comes first, each with its own GO.
2. Environ-drift timer wiring is a separate generation with
   external alerting as its gate (a drift alarm nobody receives
   is theatre).
3. Taint ledger entries close in order T-02/T-05 (fold-in),
   T-01/T-04 (relay), T-06 (fase-5/teardown), T-07 (PR #313 +
   key), T-08 (hardware custody), T-09 (names-only inventory).
