-------------------------- MODULE TotpLockout --------------------------
(***************************************************************************)
(* Prio-1 hard TOTP/backup-code lockout (design model; implementation    *)
(* is the separate prio-1 draft, not merged, not live). Today            *)
(* allowedAttempts covers SMS OTP only and no per-account counter        *)
(* exists for TOTP/backup codes, while zero-IP rules forbid keying a     *)
(* limiter on an address. The load-bearing design points modelled:       *)
(*                                                                         *)
(*  - the counter is per ACCOUNT+factor in the database, never per       *)
(*    challenge: re-issuing a challenge (fresh first factor) must not    *)
(*    reset it, or the 600 s window is re-issuable forever;              *)
(*  - check-and-increment is ONE atomic step before the verifier runs,   *)
(*    so parallel guesses cannot exceed MaxFails verifier reaches;       *)
(*  - at MaxFails the challenge is invalidated and an exponential        *)
(*    cooldown (capped) blocks only the second-factor verify;            *)
(*  - passkey sign-in is a complete first factor and is never blocked    *)
(*    by the cooldown (lockout must not become a victim DoS), and a      *)
(*    passkey success clears the cooldown;                               *)
(*  - success resets the counter; cooldown expiry resets it too, so      *)
(*    the bound is per window, and the window is bounded.                *)
(*                                                                         *)
(* One account is modelled: accounts are independent rows, a second      *)
(* account only multiplies states. No IP exists anywhere in the model,   *)
(* by design. Each protection has a mutant switch; W_* witnesses must    *)
(* be reached.                                                           *)
(***************************************************************************)
EXTENDS Integers

CONSTANTS
  MaxFails,          \* failed verifies per window before lockout (design: 5)
  MaxNow,            \* time bound for TLC
  BaseCooldown,      \* first cooldown in ticks (design: 60 s)
  MaxCooldown,       \* cooldown cap in ticks (design: 1 h)
  ReissueResets,     \* mutant: fresh challenge resets counter (VerifierBound)
  NoCooldown,        \* mutant: cooldown recorded but not enforced (LockedBlocksVerifier)
  NonAtomic,         \* mutant: check-then-increment race (VerifierBound)
  LockBlocksPasskey  \* mutant: cooldown blocks passkey too (PasskeyNeverBlocked)

VARIABLES
  now,             \* discrete clock, 0..MaxNow
  fails,           \* account+factor failure counter in this window
  reaches,         \* GHOST verifier reaches since success/cooldown-expiry;
                   \* never reset by challenge re-issue (the bound checked)
  cooldownUntil,   \* tick the cooldown ends, -1 = not cooling down
  lockouts,        \* completed lockouts, drives exponential backoff
  challenge,       \* a live 2FA challenge exists
  pending,         \* guesses that passed the check, not yet counted (race)
  \* Ghost history / witnesses.
  verifierWhileLocked,
  passkeyBlocked,
  lockedOnce,
  passkeyDuringLockout,
  reissuedDuringLockout,
  guessedAfterCooldown

vars == <<now, fails, reaches, cooldownUntil, lockouts, challenge,
          pending, verifierWhileLocked, passkeyBlocked, lockedOnce,
          passkeyDuringLockout, reissuedDuringLockout,
          guessedAfterCooldown>>

Locked == cooldownUntil >= 0 /\ now < cooldownUntil
CooldownFor(n) ==
  LET raw == BaseCooldown * (2 ^ n)
  IN IF raw > MaxCooldown THEN MaxCooldown ELSE raw
Cap(t) == IF t > MaxNow THEN MaxNow ELSE t

Init ==
  /\ now = 0 /\ fails = 0 /\ reaches = 0 /\ cooldownUntil = -1
  /\ lockouts = 0 /\ challenge = FALSE /\ pending = 0
  /\ verifierWhileLocked = FALSE /\ passkeyBlocked = FALSE
  /\ lockedOnce = FALSE /\ passkeyDuringLockout = FALSE
  /\ reissuedDuringLockout = FALSE /\ guessedAfterCooldown = FALSE

\* First factor succeeded (magic link): a challenge is issued. This
\* never touches the account counter -- that is the whole point.
IssueChallenge ==
  \* A fresh first factor replaces any live challenge.
  /\ challenge' = TRUE
  /\ fails' = IF ReissueResets THEN 0 ELSE fails
  /\ reaches' = reaches
  /\ reissuedDuringLockout' = (reissuedDuringLockout \/ Locked)
  /\ UNCHANGED <<now, cooldownUntil, lockouts, pending,
                 verifierWhileLocked, passkeyBlocked, lockedOnce,
                 passkeyDuringLockout, guessedAfterCooldown>>

\* One atomic wrong guess: lockout check, counter increment and the
\* verifier reach are a single database step. At MaxFails the
\* challenge dies and the cooldown starts in the same step.
GuessWrong ==
  /\ ~NonAtomic
  /\ challenge /\ (cooldownUntil = -1 \/ NoCooldown)
  /\ fails' = IF fails < MaxFails + 2 THEN fails + 1 ELSE fails
  /\ reaches' = IF reaches < MaxFails + 2 THEN reaches + 1 ELSE reaches
  /\ verifierWhileLocked' = (verifierWhileLocked \/ Locked)
  /\ guessedAfterCooldown' = (guessedAfterCooldown \/ lockouts > 0)
  /\ IF fails' >= MaxFails
     THEN /\ challenge' = FALSE
          /\ cooldownUntil' = Cap(now + CooldownFor(lockouts))
          /\ lockouts' = IF lockouts < 4 THEN lockouts + 1 ELSE lockouts
          /\ lockedOnce' = TRUE
     ELSE /\ challenge' = challenge
          /\ cooldownUntil' = cooldownUntil
          /\ lockouts' = lockouts
          /\ lockedOnce' = lockedOnce
  /\ UNCHANGED <<now, pending, passkeyBlocked,
                 passkeyDuringLockout, reissuedDuringLockout>>

\* A guess while locked is refused before the verifier: no reach, no
\* counter change, indistinguishable refusal (shape/timing shaping is
\* an implementation duty outside this model).
GuessWhileLocked ==
  /\ challenge /\ Locked
  /\ verifierWhileLocked' = verifierWhileLocked
  /\ UNCHANGED <<now, fails, reaches, cooldownUntil, lockouts,
                 challenge, pending, passkeyBlocked, lockedOnce,
                 passkeyDuringLockout, reissuedDuringLockout,
                 guessedAfterCooldown>>

\* Mutant-only split: check now, count later. Two pending guesses both
\* pass a check that only one of them should have passed.
BeginGuess ==
  /\ NonAtomic
  /\ challenge /\ ~Locked /\ pending < 2
  /\ pending' = pending + 1
  /\ UNCHANGED <<now, fails, reaches, cooldownUntil, lockouts,
                 challenge, verifierWhileLocked, passkeyBlocked,
                 lockedOnce, passkeyDuringLockout,
                 reissuedDuringLockout, guessedAfterCooldown>>

CommitGuess ==
  /\ NonAtomic
  /\ pending > 0
  /\ pending' = pending - 1
  /\ fails' = IF fails < MaxFails + 2 THEN fails + 1 ELSE fails
  /\ reaches' = IF reaches < MaxFails + 2 THEN reaches + 1 ELSE reaches
  /\ verifierWhileLocked' = (verifierWhileLocked \/ Locked)
  /\ IF fails' >= MaxFails /\ challenge
     THEN /\ challenge' = FALSE
          /\ cooldownUntil' = Cap(now + CooldownFor(lockouts))
          /\ lockouts' = IF lockouts < 4 THEN lockouts + 1 ELSE lockouts
          /\ lockedOnce' = TRUE
     ELSE /\ challenge' = challenge
          /\ cooldownUntil' = cooldownUntil
          /\ lockouts' = lockouts
          /\ lockedOnce' = lockedOnce
  /\ UNCHANGED <<now, passkeyBlocked, passkeyDuringLockout,
                 reissuedDuringLockout, guessedAfterCooldown>>

\* Correct code: only reachable unlocked, resets counter and backoff.
GuessCorrect ==
  /\ challenge /\ cooldownUntil = -1 /\ pending = 0
  /\ challenge' = FALSE /\ fails' = 0 /\ reaches' = 0
  /\ cooldownUntil' = -1 /\ lockouts' = 0
  /\ UNCHANGED <<now, pending, verifierWhileLocked, passkeyBlocked,
                 lockedOnce, passkeyDuringLockout,
                 reissuedDuringLockout, guessedAfterCooldown>>

\* Passkey sign-in never waits for the second-factor cooldown, and a
\* passkey success clears it (the victim keeps a way in).
PasskeyLogin ==
  /\ passkeyBlocked' = (passkeyBlocked \/ (LockBlocksPasskey /\ Locked))
  /\ passkeyDuringLockout' = (passkeyDuringLockout \/ Locked)
  /\ IF LockBlocksPasskey /\ Locked
     THEN UNCHANGED <<fails, reaches, cooldownUntil, lockouts, challenge>>
     ELSE /\ fails' = 0 /\ reaches' = 0 /\ cooldownUntil' = -1
          /\ lockouts' = 0 /\ challenge' = FALSE
  /\ UNCHANGED <<now, pending, verifierWhileLocked, lockedOnce,
                 reissuedDuringLockout, guessedAfterCooldown>>

\* Cooldown expiry opens a fresh window. Separate from Tick so the
\* boundary at MaxNow cannot strand a stale counter (TLC found that).
ExpireCooldown ==
  /\ cooldownUntil >= 0 /\ now >= cooldownUntil
  /\ cooldownUntil' = -1 /\ fails' = 0 /\ reaches' = 0
  /\ UNCHANGED <<now, lockouts, challenge, pending,
                 verifierWhileLocked, passkeyBlocked, lockedOnce,
                 passkeyDuringLockout, reissuedDuringLockout,
                 guessedAfterCooldown>>

\* Time passes. Cooldown expiry opens a fresh window (counter reset);
\* backoff level survives until a success, so repeat lockouts grow.
Tick ==
  /\ now < MaxNow
  /\ now' = now + 1
  /\ IF cooldownUntil >= 0 /\ now' >= cooldownUntil
     THEN /\ cooldownUntil' = -1 /\ fails' = 0 /\ reaches' = 0
     ELSE /\ cooldownUntil' = cooldownUntil
          /\ fails' = fails /\ reaches' = reaches
  /\ UNCHANGED <<lockouts, challenge, pending, verifierWhileLocked,
                 passkeyBlocked, lockedOnce, passkeyDuringLockout,
                 reissuedDuringLockout, guessedAfterCooldown>>

Next ==
  \/ IssueChallenge \/ GuessWrong \/ GuessWhileLocked
  \/ BeginGuess \/ CommitGuess \/ GuessCorrect \/ PasskeyLogin
  \/ ExpireCooldown \/ Tick

Fairness == WF_vars(Tick) /\ WF_vars(CommitGuess) /\ WF_vars(ExpireCooldown)

Spec == Init /\ [][Next]_vars /\ Fairness

TypeOK ==
  /\ now \in 0..MaxNow
  /\ fails \in 0..(MaxFails + 2)
  /\ reaches \in 0..(MaxFails + 2)
  /\ cooldownUntil \in -1..MaxNow
  /\ pending \in 0..2

\* Invariants (each with its mutant).
VerifierBound == reaches <= MaxFails
LockedBlocksVerifier == ~verifierWhileLocked
PasskeyNeverBlocked == ~passkeyBlocked
\* A challenge may be issued during cooldown (less victim DoS); the
\* verify gate above is the load-bearing check, not issuance.
CooldownBounded ==
  cooldownUntil >= 0 => cooldownUntil - now <= MaxCooldown

\* Liveness: a lockout always ends (bounded cooldown, fair clock).
LockoutEnds == Locked ~> ~Locked

\* Witnesses.
W_Locked == ~lockedOnce
W_PasskeyDuringLockout == ~passkeyDuringLockout
W_ReissueDuringLockout == ~reissuedDuringLockout
W_GuessAfterCooldown == ~guessedAfterCooldown
=============================================================================
