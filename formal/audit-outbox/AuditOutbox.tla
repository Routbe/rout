-------------------------- MODULE AuditOutbox --------------------------
(***************************************************************************)
(* Transactional audit outbox (design model; implementation is the       *)
(* separate post-F0 outbox draft, not merged, not live). Today           *)
(* recordSecurityEvent is fire-and-forget outside the action's           *)
(* transaction and never throws: a crash between action-commit and       *)
(* audit-write leaves an action with no audit trail. The design:        *)
(*                                                                         *)
(*  - a security-critical action and its outbox row commit in ONE        *)
(*    transaction; enqueue failure rolls the action back (fail-closed   *)
(*    class: step_up, sudo, recovery, card revoke, oauth token);        *)
(*    telemetry-class events stay best-effort and may drop;              *)
(*  - a relay claims rows FOR UPDATE SKIP LOCKED, writes the hash        *)
(*    chain via rout_audit_write, and only then acks;                    *)
(*  - delivery is at-least-once, the chain write is idempotent on the    *)
(*    outbox id (dedupe), so a crash between write and ack is safe;      *)
(*  - after MaxAttempts a row dead-letters WITH an alert, never           *)
(*    silently;                                                          *)
(*  - a checkpoint signs the chain head only when no critical row is     *)
(*    still pending/claimed, so a checkpoint never attests past a gap.   *)
(*                                                                         *)
(* Two critical events and two relays: enough for claim races, dedupe    *)
(* and checkpoint gaps; more only multiplies states. Each protection     *)
(* has a mutant switch; W_* witnesses must be reached.                   *)
(***************************************************************************)
EXTENDS Integers

CONSTANTS
  MaxAttempts,            \* relay attempts before dead-letter + alert
  FireAndForget,          \* mutant: commit without outbox row (NoLostCritical)
  AckBeforeWrite,         \* mutant: ack before chain write (AckedImpliesChain)
  NoDedupe,               \* mutant: redelivery writes again (NoDuplicateChain)
  NoSkipLocked,           \* mutant: second relay claims same row (SingleClaim)
  CheckpointIgnoresOutbox \* mutant: checkpoint past pending rows (CheckpointComplete)

Events == {"e1", "e2"}
Relays == {"r1", "r2"}
OutboxStates == {"none", "pending", "claimed", "acked", "dead"}

VARIABLES
  committed,     \* action committed, per critical event
  outbox,        \* outbox row state per event
  claimedBy,     \* relay holding the claim, "none" otherwise
  secondClaim,   \* a second relay also holds the row (race witness/ghost)
  attempts,      \* relay attempts per event, capped at MaxAttempts
  chain,         \* hash-chain rows per event, capped at 2 (2 = duplicate)
  alerted,       \* dead-letter alert raised per event
  checkpointed,  \* a checkpoint has signed the current head
  telemetryLost, \* witness: best-effort telemetry may drop, by design
  \* Ghost history / witnesses.
  lostCritical,
  redelivered,   \* crash after chain write, row delivered again
  deduped        \* redelivery recognised, no second chain row

vars == <<committed, outbox, claimedBy, secondClaim, attempts, chain,
          alerted, checkpointed, telemetryLost, lostCritical,
          redelivered, deduped>>

Init ==
  /\ committed = [e \in Events |-> FALSE]
  /\ outbox = [e \in Events |-> "none"]
  /\ claimedBy = [e \in Events |-> "none"]
  /\ secondClaim = [e \in Events |-> FALSE]
  /\ attempts = [e \in Events |-> 0]
  /\ chain = [e \in Events |-> 0]
  /\ alerted = [e \in Events |-> FALSE]
  /\ checkpointed = FALSE /\ telemetryLost = FALSE
  /\ lostCritical = FALSE /\ redelivered = FALSE /\ deduped = FALSE

\* The atomic step the whole design exists for: action + outbox row in
\* one transaction. FireAndForget is today's behaviour.
CommitCritical(e) ==
  /\ ~committed[e]
  /\ committed' = [committed EXCEPT ![e] = TRUE]
  /\ outbox' = [outbox EXCEPT ![e] =
                  IF FireAndForget THEN "none" ELSE "pending"]
  /\ checkpointed' = FALSE
  /\ UNCHANGED <<claimedBy, secondClaim, attempts, chain, alerted,
                 telemetryLost, lostCritical, redelivered, deduped>>

\* Enqueue failure for a critical event rolls the action back: there is
\* no state where the action committed and the row is missing. Modelled
\* as the absence of such a transition; the crash below is what makes
\* the mutant's missing row observable.
Crash ==
  /\ lostCritical' = (lostCritical \/
       (\E e \in Events : committed[e] /\ outbox[e] = "none" /\ chain[e] = 0))
  /\ UNCHANGED <<committed, outbox, claimedBy, secondClaim, attempts,
                 chain, alerted, checkpointed, telemetryLost,
                 redelivered, deduped>>

\* Telemetry class: best-effort, dropping is allowed and visible here
\* so nobody later "fixes" it into the critical path by accident.
DropTelemetry ==
  /\ ~telemetryLost
  /\ telemetryLost' = TRUE
  /\ UNCHANGED <<committed, outbox, claimedBy, secondClaim, attempts,
                 chain, alerted, checkpointed, lostCritical,
                 redelivered, deduped>>

Claim(e, r) ==
  /\ outbox[e] = "pending"
  /\ outbox' = [outbox EXCEPT ![e] = "claimed"]
  /\ claimedBy' = [claimedBy EXCEPT ![e] = r]
  /\ UNCHANGED <<committed, secondClaim, attempts, chain, alerted,
                 checkpointed, telemetryLost, lostCritical,
                 redelivered, deduped>>

\* Mutant-only: without SKIP LOCKED a second relay claims a held row.
SecondClaim(e, r) ==
  /\ NoSkipLocked
  /\ outbox[e] = "claimed" /\ claimedBy[e] # r /\ ~secondClaim[e]
  /\ secondClaim' = [secondClaim EXCEPT ![e] = TRUE]
  /\ UNCHANGED <<committed, outbox, claimedBy, attempts, chain, alerted,
                 checkpointed, telemetryLost, lostCritical,
                 redelivered, deduped>>

\* Chain write, idempotent on the outbox id. A redelivery after a
\* crash between write and ack hits the dedupe check.
RelayWrite(e) ==
  /\ outbox[e] = "claimed"
  /\ IF chain[e] >= 1 /\ ~NoDedupe
     THEN /\ chain' = chain /\ deduped' = TRUE
     ELSE /\ chain' = [chain EXCEPT ![e] =
                          IF chain[e] < 2 THEN chain[e] + 1 ELSE 2]
          /\ deduped' = deduped
  /\ UNCHANGED <<committed, outbox, claimedBy, secondClaim, attempts,
                 alerted, checkpointed, telemetryLost, lostCritical,
                 redelivered>>

\* Ack only after the chain write is durable. AckBeforeWrite removes
\* the chain condition.
RelayAck(e) ==
  /\ outbox[e] = "claimed"
  /\ chain[e] >= 1 \/ AckBeforeWrite
  /\ outbox' = [outbox EXCEPT ![e] = "acked"]
  /\ claimedBy' = [claimedBy EXCEPT ![e] = "none"]
  /\ secondClaim' = [secondClaim EXCEPT ![e] = FALSE]
  /\ UNCHANGED <<committed, attempts, chain, alerted, checkpointed,
                 telemetryLost, lostCritical, redelivered, deduped>>

\* Relay crash / write failure: the claim is released, the attempt is
\* counted, the row goes back to pending -- including after a chain
\* write whose ack was lost (the redelivery case).
RelayCrash(e) ==
  /\ outbox[e] = "claimed"
  /\ attempts[e] < MaxAttempts
  /\ outbox' = [outbox EXCEPT ![e] = "pending"]
  /\ claimedBy' = [claimedBy EXCEPT ![e] = "none"]
  /\ secondClaim' = [secondClaim EXCEPT ![e] = FALSE]
  /\ attempts' = [attempts EXCEPT ![e] = attempts[e] + 1]
  /\ redelivered' = (redelivered \/ chain[e] >= 1)
  /\ UNCHANGED <<committed, chain, alerted, checkpointed,
                 telemetryLost, lostCritical, deduped>>

\* Dead-letter is a loud terminal state, never a silent drop.
DeadLetter(e) ==
  /\ outbox[e] \in {"pending", "claimed"}
  /\ attempts[e] >= MaxAttempts
  /\ outbox' = [outbox EXCEPT ![e] = "dead"]
  /\ claimedBy' = [claimedBy EXCEPT ![e] = "none"]
  /\ secondClaim' = [secondClaim EXCEPT ![e] = FALSE]
  /\ alerted' = [alerted EXCEPT ![e] = TRUE]
  /\ UNCHANGED <<committed, attempts, chain, checkpointed,
                 telemetryLost, lostCritical, redelivered, deduped>>

\* Checkpoint signs the head only over a drained outbox.
Checkpoint ==
  /\ ~checkpointed
  /\ CheckpointIgnoresOutbox \/
     \A e \in Events : outbox[e] \notin {"pending", "claimed"}
  /\ checkpointed' = TRUE
  /\ UNCHANGED <<committed, outbox, claimedBy, secondClaim, attempts,
                 chain, alerted, telemetryLost, lostCritical,
                 redelivered, deduped>>

Next ==
  \/ Crash \/ DropTelemetry \/ Checkpoint
  \/ \E e \in Events :
       \/ CommitCritical(e) \/ RelayWrite(e) \/ RelayAck(e)
       \/ RelayCrash(e) \/ DeadLetter(e)
       \/ \E r \in Relays : Claim(e, r) \/ SecondClaim(e, r)

Fairness ==
  /\ \A e \in Events :
       /\ WF_vars(Claim(e, "r1")) /\ WF_vars(RelayWrite(e))
       /\ WF_vars(RelayAck(e)) /\ WF_vars(DeadLetter(e))

Spec == Init /\ [][Next]_vars /\ Fairness

TypeOK ==
  /\ outbox \in [Events -> OutboxStates]
  /\ attempts \in [Events -> 0..MaxAttempts]
  /\ chain \in [Events -> 0..2]

\* Invariants (each with its mutant).
NoLostCritical ==
  /\ ~lostCritical
  /\ \A e \in Events :
       committed[e] => outbox[e] # "none" \/ chain[e] >= 1
AckedImpliesChain ==
  \A e \in Events : outbox[e] = "acked" => chain[e] >= 1
NoDuplicateChain == \A e \in Events : chain[e] <= 1
SingleClaim == \A e \in Events : ~secondClaim[e]
CheckpointComplete ==
  checkpointed =>
    \A e \in Events :
      committed[e] => chain[e] >= 1 \/ outbox[e] = "dead"
DeadImpliesAlert ==
  \A e \in Events : outbox[e] = "dead" => alerted[e]
ChainImpliesCommitted ==
  \A e \in Events : chain[e] >= 1 => committed[e]

\* Liveness: every committed critical event reaches the chain or a
\* loud dead-letter. RelayCrash is bounded by attempts, so fairness on
\* claim/write/ack/dead-letter is enough.
EventuallySettled ==
  \A e \in Events :
    committed[e] ~> (chain[e] >= 1 \/ outbox[e] = "dead")

\* Witnesses.
W_Redelivered == ~redelivered
W_Deduped == ~deduped
W_TelemetryLost == ~telemetryLost
W_Checkpointed == ~checkpointed
W_DeadLetter == \A e \in Events : outbox[e] # "dead"
=============================================================================
