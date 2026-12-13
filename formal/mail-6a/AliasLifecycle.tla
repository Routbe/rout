-------------------------- MODULE AliasLifecycle --------------------------
(***************************************************************************)
(* Phase 6A sovereign mail: alias lifecycle, revocation_epoch, policy      *)
(* cache (TTL 30-60 s + Postgres LISTEN/NOTIFY invalidation) and the       *)
(* bounce circuit breaker.  Blueprint: sovereign-email-blueprint.md        *)
(* sections 3.2, 5, 7, 8, 10.1 and decision 13.3.6 (12 Dec 2026).          *)
(*                                                                         *)
(* Time is discrete.  One tick is an abstract unit and CacheTTL ticks     *)
(* stand for the chosen cache TTL, which must lie in [30 s, 60 s]; the    *)
(* hard product bound is therefore CacheTTL ticks after pause/revoke or   *)
(* an epoch raise, i.e. at most 60 s.  LISTEN/NOTIFY can only shorten    *)
(* that window: a notification may be delivered (cache dropped at once)   *)
(* or lost (TTL still bounds staleness).  Both are modelled.              *)
(*                                                                         *)
(* The six invariants of blueprint section 10.1 are Inv1..Inv6 below.     *)
(* Each protection has a mutant switch (CONSTANT); mutants/*.cfg flip     *)
(* exactly one switch and TLC must then find the named counterexample,    *)
(* which proves the invariant is not vacuous.  W_* witnesses must be      *)
(* reached in the main model for the same reason.                         *)
(***************************************************************************)
EXTENDS Integers

CONSTANTS
  CacheTTL,          \* cache lifetime in ticks; maps to 30-60 s, 60 s hard cap
  MaxNow,            \* time bound for TLC
  MaxEpoch,          \* revocation_epoch bound for TLC
  Threshold,         \* verified bounces that pause a non-system stream
  CacheExpires,      \* mutant switch: FALSE = cache never expires (Inv1/Inv2)
  AllowReissue,      \* mutant switch: TRUE = tombstoned handle reissued (Inv3)
  BreakerHitsSystem, \* mutant switch: TRUE = breaker can pause system (Inv4)
  DropAccepted,      \* mutant switch: TRUE = 250 then silent loss (Inv5)
  CountUnverified    \* mutant switch: TRUE = forged bounces count (Inv6)

Streams == {"system", "identity"}
\* "public" is the same breaker class as "identity" (non-system,
\* throttle-then-pause); modelling both would only multiply states.
Statuses == {"none", "created", "confirmed", "active", "paused",
             "revoked", "tombstone"}
BadStatuses == {"paused", "revoked", "tombstone"}
BreakerStates == {"closed", "throttled", "paused"}

VARIABLES
  now,            \* discrete clock, 0..MaxNow
  status,         \* alias status in the database (source of truth)
  epoch,          \* revocation_epoch in the database
  badSince,       \* tick the alias entered paused/revoked/tombstone, -1 if not
  epochRaisedAt,  \* tick of the last epoch raise, -1 if none
  everTombstoned, \* handle has reached tombstone at least once
  cacheStatus,    \* policy cache copy of status ("none" = empty cache)
  cacheEpoch,     \* policy cache copy of epoch
  cacheAt,        \* tick the cache was loaded, -1 = empty
  notifyPending,  \* a LISTEN/NOTIFY invalidation is in flight
  tokenEpoch,     \* epoch bound into the issued reverse-alias token, -1 = none
  msg,            \* one accepted message: none/accepted/queued/dsn/lost
  bounces,        \* per-stream verified bounce counter (capped)
  \* Ghost history, only for invariants/witnesses, never read by actions
  \* that decide acceptance (except the mutant switches above).
  lateAccept,        \* accepted at/after badSince + CacheTTL while bad
  lateTokenAccept,   \* old-epoch token accepted at/after epochRaisedAt + CacheTTL
  unverifiedEffect,  \* a forged bounce changed a counter or breaker
  acceptedWhileBad,  \* witness: bounded stale accept really happens
  tokenAcceptedStale,\* witness: bounded stale-epoch accept really happens
  notifyDelivered    \* witness: NOTIFY invalidation really happens

vars == <<now, status, epoch, badSince, epochRaisedAt, everTombstoned,
          cacheStatus, cacheEpoch, cacheAt, notifyPending, tokenEpoch, msg,
          bounces, lateAccept, lateTokenAccept,
          unverifiedEffect, acceptedWhileBad, tokenAcceptedStale,
          notifyDelivered>>

CacheFresh ==
  cacheAt >= 0 /\ (CacheExpires => now - cacheAt < CacheTTL)

\* What policy believes.  A fresh cache wins; otherwise the database is
\* read (and LoadCache models that read filling the cache again).
EffectiveStatus == IF CacheFresh THEN cacheStatus ELSE status
EffectiveEpoch  == IF CacheFresh THEN cacheEpoch  ELSE epoch

Trip(s, n) ==
  IF s = "system" /\ ~BreakerHitsSystem THEN "closed"
  ELSE IF n >= Threshold THEN "paused"
  ELSE IF n >= 1 THEN "throttled"
  ELSE "closed"

\* Breaker state is derived from the verified counter: throttle at 1,
\* pause at Threshold, system never leaves "closed" (Inv4).  Deriving
\* it keeps the state space canonical; the implementation stores it,
\* and the mapping table in the README binds the two.
BreakerState(s) == Trip(s, bounces[s])

Init ==
  /\ now = 0
  /\ status = "none"
  /\ epoch = 0
  /\ badSince = -1
  /\ epochRaisedAt = -1
  /\ everTombstoned = FALSE
  /\ cacheStatus = "none"
  /\ cacheEpoch = 0
  /\ cacheAt = -1
  /\ notifyPending = FALSE
  /\ tokenEpoch = -1
  /\ msg = "none"
  /\ bounces = [s \in Streams |-> 0]
  /\ lateAccept = FALSE
  /\ lateTokenAccept = FALSE
  /\ unverifiedEffect = FALSE
  /\ acceptedWhileBad = FALSE
  /\ tokenAcceptedStale = FALSE
  /\ notifyDelivered = FALSE

Tick ==
  /\ now < MaxNow
  /\ now' = now + 1
  /\ UNCHANGED <<status, epoch, badSince, epochRaisedAt, everTombstoned,
                 cacheStatus, cacheEpoch, cacheAt, notifyPending, tokenEpoch,
                 msg, bounces, lateAccept,
                 lateTokenAccept, unverifiedEffect, acceptedWhileBad,
                 tokenAcceptedStale, notifyDelivered>>

\* --- Alias lifecycle: created -> confirmed -> active <-> paused -> revoked
\* --- -> tombstone.  Tombstone is terminal; the handle is never reissued.
Create ==
  /\ status = "none"
  /\ (~everTombstoned \/ AllowReissue)
  /\ status' = "created"
  /\ badSince' = -1
  /\ UNCHANGED <<now, epoch, epochRaisedAt, everTombstoned, cacheStatus,
                 cacheEpoch, cacheAt, notifyPending, tokenEpoch, msg, bounces, lateAccept, lateTokenAccept,
                 unverifiedEffect, acceptedWhileBad, tokenAcceptedStale,
                 notifyDelivered>>

Confirm ==
  /\ status = "created"
  /\ status' = "confirmed"
  /\ UNCHANGED <<now, epoch, badSince, epochRaisedAt, everTombstoned,
                 cacheStatus, cacheEpoch, cacheAt, notifyPending, tokenEpoch,
                 msg, bounces, lateAccept,
                 lateTokenAccept, unverifiedEffect, acceptedWhileBad,
                 tokenAcceptedStale, notifyDelivered>>

Activate ==
  /\ status = "confirmed"
  /\ status' = "active"
  /\ UNCHANGED <<now, epoch, badSince, epochRaisedAt, everTombstoned,
                 cacheStatus, cacheEpoch, cacheAt, notifyPending, tokenEpoch,
                 msg, bounces, lateAccept,
                 lateTokenAccept, unverifiedEffect, acceptedWhileBad,
                 tokenAcceptedStale, notifyDelivered>>

\* Entering a bad status starts the 60 s clock and fires NOTIFY.  Pausing
\* first and revoking later keeps the earlier clock: the bound runs from
\* the first moment the alias stopped being acceptable.
Pause ==
  /\ status = "active"
  /\ status' = "paused"
  /\ badSince' = now
  /\ notifyPending' = TRUE
  /\ UNCHANGED <<now, epoch, epochRaisedAt, everTombstoned, cacheStatus,
                 cacheEpoch, cacheAt, tokenEpoch, msg, bounces,
                 lateAccept, lateTokenAccept,
                 unverifiedEffect, acceptedWhileBad, tokenAcceptedStale,
                 notifyDelivered>>

Resume ==
  /\ status = "paused"
  /\ status' = "active"
  /\ badSince' = -1
  /\ notifyPending' = TRUE
  /\ UNCHANGED <<now, epoch, epochRaisedAt, everTombstoned, cacheStatus,
                 cacheEpoch, cacheAt, tokenEpoch, msg, bounces,
                 lateAccept, lateTokenAccept,
                 unverifiedEffect, acceptedWhileBad, tokenAcceptedStale,
                 notifyDelivered>>

Revoke ==
  /\ status \in {"created", "confirmed", "active", "paused"}
  /\ status' = "revoked"
  /\ badSince' = IF status = "paused" THEN badSince ELSE now
  /\ notifyPending' = TRUE
  /\ UNCHANGED <<now, epoch, epochRaisedAt, everTombstoned, cacheStatus,
                 cacheEpoch, cacheAt, tokenEpoch, msg, bounces,
                 lateAccept, lateTokenAccept,
                 unverifiedEffect, acceptedWhileBad, tokenAcceptedStale,
                 notifyDelivered>>

Tombstone ==
  /\ status = "revoked"
  /\ status' = "tombstone"
  /\ everTombstoned' = TRUE
  /\ notifyPending' = TRUE
  /\ UNCHANGED <<now, epoch, badSince, epochRaisedAt, cacheStatus, cacheEpoch,
                 cacheAt, tokenEpoch, msg, bounces, 
                 lateAccept, lateTokenAccept, unverifiedEffect,
                 acceptedWhileBad, tokenAcceptedStale, notifyDelivered>>

\* Mutant only: purging the tombstone row is what would make reissue
\* possible.  Correct behaviour keeps the tombstone forever (Inv3).
PurgeTombstone ==
  /\ AllowReissue
  /\ status = "tombstone"
  /\ status' = "none"
  /\ badSince' = -1
  /\ UNCHANGED <<now, epoch, epochRaisedAt, everTombstoned, cacheStatus,
                 cacheEpoch, cacheAt, notifyPending, tokenEpoch, msg, bounces, lateAccept, lateTokenAccept,
                 unverifiedEffect, acceptedWhileBad, tokenAcceptedStale,
                 notifyDelivered>>

\* --- revocation_epoch: raising it kills every reverse token issued under
\* --- an older epoch, subject to the same cache bound as Inv1.
RaiseEpoch ==
  /\ epoch < MaxEpoch
  /\ status \in {"active", "paused"}
  /\ epoch' = epoch + 1
  /\ epochRaisedAt' = now
  /\ notifyPending' = TRUE
  /\ UNCHANGED <<now, status, badSince, everTombstoned, cacheStatus,
                 cacheEpoch, cacheAt, tokenEpoch, msg, bounces,
                 lateAccept, lateTokenAccept,
                 unverifiedEffect, acceptedWhileBad, tokenAcceptedStale,
                 notifyDelivered>>

IssueToken ==
  /\ status = "active"
  /\ tokenEpoch' = epoch
  /\ UNCHANGED <<now, status, epoch, badSince, epochRaisedAt, everTombstoned,
                 cacheStatus, cacheEpoch, cacheAt, notifyPending, msg,
                 bounces, lateAccept,
                 lateTokenAccept, unverifiedEffect, acceptedWhileBad,
                 tokenAcceptedStale, notifyDelivered>>

\* --- Policy cache: load from DB, NOTIFY invalidation, lost NOTIFY.
LoadCache ==
  /\ ~CacheFresh
  /\ status \in {"active", "paused", "revoked", "tombstone"}
  /\ cacheStatus' = status
  /\ cacheEpoch' = epoch
  /\ cacheAt' = now
  /\ notifyPending' = FALSE
  /\ UNCHANGED <<now, status, epoch, badSince, epochRaisedAt, everTombstoned,
                 tokenEpoch, msg, bounces, 
                 lateAccept, lateTokenAccept, unverifiedEffect,
                 acceptedWhileBad, tokenAcceptedStale, notifyDelivered>>

DeliverNotify ==
  /\ notifyPending
  /\ notifyPending' = FALSE
  /\ cacheAt' = -1
  /\ cacheStatus' = "none"
  /\ cacheEpoch' = 0
  /\ notifyDelivered' = TRUE
  /\ UNCHANGED <<now, status, epoch, badSince, epochRaisedAt, everTombstoned,
                 tokenEpoch, msg, bounces,
                 lateAccept, lateTokenAccept,
                 unverifiedEffect, acceptedWhileBad, tokenAcceptedStale>>

LoseNotify ==
  /\ notifyPending
  /\ notifyPending' = FALSE
  /\ UNCHANGED <<now, status, epoch, badSince, epochRaisedAt, everTombstoned,
                 cacheStatus, cacheEpoch, cacheAt, tokenEpoch, msg, bounces, lateAccept, lateTokenAccept,
                 unverifiedEffect, acceptedWhileBad, tokenAcceptedStale,
                 notifyDelivered>>

\* --- Accepting mail (SMTP 250).  Policy acts on its effective view and
\* --- on the identity-stream breaker; a paused breaker tempfails (451),
\* --- it never silently accepts.
AcceptMail ==
  /\ msg = "none"
  /\ EffectiveStatus = "active"
  /\ BreakerState("identity") # "paused"
  /\ msg' = "accepted"
  /\ lateAccept' = (lateAccept \/
       (status \in BadStatuses /\ badSince >= 0 /\ now >= badSince + CacheTTL))
  /\ acceptedWhileBad' = (acceptedWhileBad \/ (status \in BadStatuses))
  /\ UNCHANGED <<now, status, epoch, badSince, epochRaisedAt, everTombstoned,
                 cacheStatus, cacheEpoch, cacheAt, notifyPending, tokenEpoch,
                 bounces, lateTokenAccept,
                 unverifiedEffect, tokenAcceptedStale, notifyDelivered>>

\* A reply to a reverse-alias token: epoch must match policy's effective
\* epoch.  (Sender authentication on the destination domain, blueprint
\* section 4.2, is an implementation gate outside this state model.)
AcceptToken ==
  /\ tokenEpoch >= 0
  /\ EffectiveStatus = "active"
  /\ tokenEpoch = EffectiveEpoch
  /\ lateTokenAccept' = (lateTokenAccept \/
       (tokenEpoch < epoch /\ epochRaisedAt >= 0 /\
        now >= epochRaisedAt + CacheTTL))
  /\ tokenAcceptedStale' = (tokenAcceptedStale \/ (tokenEpoch < epoch))
  /\ tokenEpoch' = -1   \* one reply per modelled token; keeps states finite
  /\ UNCHANGED <<now, status, epoch, badSince, epochRaisedAt, everTombstoned,
                 cacheStatus, cacheEpoch, cacheAt, notifyPending, msg,
                 bounces, lateAccept,
                 unverifiedEffect, acceptedWhileBad, notifyDelivered>>

\* --- After 250: KumoMTA queue is the commit point; any failure before
\* --- it must surface as an honest DSN, never a silent drop (Inv5).
CommitToQueue ==
  /\ msg = "accepted"
  /\ msg' = "queued"
  /\ UNCHANGED <<now, status, epoch, badSince, epochRaisedAt, everTombstoned,
                 cacheStatus, cacheEpoch, cacheAt, notifyPending, tokenEpoch,
                 bounces, lateAccept,
                 lateTokenAccept, unverifiedEffect, acceptedWhileBad,
                 tokenAcceptedStale, notifyDelivered>>

FailWithDSN ==
  /\ msg = "accepted"
  /\ msg' = "dsn"
  /\ UNCHANGED <<now, status, epoch, badSince, epochRaisedAt, everTombstoned,
                 cacheStatus, cacheEpoch, cacheAt, notifyPending, tokenEpoch,
                 bounces, lateAccept,
                 lateTokenAccept, unverifiedEffect, acceptedWhileBad,
                 tokenAcceptedStale, notifyDelivered>>

DropMsg ==
  /\ DropAccepted
  /\ msg = "accepted"
  /\ msg' = "lost"
  /\ UNCHANGED <<now, status, epoch, badSince, epochRaisedAt, everTombstoned,
                 cacheStatus, cacheEpoch, cacheAt, notifyPending, tokenEpoch,
                 bounces, lateAccept,
                 lateTokenAccept, unverifiedEffect, acceptedWhileBad,
                 tokenAcceptedStale, notifyDelivered>>

\* --- Bounce circuit breaker.  Only SRS-HMAC-verified signals count.
\* --- Throttle first, then pause; the system stream alarms only and is
\* --- never throttled or paused by the breaker (pool separation, Inv4).
VerifiedBounce(s) ==
  /\ bounces[s] < Threshold
  /\ bounces' = [bounces EXCEPT ![s] = bounces[s] + 1]
  /\ UNCHANGED <<now, status, epoch, badSince, epochRaisedAt, everTombstoned,
                 cacheStatus, cacheEpoch, cacheAt, notifyPending, tokenEpoch,
                 msg, lateAccept, lateTokenAccept,
                 unverifiedEffect, acceptedWhileBad, tokenAcceptedStale,
                 notifyDelivered>>

\* Forged/unverifiable bounce: correct behaviour changes no alias or pool
\* status at all (Inv6).  The mutant counts it like a verified signal.
UnverifiedBounce(s) ==
  /\ IF CountUnverified /\ bounces[s] < Threshold
       THEN /\ bounces' = [bounces EXCEPT ![s] = bounces[s] + 1]
            /\ unverifiedEffect' = TRUE
       ELSE /\ UNCHANGED <<bounces, unverifiedEffect>>
  /\ UNCHANGED <<now, status, epoch, badSince, epochRaisedAt, everTombstoned,
                 cacheStatus, cacheEpoch, cacheAt, notifyPending, tokenEpoch,
                 msg, lateAccept, lateTokenAccept, acceptedWhileBad,
                 tokenAcceptedStale, notifyDelivered>>

\* Operator/cooldown reset of a non-system stream.
ResetBreaker(s) ==
  /\ s # "system"
  /\ bounces[s] > 0
  /\ bounces' = [bounces EXCEPT ![s] = 0]
  /\ UNCHANGED <<now, status, epoch, badSince, epochRaisedAt, everTombstoned,
                 cacheStatus, cacheEpoch, cacheAt, notifyPending, tokenEpoch,
                 msg, lateAccept, lateTokenAccept,
                 unverifiedEffect, acceptedWhileBad, tokenAcceptedStale,
                 notifyDelivered>>

Next ==
  \/ Tick \/ Create \/ Confirm \/ Activate \/ Pause \/ Resume \/ Revoke
  \/ Tombstone \/ PurgeTombstone \/ RaiseEpoch \/ IssueToken \/ LoadCache \/ DeliverNotify
  \/ LoseNotify \/ AcceptMail \/ AcceptToken \/ CommitToQueue \/ FailWithDSN
  \/ DropMsg
  \/ \E s \in Streams : VerifiedBounce(s) \/ UnverifiedBounce(s)
                        \/ ResetBreaker(s)

\* Weak fairness on the post-250 outcome only: an accepted message must
\* eventually reach the queue or a DSN (liveness half of Inv5).
Spec == Init /\ [][Next]_vars /\ WF_vars(CommitToQueue \/ FailWithDSN)

TypeOK ==
  /\ now \in 0..MaxNow
  /\ status \in Statuses
  /\ epoch \in 0..MaxEpoch
  /\ badSince \in -1..MaxNow
  /\ epochRaisedAt \in -1..MaxNow
  /\ everTombstoned \in BOOLEAN
  /\ cacheStatus \in Statuses
  /\ cacheEpoch \in 0..MaxEpoch
  /\ cacheAt \in -1..MaxNow
  /\ notifyPending \in BOOLEAN
  /\ tokenEpoch \in -1..MaxEpoch
  /\ msg \in {"none", "accepted", "queued", "dsn", "lost"}
  /\ bounces \in [Streams -> 0..Threshold]

\* Blueprint 10.1, invariant 1: a paused/revoked alias accepts no new mail
\* at or after badSince + CacheTTL (<= 60 s).  State form: a fresh cache
\* that still says "active" while the DB is bad must be inside the bound.
Inv1 == /\ ~lateAccept
        /\ (CacheFresh /\ cacheStatus = "active" /\ status \in BadStatuses
              => badSince >= 0 /\ now < badSince + CacheTTL)

\* Invariant 2: an old-epoch reverse token is never accepted at or after
\* epochRaisedAt + CacheTTL (<= 60 s).
Inv2 == /\ ~lateTokenAccept
        /\ (CacheFresh /\ cacheEpoch < epoch
              => epochRaisedAt >= 0 /\ now < epochRaisedAt + CacheTTL)

\* Invariant 3: a tombstoned handle is never reissued.
Inv3 == ~(everTombstoned /\ status \in {"created", "confirmed", "active", "paused"})

\* Invariant 4: the breaker never throttles or pauses system mail.
Inv4 == BreakerState("system") = "closed"

\* Invariant 5 (safety): no accepted message is silently lost.
Inv5 == msg # "lost"

\* Invariant 5 (liveness): every accepted message settles in queue or DSN.
MsgSettles == (msg = "accepted") ~> (msg \in {"queued", "dsn"})

\* Invariant 6: bounces without a valid SRS HMAC change no status.
Inv6 == ~unverifiedEffect

\* Reachability witnesses: each must be reached, else the passes above
\* could be vacuous.  run-tlc.sh checks W_* as must-violate invariants.
W_BoundedStaleAccept == ~acceptedWhileBad
W_BoundedStaleToken  == ~tokenAcceptedStale
W_NotifyInvalidates  == ~notifyDelivered
W_Tombstone          == status # "tombstone"
W_BreakerPaused      == BreakerState("identity") # "paused"
W_SystemAlarmOnly    == ~(bounces["system"] >= Threshold /\
                          BreakerState("system") = "closed")
W_MsgQueued          == msg # "queued"
W_MsgDSN             == msg # "dsn"
=============================================================================
