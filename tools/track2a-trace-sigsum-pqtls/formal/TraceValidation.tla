---- MODULE TraceValidation ----
(***************************************************************************)
(* ROUT Track 2A: TLC trace validation of Rust execution traces.          *)
(*                                                                         *)
(* The Rust chaos tests (rout-activate legs, TUF ratchet, ROUT-POLICY-V2  *)
(* monotone/pinning store) emit NDJSON traces; `track2a emit-tla` turns   *)
(* one trace into TraceData.tla (a sequence of event records with the     *)
(* persistent state recorded after every step). This spec replays the     *)
(* trace deterministically: step i may only fire with exactly the         *)
(* recorded event, the primed state must equal the recorded snapshot,     *)
(* and the safety invariants below judge every reached state. A mutant    *)
(* trace (split-view accept, downgrade, rollback, >=2 shares in one       *)
(* domain, hardware claim at tier 0) therefore FAILS in TLC on a named    *)
(* invariant, not on a modelling technicality.                            *)
(*                                                                         *)
(* Deliberate split of duties: acceptability guards live in the Rust      *)
(* store and in formal/genesis-ratchet/GenesisRatchet.tla (#390); this    *)
(* spec records what the implementation actually did and checks the       *)
(* safety properties of the reached states, plus snapshot fidelity.       *)
(* Attribution: ROUT / Delplanche.                                        *)
(***************************************************************************)
EXTENDS Integers, Sequences, TraceData

Epochs == 1..4
ExpectedTier(e) == IF e = 1 THEN 0 ELSE IF e = 2 THEN 1 ELSE 2

VARIABLES
  idx,          \* next trace step to consume, 1..Len(Trace)+1
  accEpoch,     \* persistent accepted policy epoch, 0 = none
  accTier,      \* persistent ratchet tier latch, -1 = none
  pin,          \* persistent pinned key set id, 0 = none
  logTip,       \* checkpoint log tip epoch
  loggedVar,    \* [Epochs -> -1..1] variant in the log, -1 = none
  accVar,       \* [Epochs -> -1..1] accepted variant, -1 = none
  maxEpoch,     \* highest epoch ever accepted (rollback detector)
  tufVersion,   \* TUF root version
  sharesMax,    \* max shares held by any single domain
  hwClaim       \* hardware_claim recorded in the accepted policy

vars == <<idx, accEpoch, accTier, pin, logTip, loggedVar, accVar,
          maxEpoch, tufVersion, sharesMax, hwClaim>>

Init ==
  /\ idx = 1
  /\ accEpoch = 0 /\ accTier = -1 /\ pin = 0
  /\ logTip = 0
  /\ loggedVar = [e \in Epochs |-> -1]
  /\ accVar = [e \in Epochs |-> -1]
  /\ maxEpoch = 0
  /\ tufVersion = 1
  /\ sharesMax = 0
  /\ hwClaim = FALSE

TypeOK ==
  /\ idx \in 1..(Len(Trace) + 1)
  /\ accEpoch \in 0..4 /\ accTier \in -1..2 /\ pin \in 0..11
  /\ logTip \in 0..4
  /\ loggedVar \in [Epochs -> -1..1]
  /\ accVar \in [Epochs -> -1..1]
  /\ maxEpoch \in 0..4 /\ tufVersion \in 1..9
  /\ sharesMax \in 0..3 /\ hwClaim \in BOOLEAN

(***************************************************************************)
(* Safety invariants: the properties a mutant trace must break.           *)
(***************************************************************************)

\* Zero-Muse-Key: no domain ever holds >= 2 shares; tier 0 (cross-domain
\* genesis v0) never claims hardware.
ZeroMuseKey == sharesMax <= 1
Tier0NoHardwareClaim == (accTier <= 0) => ~hwClaim

\* No split view: every accepted content is exactly the logged variant.
\* (Without the append-only log this is unprovable; see #390 finding.)
NoSplitView ==
  \A e \in Epochs : accVar[e] # -1 => accVar[e] = loggedVar[e]

\* No downgrade: accepted tier is exactly the ratchet schedule for the
\* accepted epoch (v0 -> hardware v1 -> multi-vendor v2, one-way).
NoDowngrade ==
  accEpoch = 0 \/ accTier = ExpectedTier(accEpoch)

\* No rollback/replay: accepted epoch is the highest ever accepted.
NoRollback == accEpoch = maxEpoch

\* Key pinning: the pinned set is the accepted epoch's authorized set,
\* never the single-vendor (10) or attacker (11) set.
Pinning == accEpoch = 0 \/ pin = accEpoch

(***************************************************************************)
(* One trace step. The recorded snapshot must match the primed state.     *)
(***************************************************************************)
\* Snapshot fidelity: each branch pins the recorded post-state fields\n\* to the current state / event fields (TLC cannot prime inside LET).

Step ==
  /\ idx <= Len(Trace)
  /\ LET s == Trace[idx] IN
       /\ s.seq = idx
       /\ idx' = idx + 1
       /\ CASE s.action = "genesis" ->
                /\ s.epoch = 1 /\ s.tier = 0
                /\ s.accepted_epoch = accEpoch /\ s.accepted_tier = accTier
                /\ s.pin_after = pin /\ s.log_tip_after = logTip
                /\ s.tuf_version_after = tufVersion
                /\ sharesMax' = s.shares_max
                /\ hwClaim' = s.hardware_claim
                /\ UNCHANGED <<accEpoch, accTier, pin, logTip,
                               loggedVar, accVar, maxEpoch, tufVersion>>
            [] s.action = "log_append" ->
                /\ s.epoch = logTip + 1
                /\ s.variant = 0
                /\ s.accepted_epoch = accEpoch /\ s.accepted_tier = accTier
                /\ s.pin_after = pin /\ s.log_tip_after = s.epoch
                /\ s.tuf_version_after = tufVersion
                /\ s.shares_max = sharesMax /\ s.hardware_claim = hwClaim
                /\ logTip' = s.epoch
                /\ loggedVar' = [loggedVar EXCEPT ![s.epoch] = s.variant]
                /\ UNCHANGED <<accEpoch, accTier, pin, accVar,
                               maxEpoch, tufVersion, sharesMax, hwClaim>>
            [] s.action = "accept" ->
                /\ s.epoch \in Epochs
                /\ s.legs = 8
                /\ s.accepted_epoch = s.epoch /\ s.accepted_tier = s.tier
                /\ s.pin_after = s.pin /\ s.log_tip_after = logTip
                /\ s.tuf_version_after = tufVersion
                /\ s.shares_max = sharesMax
                /\ accEpoch' = s.epoch
                /\ accTier' = s.tier
                /\ pin' = s.pin
                /\ accVar' = [accVar EXCEPT ![s.epoch] = s.variant]
                /\ maxEpoch' = IF s.epoch > maxEpoch THEN s.epoch ELSE maxEpoch
                /\ hwClaim' = s.hardware_claim
                /\ UNCHANGED <<logTip, loggedVar, tufVersion, sharesMax>>
            [] s.action = "tuf_rotate" ->
                /\ s.epoch = tufVersion + 1
                /\ s.accepted_epoch = accEpoch /\ s.accepted_tier = accTier
                /\ s.pin_after = pin /\ s.log_tip_after = logTip
                /\ s.tuf_version_after = s.epoch
                /\ s.shares_max = sharesMax /\ s.hardware_claim = hwClaim
                /\ tufVersion' = s.epoch
                /\ UNCHANGED <<accEpoch, accTier, pin, logTip, loggedVar,
                               accVar, maxEpoch, sharesMax, hwClaim>>
            [] s.action \in {"reject", "restart", "drop",
                              "activate_reject", "activate_accept"} ->
                /\ (s.action = "activate_accept" =>
                      (s.legs = 8 /\ accEpoch > 0))
                /\ (s.action = "activate_reject" => s.legs < 8)
                /\ s.accepted_epoch = accEpoch /\ s.accepted_tier = accTier
                /\ s.pin_after = pin /\ s.log_tip_after = logTip
                /\ s.tuf_version_after = tufVersion
                /\ s.shares_max = sharesMax /\ s.hardware_claim = hwClaim
                /\ UNCHANGED <<accEpoch, accTier, pin, logTip, loggedVar,
                               accVar, maxEpoch, tufVersion, sharesMax, hwClaim>>
            [] OTHER -> FALSE

Done == idx = Len(Trace) + 1 /\ UNCHANGED vars

Next == Step \/ Done

Spec == Init /\ [][Next]_vars /\ WF_vars(Step)

\* The whole trace is consumed (no step silently unreplayable).
TraceConsumed == <>(idx = Len(Trace) + 1)
====
