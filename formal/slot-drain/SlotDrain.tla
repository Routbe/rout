-------------------------- MODULE SlotDrain --------------------------
(***************************************************************************)
(* ADR-13 slot-drain & auth-degradation state machine (design model;      *)
(* the slot agent in draft PR #241 implements these transitions, it is   *)
(* not merged and not live). Two slots on ONE node: this proves deploy-  *)
(* time drain safety only, never HA -- kernel, Docker, Caddy, disk and   *)
(* the database stay shared fate and are outside this model.             *)
(*                                                                         *)
(* Pinned decisions: readiness = ReadyProbes consecutive good probes     *)
(* (100% contract, no partial credit); switch is atomic (one edge        *)
(* render+reload); the previous slot is never stopped before the         *)
(* observation window closes AND its in-flight count drains or the       *)
(* drain deadline passes; fallback inside the window is a config flip    *)
(* back to the still-running previous slot; one switch at a time;        *)
(* fail-closed resource/schema gate; no OTP mail is sent while           *)
(* DRAINING/DEGRADED_READONLY/MAINTENANCE (expiry is never extended).    *)
(*                                                                         *)
(* Each protection has a mutant switch (CONSTANT); mutants/*.cfg flip    *)
(* exactly one and TLC must find the named counterexample. W_*           *)
(* witnesses must be reached, so a green run is not vacuous.             *)
(***************************************************************************)
EXTENDS Integers

CONSTANTS
  ReadyProbes,       \* consecutive good probes before a slot may take traffic
  ObserveTicks,      \* post-switch observation window (fallback stays possible)
  DrainTicks,        \* drain deadline after the window (stop grace analogue)
  MaxInflight,       \* TLC bound on in-flight requests per slot
  AllowFail,         \* FALSE in liveness config (no slot/probe/gate failures)
  SwitchUnready,     \* mutant: switch after 1 probe (TrafficOnlyReady)
  StopOldEarly,      \* mutant: stop previous slot during window (OldAliveDuringObserve)
  ConcurrentSwitch,  \* mutant: second switch while observing (OneSwitchAtATime)
  MailWhenBad,       \* mutant: OTP mail during drain/maintenance (NoMailWhenBad)
  IgnoreGate         \* mutant: switch despite failed gate (GateRespected)

Slots == {"A", "B"}
SlotStates == {"stopped", "starting", "ready", "draining", "failed"}
EdgeStates == {"ONLINE", "DRAINING", "DEGRADED_READONLY", "MAINTENANCE"}
SwitchStates == {"idle", "preparing", "observing", "drainingOld"}

VARIABLES
  active,        \* slot the edge points at
  slotState,     \* per-slot lifecycle
  probes,        \* consecutive good readiness probes, capped at ReadyProbes
  inflight,      \* in-flight requests per slot
  switchState,   \* agent-owned switch phase
  target,        \* slot being prepared / observed, "none" when idle
  previous,      \* slot to fall back to, "none" when idle
  switchCount,   \* switches in progress (must stay <= 1)
  observeLeft,   \* ticks left in the observation window
  drainLeft,     \* ticks left before the drain deadline forces a stop
  edge,          \* published degradation state (single source of truth)
  gateOk,        \* disk/RAM/schema gate, may flip either way
  \* Ghost history, only for invariants/witnesses.
  trafficToUnready,  \* a request was routed to a slot that was not ready
  stoppedDuringObserve, \* previous slot stopped inside the window
  mailWhenBad,       \* OTP mail sent outside ONLINE
  switchedWithoutGate,
  fellBack,          \* witness: fallback flip really happens
  drainedClean,      \* witness: old slot stopped with inflight = 0
  forcedStop,        \* witness: drain deadline forced a stop with inflight > 0
  maintenanceServed  \* witness: both slots unusable -> MAINTENANCE

vars == <<active, slotState, probes, inflight, switchState, target,
          previous, switchCount, observeLeft, drainLeft, edge, gateOk,
          trafficToUnready, stoppedDuringObserve, mailWhenBad,
          switchedWithoutGate, fellBack, drainedClean, forcedStop,
          maintenanceServed>>

Other(s) == IF s = "A" THEN "B" ELSE "A"
Ready(s) == slotState[s] = "ready" /\ probes[s] >= ReadyProbes
BadEdge == edge # "ONLINE"

Init ==
  /\ active = "A"
  /\ slotState = [s \in Slots |-> IF s = "A" THEN "ready" ELSE "stopped"]
  /\ probes = [s \in Slots |-> IF s = "A" THEN ReadyProbes ELSE 0]
  /\ inflight = [s \in Slots |-> 0]
  /\ switchState = "idle" /\ target = "none" /\ previous = "none"
  /\ switchCount = 0 /\ observeLeft = 0 /\ drainLeft = 0
  /\ edge = "ONLINE" /\ gateOk = TRUE
  /\ trafficToUnready = FALSE /\ stoppedDuringObserve = FALSE
  /\ mailWhenBad = FALSE
  /\ switchedWithoutGate = FALSE /\ fellBack = FALSE
  /\ drainedClean = FALSE /\ forcedStop = FALSE
  /\ maintenanceServed = FALSE

\* The gate is an environment fact (disk/RAM/schema), not agent choice.
FlipGate ==
  /\ AllowFail
  /\ gateOk' = ~gateOk
  /\ UNCHANGED <<active, slotState, probes, inflight, switchState, target,
                 previous, switchCount, observeLeft, drainLeft, edge,
                 trafficToUnready, stoppedDuringObserve, mailWhenBad, switchedWithoutGate,
                 fellBack, drainedClean, forcedStop, maintenanceServed>>

StartTarget ==
  /\ switchState = "idle"
  /\ (gateOk \/ IgnoreGate)
  /\ LET t == Other(active) IN
     /\ slotState[t] \in {"stopped", "failed"}
     /\ slotState' = [slotState EXCEPT ![t] = "starting"]
     /\ probes' = [probes EXCEPT ![t] = 0]
     /\ target' = t /\ previous' = active
  /\ switchState' = "preparing" /\ switchCount' = 1
  /\ UNCHANGED <<active, inflight, observeLeft, drainLeft, edge, gateOk,
                 trafficToUnready, stoppedDuringObserve, mailWhenBad, switchedWithoutGate,
                 fellBack, drainedClean, forcedStop, maintenanceServed>>

ProbeOk ==
  /\ switchState = "preparing"
  /\ slotState[target] = "starting"
  /\ probes' = [probes EXCEPT ![target] =
                  IF probes[target] < ReadyProbes
                  THEN probes[target] + 1 ELSE ReadyProbes]
  /\ slotState' = [slotState EXCEPT ![target] =
                     IF probes'[target] >= ReadyProbes
                     THEN "ready" ELSE "starting"]
  /\ UNCHANGED <<active, inflight, switchState, target, previous,
                 switchCount, observeLeft, drainLeft, edge, gateOk,
                 trafficToUnready, stoppedDuringObserve, mailWhenBad, switchedWithoutGate,
                 fellBack, drainedClean, forcedStop, maintenanceServed>>

\* A failed probe resets the consecutive count: readiness is sustained,
\* never a single lucky sample.
ProbeFail ==
  /\ AllowFail
  /\ switchState = "preparing"
  /\ slotState[target] = "starting"
  /\ probes[target] > 0
  /\ probes' = [probes EXCEPT ![target] = 0]
  /\ UNCHANGED <<active, slotState, inflight, switchState, target,
                 previous, switchCount, observeLeft, drainLeft, edge,
                 gateOk, trafficToUnready, stoppedDuringObserve, mailWhenBad,
                 switchedWithoutGate, fellBack, drainedClean, forcedStop,
                 maintenanceServed>>

AbortPrepare ==
  /\ switchState = "preparing"
  /\ slotState' = [slotState EXCEPT ![target] = "stopped"]
  /\ probes' = [probes EXCEPT ![target] = 0]
  /\ switchState' = "idle" /\ target' = "none" /\ previous' = "none"
  /\ switchCount' = 0
  /\ UNCHANGED <<active, inflight, observeLeft, drainLeft, edge, gateOk,
                 trafficToUnready, stoppedDuringObserve, mailWhenBad, switchedWithoutGate,
                 fellBack, drainedClean, forcedStop, maintenanceServed>>

\* The atomic switch: one edge render+reload. Existing connections on
\* the previous slot keep draining; no new request is routed there.
Switch ==
  /\ switchState = "preparing"
  /\ (gateOk \/ IgnoreGate)
  /\ IF SwitchUnready THEN probes[target] >= 1 ELSE Ready(target)
  /\ active' = target
  \* The agent declares the target ready; SwitchUnready declares it
  \* after one probe, which is exactly the failure TrafficOnlyReady
  \* (sustained probes, not the declaration) must catch.
  /\ slotState' = [slotState EXCEPT ![previous] = "draining",
                                     ![target] = "ready"]
  /\ switchState' = "observing" /\ observeLeft' = ObserveTicks
  /\ edge' = "DRAINING"
  /\ switchedWithoutGate' = (switchedWithoutGate \/ ~gateOk)
  /\ UNCHANGED <<probes, inflight, target, previous, switchCount,
                 drainLeft, gateOk, trafficToUnready, stoppedDuringObserve, mailWhenBad,
                 fellBack, drainedClean, forcedStop, maintenanceServed>>

\* Mutant-only: start a second switch before the first one settles.
SecondSwitch ==
  /\ ConcurrentSwitch
  /\ switchState = "observing"
  /\ switchCount' = switchCount + 1
  /\ UNCHANGED <<active, slotState, probes, inflight, switchState, target,
                 previous, observeLeft, drainLeft, edge, gateOk,
                 trafficToUnready, stoppedDuringObserve, mailWhenBad, switchedWithoutGate,
                 fellBack, drainedClean, forcedStop, maintenanceServed>>

ObserveTick ==
  /\ switchState = "observing"
  /\ observeLeft > 0
  /\ observeLeft' = observeLeft - 1
  /\ UNCHANGED <<active, slotState, probes, inflight, switchState, target,
                 previous, switchCount, drainLeft, edge, gateOk,
                 trafficToUnready, stoppedDuringObserve, mailWhenBad, switchedWithoutGate,
                 fellBack, drainedClean, forcedStop, maintenanceServed>>

\* Window closed healthy: previous slot may now drain to a stop.
CloseWindow ==
  /\ switchState = "observing" /\ observeLeft = 0
  /\ Ready(active)
  /\ switchState' = "drainingOld" /\ drainLeft' = DrainTicks
  /\ edge' = "ONLINE"
  /\ UNCHANGED <<stoppedDuringObserve, active, slotState, probes, inflight, target, previous,
                 switchCount, observeLeft, gateOk, trafficToUnready,
                 mailWhenBad, switchedWithoutGate, fellBack, drainedClean,
                 forcedStop, maintenanceServed>>

\* Fallback is a config flip, only while the previous slot still runs.
Fallback ==
  /\ switchState = "observing"
  /\ slotState[previous] = "draining"
  /\ probes[previous] >= ReadyProbes
  /\ ~Ready(active)
  /\ active' = previous
  /\ slotState' = [slotState EXCEPT ![previous] = "ready",
                                     ![target] = "failed"]
  /\ probes' = [probes EXCEPT ![target] = 0]
  /\ switchState' = "idle" /\ target' = "none" /\ previous' = "none"
  /\ switchCount' = 0 /\ observeLeft' = 0
  /\ edge' = "ONLINE" /\ fellBack' = TRUE
  /\ UNCHANGED <<stoppedDuringObserve, inflight, drainLeft, gateOk, trafficToUnready,
                 mailWhenBad, switchedWithoutGate, drainedClean,
                 forcedStop, maintenanceServed>>

\* If the previous slot is itself not sustained-ready (it failed
\* during preparation), fallback would declare a dead slot ONLINE:
\* publish MAINTENANCE instead and recover through the probe path.
FallbackImpossible ==
  /\ switchState = "observing"
  /\ ~Ready(active)
  /\ probes[previous] < ReadyProbes
  /\ slotState' = [slotState EXCEPT ![previous] = "stopped"]
  /\ probes' = [probes EXCEPT ![previous] = 0]
  /\ switchState' = "idle" /\ target' = "none" /\ previous' = "none"
  /\ switchCount' = 0 /\ observeLeft' = 0
  /\ edge' = "MAINTENANCE" /\ maintenanceServed' = TRUE
  /\ UNCHANGED <<stoppedDuringObserve, active, inflight, drainLeft,
                 gateOk, trafficToUnready, mailWhenBad,
                 switchedWithoutGate, fellBack, drainedClean,
                 forcedStop>>

DrainTick ==
  /\ switchState = "drainingOld"
  /\ drainLeft > 0
  /\ drainLeft' = drainLeft - 1
  /\ UNCHANGED <<active, slotState, probes, inflight, switchState, target,
                 previous, switchCount, observeLeft, edge, gateOk,
                 trafficToUnready, stoppedDuringObserve, mailWhenBad, switchedWithoutGate,
                 fellBack, drainedClean, forcedStop, maintenanceServed>>

\* Stop the old slot only after the window AND (drained or deadline).
\* StopOldEarly removes the window condition.
StopOld ==
  /\ previous # "none"
  /\ slotState[previous] \in {"draining", "failed"}
  /\ \/ switchState = "drainingOld"
        /\ (inflight[previous] = 0 \/ drainLeft = 0)
     \/ StopOldEarly /\ switchState = "observing"
  /\ slotState' = [slotState EXCEPT ![previous] = "stopped"]
  /\ probes' = [probes EXCEPT ![previous] = 0]
  /\ stoppedDuringObserve' = (stoppedDuringObserve \/
                                switchState = "observing")
  /\ drainedClean' = (drainedClean \/ inflight[previous] = 0)
  /\ forcedStop' = (forcedStop \/ inflight[previous] > 0)
  /\ inflight' = [inflight EXCEPT ![previous] = 0]
  /\ switchState' = "idle" /\ target' = "none" /\ previous' = "none"
  /\ switchCount' = 0 /\ drainLeft' = 0 /\ observeLeft' = 0
  /\ edge' = IF Ready(active) THEN "ONLINE" ELSE edge
  /\ UNCHANGED <<active, gateOk, trafficToUnready, mailWhenBad,
                 switchedWithoutGate, fellBack, maintenanceServed>>

\* Requests only ever route to the active slot, and only when it is
\* ready; otherwise the edge answers the structured degradation
\* contract itself (modelled as: no in-flight request is created).
NewRequest ==
  /\ edge \in {"ONLINE", "DRAINING"}
  /\ slotState[active] = "ready"
  /\ inflight[active] < MaxInflight
  /\ inflight' = [inflight EXCEPT ![active] = inflight[active] + 1]
  /\ trafficToUnready' = (trafficToUnready \/ ~Ready(active))
  /\ UNCHANGED <<active, slotState, probes, switchState, target, previous,
                 switchCount, observeLeft, drainLeft, edge, gateOk,
                 stoppedDuringObserve, mailWhenBad, switchedWithoutGate,
                 fellBack, drainedClean, forcedStop, maintenanceServed>>

CompleteRequest(s) ==
  /\ inflight[s] > 0
  /\ inflight' = [inflight EXCEPT ![s] = inflight[s] - 1]
  /\ UNCHANGED <<active, slotState, probes, switchState, target, previous,
                 switchCount, observeLeft, drainLeft, edge, gateOk,
                 trafficToUnready, stoppedDuringObserve, mailWhenBad, switchedWithoutGate,
                 fellBack, drainedClean, forcedStop, maintenanceServed>>

\* A slot can fail. If it is the active one outside a switch, the edge
\* publishes MAINTENANCE in the same step: ONLINE never points at a
\* dead slot. Inside the observation window the state stays DRAINING
\* until Fallback flips back.
FailSlot(s) ==
  /\ AllowFail
  /\ slotState[s] \in {"ready", "starting", "draining"}
  /\ ~(switchState = "observing" /\ s = previous)
  /\ slotState' = [slotState EXCEPT ![s] = "failed"]
  /\ probes' = [probes EXCEPT ![s] = 0]
  /\ edge' = IF s = active /\ switchState # "observing"
             THEN "MAINTENANCE" ELSE edge
  /\ maintenanceServed' = (maintenanceServed \/
       (s = active /\ switchState # "observing"))
  /\ UNCHANGED <<active, inflight, switchState, target, previous,
                 switchCount, observeLeft, drainLeft, gateOk,
                 trafficToUnready, stoppedDuringObserve, mailWhenBad, switchedWithoutGate,
                 fellBack, drainedClean, forcedStop>>

\* Recovery from MAINTENANCE is a fresh start of the active slot with
\* the full probe count; there is no shortcut back to ONLINE.
RecoverActive ==
  /\ edge = "MAINTENANCE" /\ switchState = "idle"
  /\ slotState[active] = "failed"
  /\ slotState' = [slotState EXCEPT ![active] = "starting"]
  /\ probes' = [probes EXCEPT ![active] = 0]
  /\ UNCHANGED <<active, inflight, switchState, target, previous,
                 switchCount, observeLeft, drainLeft, edge, gateOk,
                 trafficToUnready, stoppedDuringObserve, mailWhenBad, switchedWithoutGate,
                 fellBack, drainedClean, forcedStop, maintenanceServed>>

RecoverProbe ==
  /\ edge = "MAINTENANCE" /\ slotState[active] = "starting"
  /\ probes' = [probes EXCEPT ![active] =
                  IF probes[active] < ReadyProbes
                  THEN probes[active] + 1 ELSE ReadyProbes]
  /\ slotState' = [slotState EXCEPT ![active] =
                     IF probes'[active] >= ReadyProbes
                     THEN "ready" ELSE "starting"]
  /\ edge' = IF probes'[active] >= ReadyProbes THEN "ONLINE" ELSE edge
  /\ UNCHANGED <<active, inflight, switchState, target, previous,
                 switchCount, observeLeft, drainLeft, gateOk,
                 trafficToUnready, stoppedDuringObserve, mailWhenBad, switchedWithoutGate,
                 fellBack, drainedClean, forcedStop, maintenanceServed>>

EnterDegraded ==
  /\ edge = "ONLINE" /\ switchState = "idle"
  /\ edge' = "DEGRADED_READONLY"
  /\ UNCHANGED <<active, slotState, probes, inflight, switchState, target,
                 previous, switchCount, observeLeft, drainLeft, gateOk,
                 trafficToUnready, stoppedDuringObserve, mailWhenBad, switchedWithoutGate,
                 fellBack, drainedClean, forcedStop, maintenanceServed>>

LeaveDegraded ==
  /\ edge = "DEGRADED_READONLY" /\ Ready(active)
  /\ edge' = "ONLINE"
  /\ UNCHANGED <<active, slotState, probes, inflight, switchState, target,
                 previous, switchCount, observeLeft, drainLeft, gateOk,
                 trafficToUnready, stoppedDuringObserve, mailWhenBad, switchedWithoutGate,
                 fellBack, drainedClean, forcedStop, maintenanceServed>>

\* OTP mail: only in ONLINE. An OTP issued before a drain keeps its
\* original expiry; this model has no action that extends it.
SendOtpMail ==
  /\ edge = "ONLINE" \/ MailWhenBad
  /\ mailWhenBad' = (mailWhenBad \/ BadEdge)
  /\ UNCHANGED <<active, slotState, probes, inflight, switchState, target,
                 previous, switchCount, observeLeft, drainLeft, edge,
                 gateOk, trafficToUnready, stoppedDuringObserve, switchedWithoutGate, fellBack,
                 drainedClean, forcedStop, maintenanceServed>>

Next ==
  \/ FlipGate \/ StartTarget \/ ProbeOk \/ ProbeFail \/ AbortPrepare
  \/ Switch \/ SecondSwitch \/ ObserveTick \/ CloseWindow \/ Fallback
  \/ FallbackImpossible
  \/ DrainTick \/ StopOld \/ NewRequest
  \/ \E s \in Slots : CompleteRequest(s) \/ FailSlot(s)
  \/ RecoverActive \/ RecoverProbe \/ EnterDegraded \/ LeaveDegraded
  \/ SendOtpMail

Fairness ==
  /\ WF_vars(ProbeOk) /\ WF_vars(Switch) /\ WF_vars(ObserveTick)
  /\ WF_vars(CloseWindow) /\ WF_vars(DrainTick) /\ WF_vars(StopOld)
  /\ WF_vars(Fallback) /\ WF_vars(FallbackImpossible)
  /\ WF_vars(RecoverActive) /\ WF_vars(RecoverProbe)
  /\ WF_vars(LeaveDegraded)

Spec == Init /\ [][Next]_vars /\ Fairness

TypeOK ==
  /\ active \in Slots
  /\ slotState \in [Slots -> SlotStates]
  /\ probes \in [Slots -> 0..ReadyProbes]
  /\ inflight \in [Slots -> 0..MaxInflight]
  /\ switchState \in SwitchStates
  /\ target \in Slots \cup {"none"}
  /\ previous \in Slots \cup {"none"}
  /\ edge \in EdgeStates

\* Invariants (each with its mutant).
TrafficOnlyReady == ~trafficToUnready
OldAliveDuringObserve == ~stoppedDuringObserve
  /\ (switchState = "observing" => slotState[previous] = "draining")
OneSwitchAtATime == switchCount <= 1
NoMailWhenBad == ~mailWhenBad
GateRespected == ~switchedWithoutGate
OnlineImpliesReady == edge = "ONLINE" => Ready(active)
FallbackPossible ==
  (switchState = "observing" /\ ~Ready(active)
     /\ probes[previous] >= ReadyProbes)
    => slotState[previous] = "draining"

\* Liveness (checked in SlotDrain_live.cfg, AllowFail = FALSE): a
\* started switch settles back to idle, and MAINTENANCE recovers.
SwitchSettles == switchState # "idle" ~> switchState = "idle"
MaintenanceRecovers == edge = "MAINTENANCE" ~> edge = "ONLINE"

\* Witnesses: TLC must reach each (run-tlc.sh inverts them).
W_Fallback == ~fellBack
W_DrainedClean == ~drainedClean
W_ForcedStop == ~forcedStop
W_Maintenance == ~maintenanceServed
W_Draining == edge # "DRAINING"
=============================================================================
