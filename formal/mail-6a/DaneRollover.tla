--------------------------- MODULE DaneRollover ---------------------------
(***************************************************************************)
(* Dual-TLSA DANE rollover for the Phase 6A MX hosts (blueprint section   *)
(* 9: DNSSEC + TLSA 3 1 1 on _25._tcp.<mx-host>, MTA-STS, TLS-RPT).       *)
(*                                                                         *)
(* Rotation discipline being modelled: publish the new TLSA record       *)
(* alongside the old one, wait until resolvers actually see both          *)
(* (propagation = at least the old TLSA TTL plus margin), only then      *)
(* switch each MX node to the new key, and remove the old TLSA only      *)
(* once no node serves the old key any more.  Rollback is symmetric: a   *)
(* node may switch back only while the old TLSA is still propagated.     *)
(*                                                                         *)
(* `published` is what the authoritative zone contains; `propagated` is  *)
(* what a DANE-validating sender can see.  PropagateOne moves one key    *)
(* of difference per step, in either direction, which abstracts resolver *)
(* caches expiring at different moments.  The safety property is that    *)
(* every key a node serves is visible to senders: a DANE sender must     *)
(* never be offered a key its TLSA set does not contain, because it      *)
(* will (correctly) refuse delivery.                                      *)
(*                                                                         *)
(* Mutant switches flip one guard off; mutants/*.cfg must then produce   *)
(* the named counterexample.  W_* witnesses must be reached.              *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
  EarlySwitch,  \* mutant: node switches before its TLSA propagated
  EarlyRemove   \* mutant: TLSA removed while a node still serves that key

Keys == {"old", "new"}
Nodes == {"mx1", "mx2"}

VARIABLES
  published,   \* TLSA records in the authoritative zone
  propagated,  \* TLSA records visible to DANE-validating senders
  serving,     \* per-node TLS key actually presented on port 25
  rolledBack   \* ghost witness: a node switched new -> old at least once

vars == <<published, propagated, serving, rolledBack>>

Init ==
  /\ published = {"old"}
  /\ propagated = {"old"}
  /\ serving = [n \in Nodes |-> "old"]
  /\ rolledBack = FALSE

\* Step 1 of the rollover: dual-publish.  Nothing serves the new key yet.
PublishNew ==
  /\ "new" \notin published
  /\ published' = published \cup {"new"}
  /\ UNCHANGED <<propagated, serving, rolledBack>>

\* Resolver caches converge one key at a time, additions and removals.
\* In operations this step is gated on waiting >= old TLSA TTL + margin
\* and on external DNSSEC-validated probes seeing the new set; the model
\* only requires that convergence happens before the dependent switch.
PropagateOne ==
  /\ propagated # published
  /\ \E k \in Keys :
       \/ (k \in published /\ k \notin propagated /\
           propagated' = propagated \cup {k})
       \/ (k \notin published /\ k \in propagated /\
           propagated' = propagated \ {k})
  /\ UNCHANGED <<published, serving, rolledBack>>

\* Step 2: switch one node, only to a key senders can already validate
\* AND that the zone still publishes.  The published conjunct matters:
\* after an aborted rollover removes the new TLSA, resolver caches may
\* still hold it, and switching on propagated alone would strand the
\* node on a key the zone no longer publishes (TLC counterexample in
\* the first draft of this model; see README findings).
SwitchNode(n, k) ==
  /\ serving[n] # k
  /\ ((k \in propagated /\ k \in published) \/ EarlySwitch)
  /\ serving' = [serving EXCEPT ![n] = k]
  /\ rolledBack' = (rolledBack \/ (serving[n] = "new" /\ k = "old"))
  /\ UNCHANGED <<published, propagated>>

\* Step 3: remove a TLSA record only when no node serves that key and it
\* is not the last record left.  Removal then still has to propagate;
\* senders with the old set cached keep validating the new key because
\* dual publication put it in their cache before any switch.
RemoveTLSA(k) ==
  /\ k \in published
  /\ Cardinality(published) > 1
  /\ (\A n \in Nodes : serving[n] # k) \/ EarlyRemove
  /\ published' = published \ {k}
  /\ UNCHANGED <<propagated, serving, rolledBack>>

\* Terminal state of a completed rollover: only the new key everywhere.
\* Self-loop so TLC deadlock checking stays meaningful.
Complete ==
  /\ propagated = {"new"}
  /\ \A n \in Nodes : serving[n] = "new"
  /\ UNCHANGED vars

Next ==
  \/ PublishNew
  \/ PropagateOne
  \/ RemoveTLSA("old")
  \/ RemoveTLSA("new")
  \/ Complete
  \/ \E n \in Nodes, k \in Keys : SwitchNode(n, k)

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ published \subseteq Keys
  /\ propagated \subseteq Keys
  /\ serving \in [Nodes -> Keys]
  /\ rolledBack \in BOOLEAN

\* Core DANE safety: every served key is in the sender-visible TLSA set.
ServingKeyVisible == \A n \in Nodes : serving[n] \in propagated

\* There is always at least one usable TLSA record on both sides.
TLSANeverEmpty == published # {} /\ propagated # {}

\* Dual publication really precedes any use of the new key: if a node
\* serves "new", the new record was published (and, by the invariant
\* above, propagated) first.
NewKeyPublishedFirst ==
  (\E n \in Nodes : serving[n] = "new") => "new" \in published

\* Reachability witnesses (must be reached; checked as must-violate).
W_DualPublished == propagated # {"old", "new"}
W_BothNodesNew  == ~(\A n \in Nodes : serving[n] = "new")
W_RolloverDone  == ~(propagated = {"new"} /\
                     \A n \in Nodes : serving[n] = "new")
W_Rollback      == ~rolledBack
=============================================================================
