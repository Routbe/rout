-------------------------- MODULE GenesisRatchet --------------------------
(***************************************************************************)
(* ROUT Genesis ratchet + ROUT-POLICY-V2 monotone epoch / key pinning.     *)
(*                                                                         *)
(* Tiers (one-way ratchet, never a downgrade):                             *)
(*   tier 0  cross-domain genesis v0: FROST-style 2-of-3, the three legs   *)
(*           live in three distinct failure domains (GitHub OIDC, an       *)
(*           independent EU KMS/HSM, owner enclave), so no domain holds    *)
(*           >= 2 shares.  assurance_tier = cross-domain-genesis-v0,       *)
(*           hardware_claim = FALSE, validity <= 180 days (abstracted      *)
(*           as Validity ticks).                                           *)
(*   tier 1  hardware v1: 2-of-3 hardware signers; a tier-1 policy is      *)
(*           only signable/acceptable with a hardware-2of3 attestation.    *)
(*   tier 2  multi-vendor v2: 2-of-3 hardware signers spanning >= 2        *)
(*           distinct vendors; a single-vendor key set is refused.         *)
(* Epochs 1..4 in the checked models: 1 = genesis tier 0, 2 = tier 1,      *)
(* 3 = tier 2, 4 = tier-2 key rotation (new pinned key set, same tier).    *)
(* Every epoch is a ROUT-POLICY-V2 object: monotone policy_epoch,          *)
(* prev-anchor chain, checkpoint (log) binding, hybrid AND signatures     *)
(* abstracted as a 2-of-3 quorum of the currently pinned key set, fixed    *)
(* algorithm pair (a V1 / single-signature downgrade is unparseable in     *)
(* the wire format and therefore not a proposal in this model).            *)
(*                                                                         *)
(* Adversary / environment, all checked simultaneously:                    *)
(*   - exactly 1 of the 3 signer slots is compromised (s1).  It signs      *)
(*     anything: downgrades, forks, expired policies, attacker key sets,   *)
(*     and it double-signs two contents for one epoch.  The two honest     *)
(*     signers sign at most one content per epoch and only content that    *)
(*     satisfies the signer policy (ratchet, attestation, vendor/domain    *)
(*     diversity, pinned successor key set, unexpired).                    *)
(*   - network delay / drop / replay: one in-flight slot per verifier; a   *)
(*     policy may sit in flight, be dropped, be re-sent (fetch from the    *)
(*     log), or be replayed after acceptance (current/previous epoch;      *)
(*     older replays hit the same monotone-epoch guard).                   *)
(*   - verifier restart: volatile state (in-flight slot, up/down) is      *)
(*     lost and the clock may return offset; persistent state (accepted    *)
(*     epoch, tier, pinned key set, history = checkpoint chain) survives.  *)
(*   - clock drift: each verifier clock is offset by at most Drift ticks   *)
(*     from real time; expiry is judged on the local clock, fail-closed.   *)
(*                                                                         *)
(* Why a log: 2-of-3 with 1 Byzantine signer does NOT by itself prevent    *)
(* equivocation -- {compromised, honest A} can quorum-sign content X for   *)
(* an epoch while {compromised, honest B} quorum-signs content Y for the   *)
(* same epoch.  Split-view freedom therefore rests on the linearizable    *)
(* append-only checkpoint log (C2SP-style witness checkpoint +            *)
(* consistency proof in the real system): a policy is acceptable only     *)
(* once appended, appends happen only at tip+1, and a verifier's accepted *)
(* history must be a prefix of the log.  The NoLogUniqueness mutant       *)
(* removes exactly that and TLC finds the split view, which is the point: *)
(* the log is load-bearing, not decoration.                                *)
(*                                                                         *)
(* Catch-up: a verifier that was offline may accept epoch e > accepted+1   *)
(* directly from the log (consistency proof over the skipped entries),    *)
(* but never across more than one tier step: tier 0 -> tier 2 in one      *)
(* accept is refused, the tier-1 attestation epoch must be accepted       *)
(* first.  An expired intermediate policy therefore cannot be skipped     *)
(* over a tier boundary; that is a deliberate fail-closed liveness limit, *)
(* documented in README.md, not hidden.                                    *)
(*                                                                         *)
(* Abstraction limits (honest): signatures are unforgeable quorum sets,    *)
(* hashes/anchors are content identity (epoch, variant), issued_at is     *)
(* abstracted to the model start (one shared validity horizon, stricter   *)
(* than per-epoch windows), checkpoint size/root is the log prefix.       *)
(* Crypto soundness, FROST/ML-DSA correctness and wire parsing are        *)
(* proved elsewhere (Tamarin / Kani / KATs); this spec proves the state machine. *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
  Nodes,                      \* verifier set, e.g. {n1, n2}
  MaxEpoch,                   \* last modelled epoch (4)
  MaxNow,                     \* real-time horizon in ticks
  Validity,                   \* policy validity window in ticks
  Drift,                      \* max |verifier clock - real time|
  EnforceRatchet,             \* FALSE only in the NoRatchet mutant
  EnforceEpochMonotone,       \* FALSE only in the NoEpochMonotone mutant
  EnforceLogUniqueness,       \* FALSE only in the NoLogUniqueness mutant
  EnforcePinning,             \* FALSE only in the NoPinning mutant
  EnforceVendorDiversity,     \* FALSE only in the NoVendorDiversity mutant
  EnforceExpiry,              \* FALSE only in the NoExpiry mutant
  EnforceCheckpointBinding,   \* FALSE only in the NoCheckpointBinding mutant
  AttackMode,                 \* 0 = no adversary variant, 1 = fork only,
                              \* 2 = all adversary shapes (faults/mutants),
                              \* 3 = single-vendor shape only (mutant)
  MaxAttackEpoch              \* adversary variant only up to this epoch

ASSUME MaxEpoch >= 2 /\ Drift >= 0 /\ Validity >= 1

Signers == {"s1", "s2", "s3"}
Compromised == "s1"           \* exactly 1 of 3 signer slots
Honest == Signers \ {Compromised}
Epochs == 1..MaxEpoch
Variants == {0, 1}            \* two competing contents per epoch

\* Tier schedule of the ratchet: epoch 1 genesis v0, 2 hardware v1,
\* 3 multi-vendor v2, >= 4 tier-2 rotation / policy update.
ExpectedTier(e) == IF e = 1 THEN 0 ELSE IF e = 2 THEN 1 ELSE 2
\* Pinned key set installed by epoch e (abstract id).  10 = single-vendor
\* tier-2 set, 11 = attacker-generated set; neither is ever authorized.
DefaultKeySet(e) == e
SingleVendorKeySet == 10
AttackerKeySet == 11
AuthorizedKeySet(ks) == ks \in Epochs
DomainDiverse(ks) == ks = 1          \* v0: 3 legs, 3 domains, none >= 2
HardwareKeySet(ks) == ks \in {2, 3, 4}
VendorDiverse(ks) == ks \in {3, 4}   \* v2: >= 2 distinct vendors
IssuedAt(e) == 0                      \* abstract issue tick (model start)
ExpiresAt(e) == IssuedAt(e) + Validity
Quorum(sigs) == Cardinality(sigs) >= 2

VARIABLES
  now,                \* real time, 0..MaxNow
  tip,                \* log tip epoch, 0..MaxEpoch
  loggedVars,         \* [Epochs -> SUBSET Variants] contents in the log
  propTier,           \* [Epochs x Variants -> -1..2]
  propKeySet,         \* [Epochs x Variants -> 0..11]
  propHw,             \* [Epochs x Variants -> BOOLEAN] hw-2of3 attested
  propSigs,           \* [Epochs x Variants -> SUBSET Signers] pinned-set sigs
  nodeEpoch,          \* [Nodes -> 0..MaxEpoch] persistent
  nodeTier,           \* [Nodes -> -1..2] persistent, ratchet latch
  nodePin,            \* [Nodes -> 0..11] persistent pinned key set, 0 = none
  nodeHist,           \* [Nodes x Epochs -> -1..1] accepted content/checkpoint
  nodeUp,             \* [Nodes -> BOOLEAN] volatile
  nodeOffset,         \* [Nodes -> -Drift..Drift] volatile clock offset
  inFlightEpoch,      \* [Nodes -> 0..MaxEpoch] volatile, 0 = empty slot
  inFlightVar,        \* [Nodes -> Variants] volatile
  rejReplay, rejExpired, rejDowngrade, rejFork,
  droppedEver

vars == <<now, tip, loggedVars, propTier, propKeySet,
          propHw, propSigs, nodeEpoch, nodeTier,
          nodePin, nodeHist, nodeUp, nodeOffset, inFlightEpoch, inFlightVar,
          rejReplay, rejExpired, rejDowngrade,
          rejFork, droppedEver>>

PropExists(e, v) == propTier[<<e, v>>] # -1
SelfQuorum(e, v) == propKeySet[<<e, v>>] = AttackerKeySet
TipTier == IF tip = 0 THEN -1
           ELSE LET v == CHOOSE x \in loggedVars[tip] : TRUE
                IN propTier[<<tip, v>>]
Symmetry == Permutations(Nodes)
\* State quotient for the safety models: the rej*/droppedEver witness
\* flags record history but never influence enabledness or the next
\* value of any other variable, and inFlightVar is stale when the slot
\* is empty.  Excluding/normalizing them is therefore an exact quotient
\* for every invariant that does not mention the flags.  Witness runs
\* (run-tlc.sh) do not use this view.
AtMostOneDown == Cardinality({n \in Nodes : ~nodeUp[n]}) <= 1
NormSigs == [q \in Epochs \X Variants |->
               IF q[1] < tip
               THEN IF Quorum(propSigs[q]) THEN {"s2", "s3"} ELSE {}
               ELSE propSigs[q]]
NormFlightVar == [n \in Nodes |-> IF inFlightEpoch[n] = 0 THEN 0
                                    ELSE inFlightVar[n]]
ViewMain == <<tip, loggedVars, propTier, propKeySet, propHw, NormSigs,
              nodeEpoch, nodeTier, nodePin, nodeHist, nodeUp,
              inFlightEpoch, NormFlightVar>>
ViewFaults == <<now, tip, loggedVars, propTier, propKeySet, propHw,
                NormSigs, nodeEpoch, nodeTier, nodePin, nodeHist, nodeUp,
                nodeOffset, inFlightEpoch, NormFlightVar>>

TypeOK ==
  /\ now \in 0..MaxNow
  /\ tip \in 0..MaxEpoch
  /\ loggedVars \in [Epochs -> SUBSET Variants]
  /\ propTier \in [Epochs \X Variants -> -1..2]
  /\ propKeySet \in [Epochs \X Variants -> 0..11]
  /\ propHw \in [Epochs \X Variants -> BOOLEAN]
  /\ propSigs \in [Epochs \X Variants -> SUBSET Signers]
  /\ nodeEpoch \in [Nodes -> 0..MaxEpoch]
  /\ nodeTier \in [Nodes -> -1..2]
  /\ nodePin \in [Nodes -> 0..11]
  /\ nodeHist \in [Nodes \X Epochs -> -1..1]
  /\ nodeUp \in [Nodes -> BOOLEAN]
  /\ nodeOffset \in [Nodes -> -Drift..Drift]
  /\ inFlightEpoch \in [Nodes -> 0..MaxEpoch]
  /\ inFlightVar \in [Nodes -> Variants]
  /\ rejReplay \in BOOLEAN /\ rejExpired \in BOOLEAN
  /\ rejDowngrade \in BOOLEAN
  /\ rejFork \in BOOLEAN /\ droppedEver \in BOOLEAN

Init ==
  /\ now = 0 /\ tip = 0
  /\ loggedVars = [e \in Epochs |-> {}]
  /\ propTier = [p \in Epochs \X Variants |-> -1]
  /\ propKeySet = [p \in Epochs \X Variants |-> 0]
  /\ propHw = [p \in Epochs \X Variants |-> FALSE]
  /\ propSigs = [p \in Epochs \X Variants |-> {}]
  /\ nodeEpoch = [n \in Nodes |-> 0]
  /\ nodeTier = [n \in Nodes |-> -1]
  /\ nodePin = [n \in Nodes |-> 0]
  /\ nodeHist = [q \in Nodes \X Epochs |-> -1]
  /\ nodeUp = [n \in Nodes |-> TRUE]
  /\ nodeOffset = [n \in Nodes |-> 0]
  /\ inFlightEpoch = [n \in Nodes |-> 0]
  /\ inFlightVar = [n \in Nodes |-> 0]
  /\ rejReplay = FALSE /\ rejExpired = FALSE /\ rejDowngrade = FALSE
  /\ rejFork = FALSE /\ droppedEver = FALSE

(***************************************************************************)
(* Proposal creation.  Anyone (incl. the adversary) may publish a content  *)
(* for the next epoch: the scheduled tier, or one tier below it (a        *)
(* downgrade attempt), with the default successor key set, a              *)
(* single-vendor set, or an attacker set (which the attacker can          *)
(* self-sign with a quorum of its own new keys), with or without the      *)
(* hardware attestation.  Publication alone authorizes nothing.           *)
(***************************************************************************)
Create(e, v, tier, ks, hw) ==
  /\ e = tip + 1
  /\ ~PropExists(e, v)
  /\ (v = 1 => PropExists(e, 0) /\ AttackMode >= 1 /\ e <= MaxAttackEpoch)
  /\ (v = 1 /\ AttackMode = 1 =>
        tier = ExpectedTier(e) /\ ks = DefaultKeySet(e)
          /\ hw = (tier >= 1))
  /\ (v = 1 /\ AttackMode = 3 =>
        tier = 2 /\ ks = SingleVendorKeySet /\ hw)
  /\ tier \in {ExpectedTier(e), ExpectedTier(e) - 1}
  /\ tier >= 0
  /\ ks \in {DefaultKeySet(e), SingleVendorKeySet, AttackerKeySet}
  /\ (v = 0 => tier = ExpectedTier(e) /\ ks = DefaultKeySet(e)
        /\ hw = (tier >= 1))
  /\ (v = 1 =>
        \/ (tier = ExpectedTier(e) /\ ks = DefaultKeySet(e)
              /\ hw = (tier >= 1))                       \* fork content
        \/ (tier = ExpectedTier(e) - 1 /\ ks = DefaultKeySet(e)
              /\ hw = (tier >= 1))                       \* downgrade
        \/ (tier = 2 /\ ks = SingleVendorKeySet /\ hw)  \* single-vendor
        \/ (tier = ExpectedTier(e) /\ ks = AttackerKeySet
              /\ hw = (tier >= 1))                       \* attacker keys
        \/ (tier = ExpectedTier(e) /\ tier >= 1
              /\ ks = DefaultKeySet(e) /\ ~hw))          \* no hw attestation
  /\ propTier' = [propTier EXCEPT ![<<e, v>>] = tier]
  /\ propKeySet' = [propKeySet EXCEPT ![<<e, v>>] = ks]
  /\ propHw' = [propHw EXCEPT ![<<e, v>>] = hw]
  /\ UNCHANGED <<now, tip, loggedVars, propSigs,
                 nodeEpoch, nodeTier, nodePin, nodeHist, nodeUp, nodeOffset,
                 inFlightEpoch, inFlightVar, rejReplay,
                 rejExpired, rejDowngrade, rejFork,
                 droppedEver>>

\* Signer policy for an honest signer.  Each Enforce* flag is the rule
\* itself; a mutant removes the rule at signer, log and verifier together,
\* which is what "the protection is switched off" means for that rule.
HonestSignable(e, v) ==
  /\ PropExists(e, v)
  /\ e = tip + 1
  /\ (EnforceRatchet => propTier[<<e, v>>] = ExpectedTier(e))
  /\ (~EnforceRatchet => propTier[<<e, v>>] >= 0)
  /\ propTier[<<e, v>>] >= TipTier \/ ~EnforceRatchet
  /\ propKeySet[<<e, v>>] = DefaultKeySet(e)
        \/ (~EnforceVendorDiversity
            /\ propKeySet[<<e, v>>] = SingleVendorKeySet)
  /\ (propTier[<<e, v>>] >= 1 => propHw[<<e, v>>])
  /\ (propTier[<<e, v>>] = 0 => DomainDiverse(propKeySet[<<e, v>>])
        \/ propKeySet[<<e, v>>] = DefaultKeySet(e))
  /\ (propTier[<<e, v>>] = 2 /\ EnforceVendorDiversity
        => VendorDiverse(propKeySet[<<e, v>>]))
  /\ now <= ExpiresAt(e)

HonestSign(s, e, v) ==
  /\ s \in Honest
  /\ HonestSignable(e, v)
  /\ \A v2 \in Variants : v2 # v => s \notin propSigs[<<e, v2>>]  \* single-sign
  /\ s \notin propSigs[<<e, v>>]
  /\ ~Quorum(propSigs[<<e, v>>])
  /\ (v = 0 \/ Quorum(propSigs[<<e, 0>>]))
  /\ propSigs' = [propSigs EXCEPT ![<<e, v>>] = @ \cup {s}]
  /\ UNCHANGED <<now, tip, loggedVars, propTier,
                 propKeySet, propHw, nodeEpoch, nodeTier,
                 nodePin, nodeHist, nodeUp, nodeOffset, inFlightEpoch, inFlightVar,
                 rejReplay, rejExpired,
                 rejDowngrade, rejFork,
                 droppedEver>>

\* The compromised signer signs anything, incl. both variants (double-sign),
\* downgrades, expired and attacker-key contents.  It is 1 of 3, so alone
\* it never reaches quorum.
CompromisedSign(e, v) ==
  /\ e = tip + 1
  /\ PropExists(e, v)
  /\ Compromised \notin propSigs[<<e, v>>]
  /\ ~Quorum(propSigs[<<e, v>>])
  /\ propSigs' = [propSigs EXCEPT ![<<e, v>>] = @ \cup {Compromised}]
  /\ UNCHANGED <<now, tip, loggedVars, propTier,
                 propKeySet, propHw, nodeEpoch,
                 nodeTier, nodePin, nodeHist, nodeUp, nodeOffset, inFlightEpoch, inFlightVar,
                 rejReplay, rejExpired,
                 rejDowngrade, rejFork,
                 droppedEver>>

(***************************************************************************)
(* Log append (checkpoint).  Only tip+1, only with a quorum of the        *)
(* authorizing (currently pinned) key set -- a self-signed rotation by    *)
(* the new keys does not count unless pinning is switched off -- and      *)
(* never below the tip tier while the ratchet is enforced.                *)
(***************************************************************************)
AppendLog(e, v) ==
  /\ PropExists(e, v)
  /\ e = tip + 1
  /\ Quorum(propSigs[<<e, v>>])
        \/ (~EnforcePinning /\ SelfQuorum(e, v))
  /\ (EnforceRatchet => propTier[<<e, v>>] >= TipTier)
  /\ loggedVars' = [loggedVars EXCEPT ![e] = @ \cup {v}]
  /\ tip' = e
  /\ UNCHANGED <<now, propTier, propKeySet, propHw, propSigs,
                 nodeEpoch, nodeTier, nodePin,
                 nodeHist, nodeUp, nodeOffset, inFlightEpoch, inFlightVar,
                 rejReplay, rejExpired, rejDowngrade,
                 rejFork, droppedEver>>

\* Mutant-only fork append: a second, different content for an already
\* logged epoch also enters "the log" (equivocating witness set).  With
\* log uniqueness enforced this action is disabled.
ForkAppend(e, v) ==
  /\ ~EnforceLogUniqueness
  /\ PropExists(e, v)
  /\ e <= tip
  /\ v \notin loggedVars[e]
  /\ loggedVars[e] # {}
  /\ Quorum(propSigs[<<e, v>>])
  /\ loggedVars' = [loggedVars EXCEPT ![e] = @ \cup {v}]
  /\ UNCHANGED <<now, tip, propTier, propKeySet,
                 propHw, propSigs, nodeEpoch,
                 nodeTier, nodePin, nodeHist, nodeUp, nodeOffset, inFlightEpoch, inFlightVar,
                 rejReplay, rejExpired,
                 rejDowngrade, rejFork,
                 droppedEver>>

(***************************************************************************)
(* Network: send (incl. adversary replay of any published content and     *)
(* re-fetch of a logged content after a drop), drop, deliver.             *)
(***************************************************************************)
Send(n, e, v) ==
  /\ PropExists(e, v)
  /\ (v = 1 \/ v \in loggedVars[e])
  /\ nodeUp[n]
  /\ e >= nodeEpoch[n] - 1 \/ e = tip
  /\ inFlightEpoch[n] = 0
  /\ inFlightEpoch' = [inFlightEpoch EXCEPT ![n] = e]
  /\ inFlightVar' = [inFlightVar EXCEPT ![n] = v]
  /\ UNCHANGED <<now, tip, loggedVars, propTier,
                 propKeySet, propHw, propSigs,
                 nodeEpoch, nodeTier, nodePin, nodeHist, nodeUp, nodeOffset,
                 rejReplay, rejExpired,
                 rejDowngrade, rejFork,
                 droppedEver>>

Drop(n, e, v) ==
  /\ inFlightEpoch[n] = e /\ inFlightVar[n] = v
  /\ inFlightEpoch' = [inFlightEpoch EXCEPT ![n] = 0]
  /\ droppedEver' = TRUE
  /\ UNCHANGED <<now, tip, loggedVars, propTier,
                 propKeySet, propHw, propSigs,
                 nodeEpoch, nodeTier, nodePin, nodeHist, nodeUp, nodeOffset,
                 inFlightVar, rejReplay, rejExpired,
                 rejDowngrade, rejFork>>

LocalNow(n) == now + nodeOffset[n]

\* Verifier accept rule (ROUT-POLICY-V2 monotone store).  All of:
\* checkpoint/log binding, quorum of the authorizing pinned set (or
\* genesis bootstrap), monotone epoch (exact re-delivery is idempotent
\* and handled by Reject-as-noop below, never a state change), no tier
\* downgrade, at most one tier step, hardware attestation for tier >= 1,
\* domain diversity at genesis, vendor diversity at tier 2, pinned
\* successor key set, unexpired on the local (drifted) clock.
Acceptable(n, e, v) ==
  /\ nodeUp[n]
  /\ PropExists(e, v)
  /\ (EnforceCheckpointBinding => v \in loggedVars[e])
  /\ Quorum(propSigs[<<e, v>>])
        \/ (~EnforcePinning /\ SelfQuorum(e, v))
  /\ (EnforceEpochMonotone => e > nodeEpoch[n])
  /\ (~EnforceEpochMonotone => e # nodeEpoch[n])
  /\ (EnforceRatchet => propTier[<<e, v>>] >= nodeTier[n])
  /\ propTier[<<e, v>>] <= nodeTier[n] + 1
  /\ (propTier[<<e, v>>] >= 1 => propHw[<<e, v>>])
  /\ (e = 1 => DomainDiverse(propKeySet[<<e, v>>]))
  /\ (propTier[<<e, v>>] = 2 /\ EnforceVendorDiversity
        => VendorDiverse(propKeySet[<<e, v>>]))
  /\ (EnforcePinning => propKeySet[<<e, v>>] # AttackerKeySet)
  /\ (EnforceExpiry =>
        /\ LocalNow(n) <= ExpiresAt(e)
        /\ LocalNow(n) + Drift >= IssuedAt(e))

Accept(n, e, v) ==
  /\ inFlightEpoch[n] = e /\ inFlightVar[n] = v
  /\ Acceptable(n, e, v)
  /\ inFlightEpoch' = [inFlightEpoch EXCEPT ![n] = 0]
  /\ nodeEpoch' = [nodeEpoch EXCEPT ![n] = e]
  /\ nodeTier' = [nodeTier EXCEPT ![n] = propTier[<<e, v>>]]
  /\ nodePin' = [nodePin EXCEPT ![n] = propKeySet[<<e, v>>]]
  /\ nodeHist' = [nodeHist EXCEPT ![<<n, e>>] = v]
  /\ UNCHANGED <<now, tip, loggedVars, propTier,
                 propKeySet, propHw, propSigs,
                 nodeUp, nodeOffset, inFlightVar, rejReplay, rejExpired,
                 rejDowngrade, rejFork, droppedEver>>

\* Delivery that fails the accept rule: rejected, no persistent change.
\* The flags record which attack was actually exercised (witnesses), so a
\* passing safety run cannot be vacuous about replays/forks/expiry.
Reject(n, e, v) ==
  /\ inFlightEpoch[n] = e /\ inFlightVar[n] = v
  /\ ~Acceptable(n, e, v)
  /\ inFlightEpoch' = [inFlightEpoch EXCEPT ![n] = 0]
  /\ rejReplay' = (rejReplay \/ e <= nodeEpoch[n])
  /\ rejExpired' = (rejExpired \/ LocalNow(n) > ExpiresAt(e))
  /\ rejDowngrade' = (rejDowngrade \/ propTier[<<e, v>>] < nodeTier[n])
  /\ rejFork' = (rejFork
        \/ (loggedVars[e] # {} /\ v \notin loggedVars[e]))
  /\ UNCHANGED <<now, tip, loggedVars, propTier,
                 propKeySet, propHw, propSigs,
                 nodeEpoch, nodeTier, nodePin, nodeHist, nodeUp, nodeOffset,
                 inFlightVar, droppedEver>>

Tick ==
  /\ now < MaxNow
  /\ now' = now + 1
  /\ UNCHANGED <<tip, loggedVars, propTier, propKeySet,
                 propHw, propSigs, nodeEpoch,
                 nodeTier, nodePin, nodeHist, nodeUp, nodeOffset, inFlightEpoch, inFlightVar,
                 rejReplay, rejExpired,
                 rejDowngrade, rejFork,
                 droppedEver>>


\* Restart: volatile state (in-flight slot, up/down) is lost and the
\* clock may come back offset by up to Drift; persistent
\* epoch/tier/pin/history survive.  A restart can therefore never
\* resurrect a retired key or an old epoch.
Restart(n, off) ==
  /\ off \in -Drift..Drift
  /\ nodeUp' = [nodeUp EXCEPT ![n] = ~@]
  /\ nodeOffset' = [nodeOffset EXCEPT ![n] = off]
  /\ inFlightEpoch' = [inFlightEpoch EXCEPT ![n] = 0]
  /\ UNCHANGED <<now, tip, loggedVars, propTier, propKeySet, propHw,
                 propSigs, nodeEpoch, nodeTier, nodePin, nodeHist,
                 inFlightVar, rejReplay, rejExpired, rejDowngrade, rejFork,
                 droppedEver>>

Next ==
  \/ \E e \in Epochs, v \in Variants, tier \in 0..2, ks \in 0..11,
        hw \in BOOLEAN : Create(e, v, tier, ks, hw)
  \/ \E s \in Honest, e \in Epochs, v \in Variants : HonestSign(s, e, v)
  \/ \E e \in Epochs, v \in Variants : CompromisedSign(e, v)
  \/ \E e \in Epochs, v \in Variants : AppendLog(e, v)
  \/ \E e \in Epochs, v \in Variants : ForkAppend(e, v)
  \/ \E n \in Nodes, e \in Epochs, v \in Variants : Send(n, e, v)
  \/ \E n \in Nodes, e \in Epochs, v \in Variants : Drop(n, e, v)
  \/ \E n \in Nodes, e \in Epochs, v \in Variants : Accept(n, e, v)
  \/ \E n \in Nodes, e \in Epochs, v \in Variants : Reject(n, e, v)
  \/ Tick
  \/ \E n \in Nodes, off \in -Drift..Drift : Restart(n, off)

Spec == Init /\ [][Next]_vars

\* Progress actions for liveness.  Fairness assumptions, stated plainly:
\* the scheduled content is eventually published, honest signers
\* eventually sign it (they coordinate on the scheduled content first;
\* an adversary variant only collects an honest signature after the
\* scheduled quorum exists, which is exactly the equivocation window),
\* a quorum content is eventually appended, a verifier eventually
\* processes its inbox (rejecting junk), comes back up after a restart,
\* and -- strong fairness, because junk can repeatedly occupy the slot
\* -- eventually fetches and accepts the logged policy it needs
\* (fair-lossy channel with re-fetch from the log).
CreateScheduled ==
  \E e \in Epochs :
    Create(e, 0, ExpectedTier(e), DefaultKeySet(e), ExpectedTier(e) >= 1)
HonestSignAny ==
  \E s \in Honest, e \in Epochs, v \in Variants : HonestSign(s, e, v)
AppendAny ==
  \E e \in Epochs, v \in Variants : AppendLog(e, v)
RejectNode(n) ==
  \E e \in Epochs, v \in Variants : Reject(n, e, v)
RestartUpNode(n) ==
  \E off \in -Drift..Drift : (~nodeUp[n] /\ Restart(n, off))
SendGoodNode(n) ==
  \E e \in Epochs, v \in Variants :
    e = nodeEpoch[n] + 1 /\ v \in loggedVars[e] /\ Send(n, e, v)
AcceptNode(n) ==
  \E e \in Epochs, v \in Variants : Accept(n, e, v)

SpecLive == Init /\ [][Next]_vars
  /\ WF_vars(CreateScheduled) /\ WF_vars(HonestSignAny)
  /\ WF_vars(AppendAny)
  /\ \A n \in Nodes :
       /\ WF_vars(RejectNode(n)) /\ WF_vars(RestartUpNode(n))
       /\ SF_vars(SendGoodNode(n)) /\ SF_vars(AcceptNode(n))

(***************************************************************************)
(* Invariants.                                                             *)
(***************************************************************************)

\* No downgrade: a verifier's tier latch and the log tip tier never fall
\* below the tier of any epoch they have passed, and tier >= 1 is only
\* ever reached on a hardware-attested content, tier 2 only on a
\* vendor-diverse key set, genesis only on a domain-diverse key set.
NoDowngrade ==
  /\ \A n \in Nodes : nodeEpoch[n] > 0 =>
        nodeTier[n] >= ExpectedTier(nodeEpoch[n])
  /\ tip > 0 => TipTier >= ExpectedTier(tip)

HardwareTierAttested ==
  \A n \in Nodes, e \in Epochs :
    nodeHist[<<n, e>>] # -1 /\ propTier[<<e, nodeHist[<<n, e>>]>>] >= 1
      => propHw[<<e, nodeHist[<<n, e>>]>>]

VendorDiversity ==
  \A n \in Nodes : nodeTier[n] = 2 => VendorDiverse(nodePin[n])

GenesisDomainDiversity ==
  \A n \in Nodes, v \in Variants :
    nodeHist[<<n, 1>>] = v => DomainDiverse(propKeySet[<<1, v>>])

\* No rollback / no split view: accepted histories agree wherever both
\* verifiers have accepted an epoch, and every accepted content is the
\* logged content for that epoch (checkpoint prefix consistency).
NoSplitView ==
  \A n, m \in Nodes, e \in Epochs :
    nodeHist[<<n, e>>] # -1 /\ nodeHist[<<m, e>>] # -1
      => nodeHist[<<n, e>>] = nodeHist[<<m, e>>]

CheckpointPrefix ==
  \A n \in Nodes, e \in Epochs :
    nodeHist[<<n, e>>] # -1 => nodeHist[<<n, e>>] \in loggedVars[e]

LogUniqueness ==
  \A e \in Epochs : Cardinality(loggedVars[e]) <= 1

\* Key pinning: the pinned set is always an authorized successor set, and
\* every accepted epoch was quorum-signed by the authorizing set, which
\* with 1 compromised slot means at least one honest signer approved it.
PinnedKeySetAuthorized ==
  \A n \in Nodes : nodePin[n] # 0 => AuthorizedKeySet(nodePin[n])

QuorumHonest ==
  \A n \in Nodes, e \in Epochs :
    nodeHist[<<n, e>>] # -1 =>
      /\ Quorum(propSigs[<<e, nodeHist[<<n, e>>]>>])
      /\ propSigs[<<e, nodeHist[<<n, e>>]>>] \cap Honest # {}

\* Expiry under drift: an accept happens at most Drift ticks after real
\* expiry (local clock behind) and never before issue minus Drift.
NoExpiredAccept ==
  [][\A n \in Nodes :
       nodeEpoch'[n] # nodeEpoch[n]
         => now <= ExpiresAt(nodeEpoch'[n]) + Drift]_vars

\* Retired keys never resurrect: once a verifier pins epoch e's set, its
\* accepted epoch (hence its pin) can only move forward.  Stated as an
\* action property below; the state form is pin = accepted epoch's set.
PinMatchesEpoch ==
  \A n \in Nodes :
    nodeEpoch[n] > 0 =>
      nodePin[n] = propKeySet[<<nodeEpoch[n], nodeHist[<<n, nodeEpoch[n]>>]>>]

(***************************************************************************)
(* Action properties (checked as PROPERTIES).                              *)
(***************************************************************************)
EpochNeverDecreases ==
  [][\A n \in Nodes : nodeEpoch'[n] >= nodeEpoch[n]]_vars

TierNeverDecreases ==
  [][\A n \in Nodes : nodeTier'[n] >= nodeTier[n]]_vars

TipNeverDecreases == [][tip' >= tip]_vars

\* Liveness (SpecLive only): every verifier eventually reaches tier 2 and
\* the final modelled epoch -- no deadlock on the ratchet path under the
\* fairness assumptions stated above.  Checked only in the live
\* model, whose Validity exceeds the time horizon; with a short validity
\* a verifier offline across a tier boundary fails closed instead (see
\* README), so no liveness is claimed there.
RatchetCompletes ==
  <>(\A n \in Nodes : nodeTier[n] = 2 /\ nodeEpoch[n] = MaxEpoch)

(***************************************************************************)
(* Reachability witnesses W_*: each is the negation of an interesting     *)
(* situation; run-tlc.sh requires TLC to violate each one, proving the    *)
(* safety passes above are not vacuous.                                    *)
(***************************************************************************)
W_Tier1Reached == ~(\E n \in Nodes : nodeTier[n] >= 1)
W_Tier2Reached == ~(\E n \in Nodes : nodeTier[n] = 2)
W_RotationReached == ~(\E n \in Nodes : nodeEpoch[n] = MaxEpoch)
W_ReplayRejected == ~rejReplay
W_ExpiredRejected == ~rejExpired
W_DowngradeRejected == ~rejDowngrade
W_ForkRejected == ~rejFork
W_RestartAfterAccept == ~(\E n \in Nodes : ~nodeUp[n] /\ nodeEpoch[n] > 0)
W_CatchUpJump == ~(\E n \in Nodes, e \in Epochs : nodeHist[<<n, e>>] = -1 /\ nodeEpoch[n] > e /\ e > 1)
W_DriftAccept == ~(\E n \in Nodes : nodeOffset[n] # 0 /\ nodeEpoch[n] > 0)
W_DropExercised == ~droppedEver
W_CompromisedDoubleSigned ==
  ~(\E e \in Epochs :
      Compromised \in propSigs[<<e, 0>>]
        /\ Compromised \in propSigs[<<e, 1>>])

=============================================================================
