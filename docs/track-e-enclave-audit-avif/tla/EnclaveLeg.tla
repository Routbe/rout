------------------------- MODULE EnclaveLeg -------------------------
\* ROUT owner device-enclave Leg2 challenge lifecycle (ROUT / Delplanche).
\* One challenge: issued -> signed -> verified -> consumed. Expiry can
\* kill it from any pre-verified state. No state verifies twice.
EXTENDS Naturals
VARIABLES state, verifyCount
States == {"idle", "issued", "signed", "verified", "consumed", "expired"}
Init == state = "idle" /\ verifyCount = 0
Issue == state = "idle" /\ state' = "issued" /\ UNCHANGED verifyCount
Sign == state = "issued" /\ state' = "signed" /\ UNCHANGED verifyCount
Verify == state = "signed" /\ state' = "verified" /\ verifyCount' = verifyCount + 1
Consume == state = "verified" /\ state' = "consumed" /\ UNCHANGED verifyCount
Expire == state \in {"issued", "signed"} /\ state' = "expired" /\ UNCHANGED verifyCount
Done == state \in {"consumed", "expired"} /\ UNCHANGED <<state, verifyCount>>
Next == Issue \/ Sign \/ Verify \/ Consume \/ Expire \/ Done
Spec == Init /\ [][Next]_<<state, verifyCount>>
TypeOK == state \in States /\ verifyCount \in Nat
NoDoubleVerify == verifyCount <= 1
VerifiedOnlyAfterSigned == (state = "verified") => (verifyCount = 1)
ExpiredNeverVerifies == (state = "expired") => (verifyCount = 0)
=============================================================================
