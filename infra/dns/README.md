# DNS-as-code + DANE rollover

`zone.rout.be.json` is the desired TLSA state; `infra/scripts/dane_rollover.py`
is the controller. It implements the transitions proven in
`formal/mail-6a/DaneRollover.tla` (PR #75) — dual-publish, propagation
gate (old TTL + margin and two independent probes), switch only to a
published **and** propagated key, remove only when unserved and the set
stays non-empty — and checks the model invariants after every step.

Nothing here touches live DNS. Hashes in the zone file are placeholders
until the 6A MX hosts exist, and the controller refuses to plan on
placeholders rather than inventing records. `plan` is read-only;
`apply` requires `--execute` plus `DANE_EXECUTE_CONFIRM=yes` and an
operator-configured HTTPS provider endpoint (Infomaniak/deSEC
multi-signer wiring is a cutover step with its own akkoord).

Browsers do not enforce DANE for HTTPS; the `_443` record serves
DANE-validating clients and is labelled as such, never oversold.
