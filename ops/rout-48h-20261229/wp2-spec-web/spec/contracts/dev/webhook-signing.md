# Webhook signing contract

Attribution: ROUT / Delplanche. Machine-readable form:
`webhook-signing.json` in this directory.

Deliveries are signed with Ed25519 over
`v1.<timestamp>.<webhook-id>.<raw-request-body>` and carry
`ROUT-Webhook-Id`, `ROUT-Webhook-Timestamp`, `ROUT-Webhook-Key-Id` and
`ROUT-Webhook-Signature` headers. Receivers verify against the public
key only, reject timestamps more than 300 seconds from their clock,
and deduplicate on the webhook id. There is no shared secret to leak.

Test vector: BLOCKED until the first signing key exists. This bundle
contains no key and no fabricated signature.
