# Phase 6A mail IPC contracts (IPC-A…D) + policy-verdict token

Schema freeze for blueprint §5 (phase 6A-0, before any mail code).
These JSON Schemas are the contract; the wire encoding in the Rust
processes will be length-prefixed frames carrying deterministic CBOR
with the same field sets (blueprint §5: no free-form JSON in the hot
path). A field that is not in the schema does not exist on the wire:
every object schema is `additionalProperties: false`, and CI
(`.github/workflows/mail-ipc-schemas.yml`, `validate.py`) fails if
that ever stops being true or if a negative example starts passing.

| Contract | Direction | Schema |
|---|---|---|
| IPC-A | edge → policy | `schemas/ipc-a-session-event.schema.json` |
| IPC-A′ | policy → edge | `schemas/ipc-a-verdict.schema.json` |
| IPC-B | policy → crypto | `schemas/ipc-b-accepted-message.schema.json` |
| IPC-C | crypto → signer | `schemas/ipc-c-signing-request.schema.json` |
| IPC-C′ | signer → crypto | `schemas/ipc-c-signing-response.schema.json` |
| IPC-D | crypto → KumoMTA | `schemas/ipc-d-delivery.schema.json` |
| token | policy mints, crypto/KumoMTA verify | `schemas/policy-verdict-token.schema.json` |

Common rules (blueprint §5, restated as schema obligations):

- Unix sockets only, peer authentication via `SO_PEERCRED`, minimal
  socket file permissions, no TCP listeners for IPC.
- Every message carries `v: 1`, a `type` discriminator, edge-generated
  `session_id` + `message_id` (UUIDv7, internal — never the
  `Message-ID` header), a per-session `seq`, and `deadline_unix_ms`
  inside the SMTP session timeout. Unknown `v` or `type` = refuse,
  no silent compatibility.
- Message bytes never travel inline: memfd fd-passing or streamed
  frames, bound by `total_bytes` + `sha256` in the metadata message.
  Hard cap 25 MiB in the schema; a larger `DATA` is `reject_550`
  (`message_too_large`) before IPC-B exists.
- Idempotency: a retry with the same `message_id` must not deliver,
  sign or bounce-process twice. KumoMTA acceptance (IPC-D) is the
  commit point; before it everything aborts with `451`.
- No secrets over IPC: the signer returns signatures/tokens, never
  keys; policy returns routing verdicts, never user records. Logs at
  IPC boundaries carry ids, verdicts, sizes and timing only.
- IPC decoders are fuzz targets (blueprint §10.2): each process parses
  input from a possibly compromised neighbour.

Per-contract notes:

- **IPC-A** peer/TLS fields are claims by the edge. A compromised
  edge can lie about them; policy rate-limiting on peer IP/ASN is
  exactly as strong as the edge (blueprint §5). `data` metadata is
  required on `data_end`, `rcpt_to` on `rcpt` (schema `allOf`).
- **IPC-A′** has no free-text field on purpose: `text_code` is an
  enum, so verdict wording cannot leak alias existence or policy
  internals (uniform 550).
- **IPC-B** routing carries an opaque `destination_ref`, not the
  plaintext destination; that appears only on IPC-D. Auth verdicts
  (SPF/DKIM/DMARC/Rspamd) travel with the message so crypto never
  re-derives them from headers.
- **IPC-C** has no field for arbitrary bytes — hashes plus bound
  context only, per operation (`dkim_sign`/`arc_seal` require
  selector + header/body hashes + canonicalization; `reverse_issue`
  requires alias id + `revocation_epoch`). The signer enforces its
  own (domain, selector, stream) allowlist and rate limits; crypto
  is untrusted (blueprint §4.2).
- **IPC-C′** `ok` requires signature + key id; `refused` requires
  `signature: null` and a reason code. `audit_counter` is the
  signer's per-key monotonic counter.
- **IPC-D** stream/pool match is a verifier rule, checked by
  `validate.py` and to be enforced by KumoMTA: system→system,
  identity→identity|relay, public→public|relay. `relay` is the
  permanent EU-relay fallback (decisions §13.3.3/§13.3.8) and never
  carries system mail.

## Policy-verdict token (HMAC-SHA-256)

Without this token the chain is only as strong as its weakest
process: a compromised edge or crypto could hand mail directly to
KumoMTA and inject it into the system pool. The token makes policy —
which holds no mail keys and has no egress — the only minter of
delivery capability.

**Two audiences, two keys.** The blueprint table says crypto trusts
routing only with a valid verdict token, and also that the token key
lives only at policy + KumoMTA. Both cannot hold for one symmetric
key: if crypto can verify, crypto can forge, and IPC-D stops being a
barrier. Resolution frozen here: policy mints **two** tokens per
accepted message with **separate keys** — `aud: "crypto"` (verified
by crypto on IPC-B) and `aud: "kumomta"` (opaque to crypto, forwarded
on IPC-D, verified by KumoMTA at the commit point). A compromised
crypto can forge `aud: "crypto"` tokens for itself, which gains it
nothing, and cannot forge `aud: "kumomta"`. `aud` is inside the MAC,
so a token cannot be replayed across audiences.

**Binding.** The MAC covers, in this fixed order: `v`, `aud`, `kid`,
`alg`, `message_id`, `message_sha256`, `alias_id_sha256`, `stream`,
`pool`, `destination_class`, `destination_ref_sha256`, `decision`,
`iat`, `exp`, `nonce`. Canonical encoding: the ASCII domain string
`rout-pvt-v1`, then each field as `uint32be length || utf8 bytes`
(integers as decimal ASCII). No JSON canonicalization, no optional
fields, no field reordering. Verification recomputes the MAC over
the received fields and compares in constant time; any field the
verifier cannot reproduce exactly is a refusal.

Consequences of the binding: a token cannot be moved to another
message (hash), another alias, another stream/pool (pool injection),
another destination (`destination_ref_sha256`), or flipped from a
reject to an accept (`decision` is always `"accept"` — rejects mint
no token at all).

**Lifetime and replay.** `exp - iat ≤ 120 s` (schema example and
verifier rule in `validate.py`); verifiers allow 30 s clock skew
(NTP-monitored, blueprint §8) and refuse outside `[iat-30, exp+30]`.
Tokens are single-use: KumoMTA keeps `(message_id, nonce)` in a
replay cache until `exp + 30 s`; a second presentation is a refusal,
not a duplicate delivery. `nonce` is 128 bits, base64url.

**Keys.** 256-bit HMAC keys, one per audience, identified by `kid`
(`pvt-<period>-<slot>`). Mint keys live only in policy RAM (memfd,
never disk, never env); verify keys live only in crypto
(`aud: "crypto"`) and KumoMTA (`aud: "kumomta"`) RAM. Rotation:
publish the new `kid` as verify-only, switch minting, keep the old
key verify-only for 120 s + skew, then destroy it. Suspected policy
compromise = rotate both audiences immediately and treat in-flight
tokens as void (senders retry; nothing was committed before IPC-D).
Key provisioning follows the Phase 5 split-custody pattern; keys are
never copied between nodes over the network in plaintext — each node
mints/verifies with its own key set and `kid` namespaces are
node-scoped, so a token minted on one node is refused on the other.

**Failure behaviour.** Missing, expired, replayed or mis-bound token
on IPC-B: crypto refuses and the SMTP session tempfails (`451`) —
never accept-and-hope. On IPC-D: KumoMTA refuses; crypto must not
retry with a mutated envelope, only re-request a fresh verdict from
policy. Token refusals are counted and alarmed per audience; a spike
is treated as a possible compromised neighbour, not as noise.

## What this freeze does not decide

Wire encoding details beyond the field sets (CBOR profile), the
separate registrable domain name for public aliases (before 6A-0
closes, decision §13.3.2), breaker thresholds (alarm-only first,
blueprint §7.2), and any database schema. No migration is part of
this contract.

## Validate

```sh
python3 specs/mail-ipc/validate.py
```
