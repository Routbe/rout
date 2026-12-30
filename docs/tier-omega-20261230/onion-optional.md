# Optional .onion mirror — policy

ROUT / Delplanche. **No onion service exists or is claimed.** This is
the pre-decision policy + address validation, so a future owner GO
starts from checkable gates instead of improvisation.

## Position

An onion mirror is optional and additive: a static, cookie-free mirror
for users who already use Tor, removing exit-node trust for reading
public pages. It is never the canonical origin, never required for
signup/recovery, and clearnet clients are never silently redirected
to it (that leaks clearnet identity into Tor and breaks origin
separation). `Onion-Location` advertisement is itself a separate
owner decision, off by default.

## Gates (all required, encoded in `onion::OnionPolicy::may_publish`)

1. Static-only content; no auth/session/account endpoints on the
   onion origin (identity core stays on its own origin).
2. No clearnet auto-redirect.
3. Onion identity key under the same custody regime as other root
   keys (generation ceremony = owner, air-gapped; key loss = address
   loss, there is no recovery and no registrar).
4. Explicit owner approval to publish.

Default policy denies. Any single gate false denies.

## Validation (`onion::parse_v3`)

v3 only: 56-char lowercase base32, 35 decoded bytes
(pubkey 32 || checksum 2 || version 3),
checksum `SHA3-256(".onion checksum" || pubkey || 0x03)[..2]`,
canonical re-encode round-trip. v2 (16-char), uppercase, tampered
checksum and suffix-smuggling (`label.onion.evil.example`) reject.

## BLOCKED

Key generation/custody, hosting (separate node/zone), and publication
are all owner decisions after the freeze. Nothing to apply.
