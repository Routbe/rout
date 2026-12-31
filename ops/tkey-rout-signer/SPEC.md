# tkey-rout-signer — protocol specification (PoC v0, Draft only)

Status: **proof of concept / specification. Not production, not audited,
not merged, no live system depends on it.** Attribution: ROUT / Delplanche.

## 1. Purpose

A Tillitis TKey device application that acts as a domain-separated
Ed25519 signing oracle for three ROUT root-of-trust roles, and nothing
else:

| domain_id | tag (ASCII)        | role                                   |
|-----------|--------------------|----------------------------------------|
| `0x01`    | `ROUTMF03`         | ROUT root manifest signing             |
| `0x02`    | `ROUT-TUF-ROOT-V1` | TUF root metadata signing              |
| `0x03`    | `ROUT-POLICY-V2`   | ROUT policy signing                    |

One physical device + one app measurement + one optional User Supplied
Secret (USS) yields three unrelated keys. A signature made for one
domain can never verify under another domain's key, and the signed
bytes themselves also carry the domain tag (defence in depth: key
separation *and* transcript separation).

Non-goals: SSH, FIDO2/WebAuthn, generic "sign arbitrary bytes for any
caller", key export, key backup, on-device ML-DSA (see §8).

## 2. Platform assumptions (TKey)

- RISC-V (PicoRV32-class) device application, loaded by the host on
  every insertion; nothing persists on the device.
- Measured boot: firmware derives the Compound Device Identity (CDI)
  from the Unique Device Secret (UDS), the BLAKE2s measurement of this
  app binary, and the optional USS. Changing the app binary, the
  device, or the USS changes every key in §3. This is a feature
  (app identity = key identity) and an operational constraint
  (app upgrades are key rotations; see §9).
- Transport is the TKey Framing Protocol over the USB serial link,
  endpoint = device app. This spec defines only the application
  payloads carried in framing-protocol frames (payload lengths
  1/4/32/128 bytes as in the existing Tillitis signer app).
- Physical presence: the touch sensor. The TKey has **no display**;
  touch proves presence, not informed consent about *what* is being
  signed. §7 states the consequences honestly.

## 3. Key derivation

```
CDI            = firmware-provided secret (never leaves the device)
seed(domain)   = BLAKE2s-256(key = CDI,
                             msg = "ROUT-TKEY-DERIVE-V1" || 0x00 || tag)
keypair(domain)= Ed25519(seed(domain))        # RFC 8032, seed form
```

- The CDI is used only as a BLAKE2s key, never directly as a signing
  seed, so no domain key equals the CDI or any other app's key.
- Seeds and private keys are never returned by any command. There is
  no export, backup, or "get seed" command, by design.
- Public keys are safe to publish and are bound to (device, app
  measurement, USS, domain). Verifiers pin public keys out of band
  during the root ceremony; a public key fetched over USB at signing
  time is **not** trusted on its own.

## 4. Signing transcript

The device never signs host-supplied bytes directly. It streams the
payload, hashes it, and signs exactly this canonical transcript:

```
transcript = "ROUT-TKEY-SIGN-V1" || 0x00
           || tag                  || 0x00
           || u64be(len(payload))
           || SHA-256(payload)
signature  = Ed25519-Sign(keypair(domain), transcript)
```

Consequences:

- Arbitrary payload size can be streamed in 127-byte chunks; the
  device keeps only a running SHA-256 state, never the whole payload.
- Length is bound inside the signed bytes; truncation/extension of
  the payload changes both the length field and the hash.
- Cross-domain replay fails twice: different key, different tag.
- **Integration gate:** ROUTMF03 / TUF / POLICY verifiers must be
  taught to verify this transcript construction. This PoC signature
  is *not* a drop-in raw signature over existing canonical bytes.
  That verifier change is a separate, reviewed step — not assumed.

## 5. Commands (application payloads)

Request codes are odd, response codes are request+1, mirroring the
existing Tillitis signer convention. Unknown codes, wrong lengths,
and out-of-order commands return `RSP_ERROR (0xff)` with a 1-byte
reason and reset the session to IDLE (fail closed, no partial state).

| code   | command          | request payload                     | response payload                          |
|--------|------------------|-------------------------------------|-------------------------------------------|
| `0x01` | GET_INFO         | —                                   | name `rout`, version u32le, domain bitmap |
| `0x03` | GET_PUBKEY       | domain_id u8                        | 32-byte Ed25519 public key                |
| `0x05` | BEGIN_SIGN       | domain_id u8, total_len u32le       | status u8                                 |
| `0x07` | LOAD_DATA        | up to 127 payload bytes             | status u8, received u32le                 |
| `0x09` | GET_SIG          | — (touch required, §6)              | 64-byte signature                         |
| `0x0b` | ABORT            | —                                   | status u8                                 |
| `0x0d` | GET_FINGERPRINT  | domain_id u8                        | first 8 bytes of SHA-256(pubkey)          |

Rules:

- `total_len` must be `1 ..= 1_048_576`. Zero-length and oversize
  payloads are rejected at BEGIN_SIGN, before any data is accepted.
- LOAD_DATA is accepted only in RECEIVING state and never beyond
  `total_len`; one byte too many aborts the session.
- GET_SIG is accepted only when `received == total_len`. It signs
  exactly once, then wipes session state and returns to IDLE.
  A second GET_SIG without a new BEGIN_SIGN is an error.
- BEGIN_SIGN while a session is active is an error (no interleaving,
  no session confusion). ABORT is always allowed and wipes state.
- GET_PUBKEY / GET_FINGERPRINT / GET_INFO are read-only and allowed
  in any state; they never disturb a signing session.

## 6. State machine and touch

```
IDLE --BEGIN_SIGN--> RECEIVING --(received == total_len)--> READY
READY --GET_SIG + touch within timeout--> sign once --> IDLE
any state --ABORT / error / timeout--> IDLE (state wiped)
```

- GET_SIG blocks waiting for a touch. No touch within the timeout
  (device build parameter, default 30 s) aborts without signing.
- Touch is required for **every** signature; there is no
  "touch once, sign many" mode and no host-settable policy flag.
  Policy that the host can weaken is not policy.
- The LED signals RECEIVING vs READY-waiting-for-touch distinctly,
  so a user who did not initiate signing can refuse by not touching
  and removing the device.

## 7. Threat model, honestly

In scope (this design addresses it):

- Host malware asking for signatures in the wrong domain, replaying
  a signature across domains, truncating/extending payloads,
  interleaving sessions, or signing without physical presence.
- Key extraction via the protocol: no command returns secret material.
- Silent app substitution: a different app binary measures
  differently, derives different keys, and its signatures do not
  verify under the pinned public keys.

Out of scope / residual risk (named, not hidden):

- **No display = no what-you-see-is-what-you-sign.** A compromised
  host can show the user one payload and stream another; touch only
  proves a human was present. Mitigations are procedural and
  architectural, not in this app: sign root material only from a
  known-clean ceremony host, require m-of-n independent signers so
  one fooled touch is never sufficient, and log every root signature
  to a transparency log (Sigsum-style) so unexpected signatures are
  detectable after the fact.
- Side channels, fault injection, and a malicious/compromised device
  or firmware are out of scope for this PoC; that is exactly why the
  TKey's open hardware/firmware and measured boot matter, and why
  co-engineering review with Tillitis is being sought.
- USS loss or app-measurement change = key loss. Recovery is the
  m-of-n root policy (other custodians rotate the lost signer out),
  never a seed backup of this device.

## 8. Hybrid ML-DSA note (not on-device in this PoC)

ROUT root policy is hybrid: Ed25519 **AND** ML-DSA-65 must both
verify; either one alone is insufficient. This PoC implements only
the Ed25519 leg on the TKey, deliberately:

- ML-DSA-65 sizes (FIPS 204): public key 1952 B, secret key 4032 B,
  signature 3309 B. Signing needs substantial working memory and
  either rejection-sampling care or hedged randomness; on a
  PicoRV32-class core with tightly bounded RAM this is a research
  question (stack/heap budget, timing, side channels), not a
  checkbox. Claiming it without measurement would be theatre.
- Therefore: the ML-DSA-65 leg stays on a separate custodian path
  (e.g. the offline ceremony kit) until/unless a measured,
  reviewed on-device implementation exists — a concrete question
  for Tillitis co-engineering (Castor-class hardware headroom,
  existing PQ device-app work, constant-time guidance).
- The transcript in §4 is algorithm-agile at the verifier: the
  verifier requires both signatures over the *same* transcript
  bytes, so adding an ML-DSA leg later does not change what is
  signed, only who/what produces the second signature.
- A verifier must reject an Ed25519-only bundle where policy
  requires hybrid. "Hybrid" that silently degrades to one leg is
  not hybrid.

## 9. Lifecycle

- App upgrade = new measurement = new keys = root rotation ceremony
  (old quorum signs in the new public keys). Never upgrade the app
  binary casually; pin the exact binary hash in the ceremony record.
- Reproducible build of the device app is a hard requirement before
  any real key depends on it: custodians must be able to rebuild
  the binary and obtain the identical measurement.
- This PoC's simulator (`host/simulator.py`) uses a fixed, public,
  test-only CDI. Keys derived in simulation are worthless by
  construction and must never be pinned anywhere real.

## 10. What is proven here vs not

Proven by the included simulator tests: domain key separation,
transcript binding, cross-domain/tamper rejection, state-machine
rules (order, oversize, single-use, touch-required, abort).

Not proven / not claimed: on-hardware behaviour, framing-protocol
wire compatibility, timing/side-channel properties, reproducible
RISC-V build, ML-DSA on device, verifier integration in
ROUTMF03/TUF/POLICY. Each is a named gate before production use.
