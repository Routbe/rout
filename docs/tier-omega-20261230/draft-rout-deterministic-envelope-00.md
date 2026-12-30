---
title: "Deterministic CBOR Envelope Profile for Sovereign Identity Attestations"
abbrev: "rout-envelope"
docname: draft-rout-deterministic-envelope-00
category: info
ipr: trust200902
area: Security
workgroup: Independent Submission
keyword: [CBOR, CDDL, deterministic encoding, attestation]
author:
  - name: ROUT / Delplanche
    organization: ROUT
date: 2026-12-30
---

<!-- IETF-draft-STYLE working document. NOT submitted to the IETF, no
     datatracker entry exists, and none is claimed. Kept in-repo so the
     wire format is reviewable to draft standards before any decision
     to submit. -->

# Abstract

This document profiles deterministic CBOR (RFC 8949 Section 4.2) for
signed attestation envelopes: a restricted value subset (no floats,
no tags, no indefinite lengths), strict decoder behaviour (any
non-canonical input rejects), a CDDL schema (RFC 8610), and a golden
vector set that pins the encoding byte-for-byte across implementations.

# 1. Introduction

Signed objects are only as interoperable as their canonical encoding.
General CBOR admits multiple encodings of the same value; a verifier
that accepts non-canonical forms invites signature malleability and
parser differentials between implementations. This profile removes
that class by construction: one value, one encoding, strict reject
otherwise.

# 2. Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" are to
be interpreted as described in BCP 14 (RFC 2119, RFC 8174).

# 3. Value subset

Implementations MUST support unsigned and negative integers, byte
strings, UTF-8 text strings, arrays, maps, booleans, and null.
Implementations MUST reject floating-point values, tags, indefinite
lengths, reserved additional information, invalid UTF-8 in text
strings, nesting deeper than 32, inputs larger than 1 MiB, and
trailing bytes after the top-level item.

# 4. Deterministic encoding rules

Arguments (integer values and lengths) MUST use the shortest form.
Map keys MUST be unique and sorted by their encoded bytes
(bytewise lexicographic, shorter-is-less on prefix). Decoders MUST
reject any input whose re-encoding differs from the input bytes;
"helpful" normalisation of non-canonical input is prohibited.

# 5. Schema

The CDDL module is `rout.cddl` beside this document: an
`attestation-head` (version, monotone sequence, kind), a signed
`envelope`, and a float-free `jitter-policy`. The signing input for
an envelope is defined by the consuming protocol; this document
defines only the encoding.

# 6. Golden vectors

`golden-vectors.txt` beside this document lists 13 vectors (RFC 8949
Appendix A subset plus the profile head object). A conforming
implementation MUST reproduce every vector in both directions
(encode and strict-decode) before claiming conformance.

# 7. Security considerations

Strict rejection is the security property: it eliminates encoding
malleability under signatures and cross-implementation parser
differentials. Depth and size caps bound decoder resource use.
Deterministic encoding does not provide confidentiality, freshness,
or replay protection; sequence monotonicity and signature validity
are consuming-protocol responsibilities. Integers wider than 64 bits
are out of scope and MUST reject rather than truncate.

# 8. IANA considerations

None. No registries are created or modified by this document.

# 9. References

## Normative

- RFC 2119, RFC 8174 (BCP 14)
- RFC 8610 (CDDL)
- RFC 8949 (CBOR), especially Section 4.2 and Appendix A

## Informative

- RFC 8901 (multi-signer DNSSEC), RFC 9421 (HTTP message signatures):
  companion ROUT profiles in this directory.
