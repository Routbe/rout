# ROUT / Delplanche — ROUTMF03 (TUF-style manifest, anti-freeze)

Manifest: canonical JSON, magic `ROUTMF03`, monotonic `version`,
`issued_at`, `max_age_seconds`, `expires_at`, `targets{path:{sha256,size}}`,
threshold Ed25519 `signatures[{key_id,sig}]` over
`"ROUTMF03\n" + canonical_json(manifest_without_signatures)`.

Verifier rules (`routmf03.py`, pure stdlib, real RFC 8032 verification):

1. **Anti-freeze**: `now - issued_at > max_age_seconds` rejects, even
   with valid signatures and a far-future `expires_at`. A frozen mirror
   cannot pin the edge to an old bundle.
2. `max_age_seconds` capped by local policy (7 days); a signer cannot
   mint long-lived freshness.
3. `expires_at <= issued_at + max_age_seconds` (consistency), not expired,
   `issued_at` not in the future beyond 300 s skew.
4. Anti-rollback: `version > last_seen_version` (persisted by caller).
5. Threshold of distinct trusted keys; duplicate signatures count once;
   untrusted keys never count; unknown top-level keys reject.
6. Target paths safe (relative, no `..`), hashes pinned, sizes checked.

Production signing is the hardware-signed launch gate. The signer in
`routmf03.py` is test-only with deterministic seeds and must never hold
a production key. Full TUF role separation (root/targets/snapshot/
timestamp) is the post-launch evolution; ROUTMF03 is the single-manifest
launch form with the same anti-freeze/anti-rollback invariants.
