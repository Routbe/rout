# Tier-S redteam harness — real engines (ROUT / Delplanche)

Deepening 5. Expands the Track-4 reference-validator corpus (222
cases, Draft) to **466 payloads against the real Rust engines**:
path copies of Draft PR #362 (mail), #359 (post), #361 (core) and
the WP4 policy/browser bundle — see `vendor/PROVENANCE.md`. No
reference validator is claimed as an engine. The one new component
is `src/spf.rs`, a strict SPF evaluator written for this harness
because #362 explicitly leaves SPF evaluation to the caller; it is
labelled as harness code everywhere it is used.

Hard frame: gen59 frozen, 0 deploy/merge/live/token. Isolated
Draft paths only (`security/redteam-tier-s/`,
`ops/ceremony-kit-tier-s/`), no overlap with #339/#343/#345–#354.

## Run

```sh
cargo run --offline            # per-suite counts + every FAIL
cargo run --offline -- --strict  # exit 1 on any failure
cargo test --offline           # gate: >=350 cases, unique ids,
                               # failure set == pinned set exactly
python3 mutations.py           # targeted security mutations
```

## Result (2026-12-30, local, offline)

```
smtp:     PASS 51/51     mime:    PASS 20/20    firewall: PASS 5/5
dkim:     PASS 38/53     spf:     PASS 41/41    mxss:     PASS 76/76
css:      PASS 31/31     pdf:     PASS 30/44    policy:   PASS 32/32
cookie:   PASS 17/27     ssrf:    PASS 53/72
TOTAL:    PASS 408/466   FAIL 58 (all pinned, see below)
```

A case PASSes when the engine meets the stated security
expectation. FAILs are real findings, pinned exactly in
`KNOWN_FAILURES` (`src/lib.rs`): CI is green only when the failure
set is precisely the documented one — a new failure or a stale pin
both break the gate. Fixing a finding means removing its pin in the
same PR that fixes the engine.

## Findings (58 pinned failures, by cluster)

**SSRF / link targets (#359 `url::sanitize_link`) — 19.**
Private/loopback/link-local/reserved destinations are emitted as
valid links: 127.0.0.1, 127.1, 10/8, 172.16/12, 192.168/16,
169.254.169.254 (cloud metadata, http and https), 0.0.0.0, [::1],
[fe80::1], [fd00::1], [::ffff:127.0.0.1], octal 0177.0.0.1,
hex-dotted 0x7f.0.0.1, app.localhost, protocol-relative and
redirect-wrapper forms of loopback, and a wrapper whose inner
target is `javascript:` (outer tracking link kept). In a pure
newsletter click-through this is an intranet-reachability footgun;
the moment any server-side fetch/preview/unfurl touches these
links it is SSRF. Decimal/hex single-label IPs, credentials,
backslashes, controls and non-http(s) schemes are correctly refused.

**DKIM verify (#362) — 15.** Tag policy is largely unvalidated on
verify (cases are signed *with* the tag present, so these are
verifier decisions, not signature breakage): `l=` accepted (not
exploitable against this verifier — `bh=` still covers the full
body, appended content is rejected — but a signer that never emits
`l=` should not accept it), duplicate Subject prepended verifies
(no oversigning: bottom-most Subject is signed, a reader showing
the first Subject sees unsigned content), missing `c=` treated as
relaxed instead of RFC-default simple/simple, `i=` identity
mismatch, `t=` in the future, `x=` expired, unknown `q=` method,
`v=0`/`v=2`/missing `v=`, duplicate `a=`/`d=` tags (last wins),
`s=` traversal/empty selector. Correctly handled: body append,
duplicate From, unsigned protected headers, algorithm/key
confusion, `d=` alignment is returned for the caller to check.

**PDF shadow gate (#361 `pdfsign`) — 14.** ByteRange structure is
solid (overlap/overflow/trailing incremental/multi-sig all
rejected), but active content inside the signed region is accepted
*unflagged*: JavaScript, OpenAction, AA, Launch, EmbeddedFile,
XFA, GoToR, URI actions, object streams, encryption dictionary,
`/Prev` chain, DocMDP P=2 — the verdict only flags Annots/AcroForm.
A second signature dictionary using the hex-encoded name
`/Byte#52ange` is invisible to the literal `/ByteRange` search.
Trailing NUL padding is accepted.

**Cookie armour (WP4 `browser`) — 10.** `check_set_cookie` enforces
`__Host-`/`__Secure-` prefix rules but accepts: duplicate Path
attributes (first wins here, last wins in browsers), duplicate
Secure/SameSite, lowercase `__host-` prefix (no prefix rules
applied), plain `session` cookie with `Domain=rout.be` (tossing),
empty/space-bearing names, CRLF in the value, `Domain=.rout.be`.
Request-side duplicate/shadow-cookie and Sec-Fetch-Site checks all
pass; policy/BCC/rollback (WP4) passes 32/32 including replay,
same-epoch-different-BCC, chain mismatch and DB-proposed BCC.

**Clean suites:** SMTP/MIME smuggling 71/71, SPF bombs 41/41
(lookup/void limits, include/redirect loops, branching, MX bomb,
macro abuse — against the harness evaluator), mXSS/VML/CSS
107/107 (foreign-content, noscript/template/title breakouts, VML,
CSS escapes/url/expression/hidden-content), policy 32/32.

## Mutations

`mutations.py`: 30 targeted mutations, each weakening one named
security check in a vendored engine or the SPF evaluator, then
re-running the corpus gate. KILLED = gate notices. Result: **killed 30/30, survived 0, errored 0 (100%)** —
`mutations-result.txt` (regenerate with `python3 mutations.py`).

## Fake material

`fake-dkim-rsa-test-key.pem` is a throwaway RSA-2048 test fixture
generated for this harness; the Ed25519 keys are fixed seeds.
Nothing here is production material, and nothing touches live
systems, DNS, or the network (DNS answers are injected fixtures).
