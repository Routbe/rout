# routmail.eu / routpost.eu — Phase 1 defensive + Phase 2 active blueprints

**DRAFT, NOT LIVE.** Nothing in this directory changes DNS, a host, a
mailbox or production (gen59 frozen). Every `REPLACE_*` / `BLOCKED_*`
value is a placeholder that only staging proof may fill, and each phase
per domain needs its own explicit akkoord before anything is applied.
`validate.py --apply-ready` exits 3 (BLOCKED) while any gate is open —
that is the intended state of this PR.

Machine-readable source of truth: `desired-state.json`. Zone files under
`zones/` are byte-exact renders of it; the validator re-renders and
diffs, and independently hardcodes the Phase 1 record allowlist so the
desired state cannot drift by editing both sides at once.

## Phase 1 — defensive, no mail (both domains)

- DNSSEC: algorithm 13 (ECDSAP256SHA256), NSEC3 per RFC 9276
  (0 iterations, empty salt, no opt-out), CDS/CDNSKEY for DS rollover.
  DS publication at the registrar is `BLOCKED_UNTIL_REGISTRAR_PROOF`.
- CAA: Let's Encrypt only, DNS-01 only, account-bound
  (`accounturi=REPLACE_LE_ACCOUNT_URI`); `issuewild ";"` (no wildcard
  certificates); `issuemail ";"` per RFC 9495 (no S/MIME/e-mail
  certificates — OpenPGP is not X.509, so nothing legitimate needs it);
  `iodef` to the rout.be security.txt.
- Null MX (`0 .`, RFC 7505) at apex, `www` and wildcard; SPF
  `v=spf1 -all` at apex, `www` and wildcard.
- DMARC strict: `p=reject; sp=reject; adkim=s; aspf=s; fo=1`, aggregate
  + forensic reports to the existing rout.be DMARC mailbox.
- Wildcard DKIM revoked: `*._domainkey TXT "v=DKIM1; p="`, so no
  selector can be spoofed into existence.
- Edge (`edge/Caddyfile.phase1`): apex + `www` serve only
  `/.well-known/security.txt`, `/.well-known/security-status.json`,
  `/llms.txt`, `/brand/bimi.svg`, `/robots.txt`; everything else is a
  **308 strip** to `https://rout.be/` (path and query dropped, never
  reflected). HSTS `max-age=63072000; includeSubDomains; preload`,
  `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow,
  noarchive`, CSP `default-src 'none'; sandbox`, and **0 IP logging**
  (`log { output discard }` on every vhost; no remote-host token
  anywhere in the file).

## Phase 2 — routmail.eu active (alias forwarding)

Zero-disk synchronous forwarding: mail is relayed in the same SMTP
session to the alias destination; downstream failure returns `451` and
the sender retries — nothing is spooled to disk (tmpfs scratch only,
size-capped, wiped on restart). Exact aliases only, never catch-all;
reverse aliases for replies; deleted aliases become hash-only
tombstones (`550`, never reusable, no plaintext localpart retained).

- SRS (`srs.routmail.eu`, HMAC-SHA256, dual-key rotation, 10-day max
  age) + ARC seal on forward with strict `cv=` validation, so DMARC
  survives forwarding without weakening the original domain's policy.
- CRLF anti-smuggling: bare CR and bare LF rejected, `CRLF.CRLF` is
  the only DATA terminator, BDAT/CHUNKING disabled, no pipelining
  after DATA.
- RAM-only OpenPGP: optional encrypt-at-ingest per alias, key material
  in RAM/tmpfs only, RFC 9788 protected headers preserved (never
  stripped or re-wrapped). WKD advanced (`openpgpkey.routmail.eu`) +
  OPENPGPKEY DNS records.
- Strict TLS: submission/egress TLS 1.3 only; inbound STARTTLS
  required (TLS 1.2+ AEAD floor — a 1.3-only inbound floor would
  silently lose mail from older senders; named tradeoff, revisit with
  TLSRPT data). DANE TLSA `3 1 1` on both MX hosts, MTA-STS enforce
  (`max_age 31536000`), TLSRPT, and no plaintext fallback for
  DANE/MTA-STS destinations.
- Dual DKIM (Ed25519 + RSA-2048 selectors), wildcard DKIM stays empty.
- KR2 routing: the alias table is sealed with the kr2 s1 format
  (AES-256-GCM-SIV + CMT-4 AAD, see the kr2 wire-format PR) and opened
  in RAM only; destinations appear in neither logs nor DNS; routing
  tokens are opaque and rotatable.
- `security.txt` (RFC 9116) canonical on both domains.

## Phase 2 — routpost.eu active (sending)

Send-only with a signed-VERP bounce sink on the apex MX (no mailboxes;
non-VERP inbound rejected). Strict eTLD+1 alignment: From, DKIM `d=`
and Return-Path are all exactly `routpost.eu` (`adkim=s; aspf=s`) — a
`bounce.` subdomain Return-Path would break strict SPF alignment, so
the validator rejects it.

- Anti-tracking by construction: CID inline images only, no external
  images, no open pixel, no click rewriting, `utm_*` stripped.
- GDPR proof: double opt-in; proof record holds timestamp, source,
  form version, consent-text hash and a hashed (never raw) IP;
  erasure deletes the payload and keeps a salted-hash tombstone.
- RFC 8058 one-click unsubscribe (`List-Unsubscribe` +
  `List-Unsubscribe-Post: List-Unsubscribe=One-Click`), POST-only,
  signed, idempotent, no login.
- Circuit breaker: complaint rate **≥ 0.08 %** (rolling 1000 delivered,
  minimum sample 1000) or hard bounces ≥ 2 % halts all sending; manual
  reset only after a root-cause record.
- Transparency log: append-only SHA-256 hash chain over campaign hash,
  recipient count, consent-proof root and breaker state — never
  recipient addresses; externally witnessed before first send.
- Sandbox preview rendering: isolated, no network, no script, and
  sending from preview is impossible.

## Validators (deterministic, fail-closed, stdlib only)

`validate.py` — no network, no DNS, no clock dependence:

- Phase 1 record sets equal the hardcoded defensive allowlist exactly;
  zone files byte-match the render; unknown top-level keys, duplicate
  JSON keys, BOM/CRLF, literal IPs and key-looking values all fail.
- Phase 2 policy invariants (zero-disk, SRS/ARC, CRLF, RAM OpenPGP,
  KR2, DANE/MTA-STS/TLSRPT, dual DKIM, WKD/OPENPGPKEY, tombstone;
  CID anti-tracking, GDPR proof, RFC 8058, breaker < 0.08, tlog,
  sandbox, eTLD+1 alignment).
- BIMI SVG Tiny PS: version 1.2 + `baseProfile="tiny-ps"`, square,
  ≤ 32 KiB, exactly one leading `<title>ROUT</title>`, ≥ 2 colours,
  element allowlist, no script/image/link/text/style/event handlers.
  BIMI `a=` stays empty until a VMC/CMC decision (external gate).
- CAA `issuemail ";"` (RFC 9495) in both phases.
- JSON-LD graph: ROUT + Delplanche organisations and the two domain
  WebSites only — no `Person` node, no given/family name, no contact
  fields. Names are allowlisted, so any private name fails.
- `llms.txt`, `security-status.json` (says `draft-not-live`),
  `robots.txt` disallow-all, RFC 9116 `security.txt`, MTA-STS policy
  files, and `X-Robots-Tag: noindex` counted per vhost on the protocol
  subdomains (`mta-sts.*`, `openpgpkey.*`) so weakening one vhost
  cannot hide behind the others.

`test_validate.py`: 52 tests — 3 positive controls (pass, apply-ready
BLOCKED, deterministic rerun) and 49 negative mutations that must each
make the validator exit 1.

## Honest gaps / apply gates (all BLOCKED, by design)

- No domain registration/ownership, registrar DNSSEC (DS), or current
  live DNS state is verified by this PR; no DNS was read or changed.
- No MX/edge host, IP, DKIM key, TLSA hash, WKD key, LE account URI or
  MTA-STS id exists yet — all placeholders, filled only from staging
  proof under separate akkoord.
- HSTS preload *submission* and BIMI VMC/CMC are external processes;
  the headers/records here only make them possible.
- The forwarding/SRS/ARC/OpenPGP/KR2/sending behaviour is a blueprint
  with policy invariants, not running code: no MTA is configured or
  proven by this PR. Implementation = own PRs + real SMTP e2e proof
  before any phase-2 DNS.
- Inbound TLS floor tradeoff named above; TLSRPT data decides later.
