#!/usr/bin/env python3
"""Generate rout-spec v0.1.0 bundle under spec/. Data only: no executable
code is written inside spec/ (validators/generators live in tools/)."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / "spec"
VERSION = "0.1.0"

def w(rel, obj):
    p = SPEC / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(obj, str):
        p.write_text(obj, encoding="utf-8", newline="\n")
    else:
        p.write_text(json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
                     encoding="utf-8", newline="\n")
    print("spec/" + rel)

# ---------------------------------------------------------------- tokens
tokens = {
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "name": "rout-design-tokens", "version": VERSION,
  "attribution": "ROUT / Delplanche",
  "color": {
    "archive": {
      "paper": {"value": "#F5F2EB", "role": "page background, light"},
      "paperRaised": {"value": "#FCFBF8", "role": "raised surface, light"},
      "ink": {"value": "#121314", "role": "primary text, light"},
      "mail": {"value": "#B3261E", "role": "ROUT // MAIL accent, light"},
      "post": {"value": "#1B365D", "role": "ROUT // POST accent, light"},
      "muted": {"value": "#5E5B54", "role": "secondary text, light"}
    },
    "obsidian": {
      "ground": {"value": "#0B0C0D", "role": "page background, dark"},
      "signal": {"value": "#E04F45", "role": "accent, dark"},
      "ink": {"value": "#F5F2EB", "role": "primary text, dark (archive paper)"},
      "muted": {"value": "#B8B2A6", "role": "secondary text, dark"}
    }
  },
  "contrastPairs": [
    {"fg": "#121314", "bg": "#F5F2EB", "use": "ink on paper", "minRatio": 4.5},
    {"fg": "#121314", "bg": "#FCFBF8", "use": "ink on raised", "minRatio": 4.5},
    {"fg": "#5E5B54", "bg": "#F5F2EB", "use": "muted on paper", "minRatio": 4.5},
    {"fg": "#5E5B54", "bg": "#FCFBF8", "use": "muted on raised", "minRatio": 4.5},
    {"fg": "#B3261E", "bg": "#F5F2EB", "use": "mail accent text on paper", "minRatio": 4.5},
    {"fg": "#B3261E", "bg": "#FCFBF8", "use": "mail accent text on raised", "minRatio": 4.5},
    {"fg": "#1B365D", "bg": "#F5F2EB", "use": "post accent text on paper", "minRatio": 4.5},
    {"fg": "#1B365D", "bg": "#FCFBF8", "use": "post accent text on raised", "minRatio": 4.5},
    {"fg": "#F5F2EB", "bg": "#0B0C0D", "use": "paper on obsidian", "minRatio": 4.5},
    {"fg": "#E04F45", "bg": "#0B0C0D", "use": "signal on obsidian", "minRatio": 4.5},
    {"fg": "#B8B2A6", "bg": "#0B0C0D", "use": "dark muted on obsidian", "minRatio": 4.5}
  ],
  "geometry": {
    "radius": {"value": "0", "rule": "border-radius is 0 everywhere; no exceptions"},
    "grid": {"unit": "1px", "rule": "hairline rules are exactly 1px; spacing is a multiple of 8px"},
    "spacingScalePx": [0, 8, 16, 24, 32, 48, 64, 96],
    "maxMeasureCh": 68
  },
  "type": {
    "serif": {"stack": "Georgia, 'Times New Roman', Times, serif", "use": "display headings"},
    "sans": {"stack": "system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif", "use": "body and interface"},
    "mono": {"stack": "ui-monospace, 'SF Mono', Menlo, Consolas, 'Liberation Mono', monospace", "use": "addresses, hashes, code"},
    "numeric": {"fontVariantNumeric": "tabular-nums slashed-zero",
                "fontFeatureSettings": "\"tnum\" 1, \"zero\" 1",
                "rule": "all numerals tabular with slashed zero"},
    "scalePx": [13, 15, 17, 21, 28, 40, 56],
    "lineHeight": {"body": 1.55, "display": 1.08}
  },
  "motion": {"rule": "no animation required to read or act; prefers-reduced-motion disables all transitions",
             "maxTransitionMs": 120},
  "rules": [
    "System font stacks only on public static origins: 0 external requests.",
    "Accent colour identifies the product (mail red, post blue); it never carries meaning alone.",
    "Hairlines are 1px ink at full strength or muted; no shadows on paper surfaces."
  ]
}
w("tokens/design-tokens.json", tokens)

# ---------------------------------------------------------------- brand
def bimi(title, bg, mark, accent):
    # Geometric rabbit: two ear polygons, circular head, square eye cut by bg dot.
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100" width="100" height="100">
<title>{title}</title>
<desc>Geometric placeholder mark. No logo source was available to this bundle; nothing was fetched or copied.</desc>
<rect x="0" y="0" width="100" height="100" fill="{bg}"/>
<polygon points="34,44 40,8 48,44" fill="{mark}"/>
<polygon points="52,44 60,8 66,44" fill="{mark}"/>
<circle cx="50" cy="62" r="24" fill="{mark}"/>
<circle cx="42" cy="58" r="3.5" fill="{bg}"/>
<rect x="46" y="70" width="8" height="8" fill="{accent}"/>
</svg>
'''
w("brand/rout.svg", bimi("ROUT", "#F5F2EB", "#121314", "#121314"))
w("brand/rout-mail.svg", bimi("ROUT // MAIL", "#FCFBF8", "#121314", "#B3261E"))
w("brand/rout-post.svg", bimi("ROUT // POST", "#FCFBF8", "#121314", "#1B365D"))
w("brand/README.md", """# Brand marks (BIMI SVG Tiny P/S)

Attribution: ROUT / Delplanche.

State: **placeholder**. No verified logo source was available to this
bundle, so nothing was fetched or copied from any repository or site.
Each mark is an original simple geometric rabbit drawn for this spec:
two ear polygons, a circular head, one square accent.

Files: `rout.svg`, `rout-mail.svg` (accent #B3261E), `rout-post.svg`
(accent #1B365D). Each is square (viewBox 0 0 100 100),
`version="1.2"`, `baseProfile="tiny-ps"`, with a `<title>`, a solid
background rect, and no script, gradient, animation or external
reference, per the BIMI SVG Tiny P/S profile.

Before any live BIMI use: replace the placeholder with the verified
final mark, re-run the validator, and complete the BIMI prerequisites
(DMARC enforcement, VMC/CMC where required). This bundle authorises no
DNS change.
""")

# ---------------------------------------------------------------- origins
def origin(host, role, kind, cookies, auth, js, notes):
    return {"origin": host, "url": f"https://{host}", "role": role, "kind": kind,
            "cookies": cookies, "auth": auth, "javascript": js,
            "externalRequests": 0 if kind == "static" else None,
            "godMode": False, "notes": notes}
origins = {
  "name": "rout-origins", "version": VERSION, "attribution": "ROUT / Delplanche",
  "principles": [
    "One origin, one trust job. No origin holds another product's keys.",
    "Static apexes set 0 cookies, run 0 JavaScript, make 0 external requests.",
    "No God-Mode: id never reads mail or post content; admin holds 0 vault keys.",
    "Cross-product sign-in is OIDC + PKCE + DPoP between separate origins, never a shared cookie."
  ],
  "origins": [
    origin("rout.be", "Public identity apex: profiles, links, press", "static",
           "none", "none", "none", "Static, cookie-free, token-free. Profiles are signed documents."),
    origin("id.rout.be", "Account and Security Command Center", "app",
           "__Host- prefixed, SameSite=Strict, host-only", "passkeys (WebAuthn), OIDC provider",
           "first-party only", "Holds identity keys only. 0 mail/post content, 0 God-Mode."),
    origin("app.rout.be", "Identity and Hub Studio", "app",
           "__Host- prefixed, SameSite=Strict, host-only", "OIDC + PKCE + DPoP via id.rout.be",
           "first-party only", "Profile and link editing. No mail/post administration."),
    origin("dev.rout.be", "Developer console and API documentation entry", "app",
           "__Host- prefixed, SameSite=Strict, host-only", "OIDC + PKCE + DPoP via id.rout.be",
           "first-party only", "API keys are shown once; webhook signing keys are separate per endpoint."),
    origin("docs.rout.be", "Public documentation", "static",
           "none", "none", "none", "Static. Versioned with rout-spec releases."),
    origin("routmail.eu", "ROUT // MAIL public site", "static",
           "none", "none", "none", "Static Fase 2 site, separate from the mail backend."),
    origin("app.routmail.eu", "ROUT // MAIL mailbox application", "app",
           "__Host- prefixed, SameSite=Strict, host-only", "OIDC + PKCE + DPoP via id.rout.be",
           "first-party only", "Isolated origin; mail keys never leave this boundary."),
    origin("routpost.eu", "ROUT // POST public site and web archives", "static",
           "none", "none", "none", "Archives on a separate sandbox registrable domain from the sending backend."),
    origin("app.routpost.eu", "ROUT // POST sending application", "app",
           "__Host- prefixed, SameSite=Strict, host-only", "OIDC + PKCE + DPoP via id.rout.be",
           "first-party only", "Isolated origin; list and consent data stay inside this boundary."),
    origin("rout.dlp.li", "Administration", "admin",
           "__Host- prefixed, SameSite=Strict, host-only", "mTLS + FIDO2 hardware key",
           "first-party only", "0 vault keys. Critical infrastructure and releases have 0 web UI.")
  ]
}
w("contracts/origins.json", origins)

# ---------------------------------------------------------------- schemas
SCHEMA = "https://json-schema.org/draft/2020-12/schema"
def schema(id_, title, props, required, extra=None):
    s = {"$schema": SCHEMA, "$id": id_, "title": title, "type": "object",
         "additionalProperties": False, "properties": props, "required": required}
    if extra: s.update(extra)
    return s
STR = {"type": "string", "minLength": 1}
BOOL = {"type": "boolean"}
INT0 = {"type": "integer", "minimum": 0}
TS = {"type": "string", "format": "date-time"}
HASH = {"type": "string", "pattern": "^[0-9a-f]{64}$"}

# mail: tiers
w("contracts/mail/tiers.schema.json", schema(
  "https://docs.rout.be/spec/0.1.0/mail/tiers.schema.json", "ROUT // MAIL tier",
  {"tier": {"enum": ["handle", "personal", "team", "sovereign"]},
   "addressesPerAccount": INT0, "customDomains": INT0,
   "storageGiB": {"type": "number", "minimum": 0},
   "handleTombstone": {"const": True},
   "catchAll": BOOL, "sieveFilters": BOOL, "apiAccess": BOOL,
   "support": {"enum": ["community", "email", "priority"]}},
  ["tier", "addressesPerAccount", "customDomains", "storageGiB", "handleTombstone"]))
w("contracts/mail/tiers.json", {
  "version": VERSION, "attribution": "ROUT / Delplanche",
  "rule": "Handles are tombstoned forever: a released handle is never recycled to another person.",
  "tiers": [
    {"tier": "handle", "addressesPerAccount": 1, "customDomains": 0, "storageGiB": 1,
     "handleTombstone": True, "catchAll": False, "sieveFilters": False, "apiAccess": False, "support": "community"},
    {"tier": "personal", "addressesPerAccount": 5, "customDomains": 1, "storageGiB": 15,
     "handleTombstone": True, "catchAll": True, "sieveFilters": True, "apiAccess": True, "support": "email"},
    {"tier": "team", "addressesPerAccount": 50, "customDomains": 5, "storageGiB": 100,
     "handleTombstone": True, "catchAll": True, "sieveFilters": True, "apiAccess": True, "support": "priority"},
    {"tier": "sovereign", "addressesPerAccount": 500, "customDomains": 25, "storageGiB": 1000,
     "handleTombstone": True, "catchAll": True, "sieveFilters": True, "apiAccess": True, "support": "priority"}
  ]})

# mail: rfc conformance
w("contracts/mail/rfc.schema.json", schema(
  "https://docs.rout.be/spec/0.1.0/mail/rfc.schema.json", "Mail RFC conformance entry",
  {"rfc": {"type": "integer", "minimum": 1}, "title": STR,
   "area": {"enum": ["smtp", "imap", "jmap", "auth", "tls", "dns", "format", "reporting"]},
   "level": {"enum": ["MUST", "SHOULD", "MAY", "MUST NOT"]},
   "status": {"enum": ["implemented", "partial", "planned", "not-applicable"]},
   "evidence": STR},
  ["rfc", "title", "area", "level", "status"]))
w("contracts/mail/rfc.json", {
  "version": VERSION, "attribution": "ROUT / Delplanche",
  "note": "Target conformance matrix. Status values are claims to be proven by wire-level tests before launch; this file alone proves nothing.",
  "entries": [
    {"rfc": 5321, "title": "Simple Mail Transfer Protocol", "area": "smtp", "level": "MUST", "status": "planned"},
    {"rfc": 5322, "title": "Internet Message Format", "area": "format", "level": "MUST", "status": "planned"},
    {"rfc": 6409, "title": "Message Submission for Mail", "area": "smtp", "level": "MUST", "status": "planned"},
    {"rfc": 3501, "title": "Internet Message Access Protocol", "area": "imap", "level": "SHOULD", "status": "planned"},
    {"rfc": 8620, "title": "The JSON Meta Application Protocol (JMAP)", "area": "jmap", "level": "SHOULD", "status": "planned"},
    {"rfc": 8621, "title": "JMAP for Mail", "area": "jmap", "level": "SHOULD", "status": "planned"},
    {"rfc": 6376, "title": "DomainKeys Identified Mail (DKIM) Signatures", "area": "auth", "level": "MUST", "status": "planned"},
    {"rfc": 7208, "title": "Sender Policy Framework (SPF)", "area": "auth", "level": "MUST", "status": "planned"},
    {"rfc": 7489, "title": "Domain-based Message Authentication, Reporting, and Conformance (DMARC)", "area": "auth", "level": "MUST", "status": "planned"},
    {"rfc": 8461, "title": "SMTP MTA Strict Transport Security (MTA-STS)", "area": "tls", "level": "MUST", "status": "planned"},
    {"rfc": 8460, "title": "SMTP TLS Reporting", "area": "reporting", "level": "MUST", "status": "planned"},
    {"rfc": 7672, "title": "SMTP Security via Opportunistic DANE TLS", "area": "tls", "level": "SHOULD", "status": "planned"},
    {"rfc": 8617, "title": "The Authenticated Received Chain (ARC) Protocol", "area": "auth", "level": "SHOULD", "status": "planned"},
    {"rfc": 8058, "title": "Signaling One-Click Functionality for List Email Headers", "area": "format", "level": "MUST", "status": "planned"},
    {"rfc": 9479, "title": "Using Ed25519 in the DKIM Signatures", "area": "auth", "level": "SHOULD", "status": "planned"}
  ]})

# mail: status
w("contracts/mail/status.schema.json", schema(
  "https://docs.rout.be/spec/0.1.0/mail/status.schema.json", "Mail delivery status event",
  {"messageId": STR, "accountId": STR,
   "state": {"enum": ["queued", "sending", "delivered", "deferred", "bounced",
                      "rejected", "suppressed", "complained", "unsubscribed"]},
   "smtpCode": {"type": ["integer", "null"], "minimum": 200, "maximum": 599},
   "enhancedCode": {"type": ["string", "null"], "pattern": "^[245]\\.[0-9]{1,3}\\.[0-9]{1,3}$"},
   "remoteHost": {"type": ["string", "null"]},
   "occurredAt": TS, "attempt": {"type": "integer", "minimum": 1}},
  ["messageId", "accountId", "state", "occurredAt", "attempt"]))

# mail: policy
w("contracts/mail/policy.schema.json", schema(
  "https://docs.rout.be/spec/0.1.0/mail/policy.schema.json", "Mail domain policy",
  {"domain": STR,
   "dmarc": {"type": "object", "additionalProperties": False,
             "properties": {"policy": {"enum": ["none", "quarantine", "reject"]},
                            "pct": {"type": "integer", "minimum": 0, "maximum": 100},
                            "strictAlignment": BOOL},
             "required": ["policy", "pct", "strictAlignment"]},
   "spf": {"type": "object", "additionalProperties": False,
           "properties": {"allMechanism": {"enum": ["-all", "~all"]}}, "required": ["allMechanism"]},
   "dkimSelectors": {"type": "array", "items": STR, "uniqueItems": True},
   "mtaSts": {"enum": ["enforce", "testing", "none"]},
   "tlsRpt": BOOL, "dnssec": BOOL,
   "nullMx": BOOL},
  ["domain", "dmarc", "spf", "dkimSelectors", "mtaSts", "tlsRpt", "dnssec", "nullMx"]))
w("contracts/mail/policy.json", {
  "version": VERSION, "attribution": "ROUT / Delplanche",
  "defensivePhase1": [
    {"domain": "routmail.eu", "dmarc": {"policy": "reject", "pct": 100, "strictAlignment": True},
     "spf": {"allMechanism": "-all"}, "dkimSelectors": ["*"], "mtaSts": "none",
     "tlsRpt": True, "dnssec": True, "nullMx": True},
    {"domain": "routpost.eu", "dmarc": {"policy": "reject", "pct": 100, "strictAlignment": True},
     "spf": {"allMechanism": "-all"}, "dkimSelectors": ["*"], "mtaSts": "none",
     "tlsRpt": True, "dnssec": True, "nullMx": True}
  ],
  "note": "Fase 1 defensive posture only (Null MX, SPF -all, DMARC reject, empty wildcard DKIM). No DNS is changed by this bundle; live values must be verified separately before any claim is made."
})

# mail: ledger
w("contracts/mail/ledger.schema.json", schema(
  "https://docs.rout.be/spec/0.1.0/mail/ledger.schema.json", "Append-only mail ledger entry",
  {"seq": {"type": "integer", "minimum": 0}, "prevHash": HASH, "entryHash": HASH,
   "kind": {"enum": ["handle-created", "handle-tombstoned", "domain-verified",
                     "key-rotated", "policy-changed", "account-closed"]},
   "subject": STR, "occurredAt": TS,
   "actor": {"enum": ["account-holder", "system", "admin"]},
   "detail": {"type": "object"}},
  ["seq", "prevHash", "entryHash", "kind", "subject", "occurredAt", "actor"],
  {"description": "entryHash = SHA-256(prevHash || canonical JSON of the entry without entryHash). "
                  "Entries are append-only; correction is a new entry, never an edit."}))

# post contracts
w("contracts/post/campaign.schema.json", schema(
  "https://docs.rout.be/spec/0.1.0/post/campaign.schema.json", "ROUT // POST campaign",
  {"campaignId": STR, "listId": STR, "subject": STR,
   "from": {"type": "string", "format": "email"},
   "state": {"enum": ["draft", "scheduled", "sending", "paused", "sent", "cancelled", "breaker-tripped"]},
   "scheduledAt": {"type": ["string", "null"], "format": "date-time"},
   "contentHash": HASH, "archiveUrl": {"type": ["string", "null"], "format": "uri"}},
  ["campaignId", "listId", "subject", "from", "state", "contentHash"]))
w("contracts/post/consent.schema.json", schema(
  "https://docs.rout.be/spec/0.1.0/post/consent.schema.json", "Signed double opt-in consent record",
  {"listId": STR, "addressHash": HASH,
   "method": {"enum": ["double-opt-in", "imported-with-proof"]},
   "requestedAt": TS, "confirmedAt": TS,
   "proof": {"type": "object", "additionalProperties": False,
             "properties": {"tokenHash": HASH, "signature": STR, "keyId": STR},
             "required": ["tokenHash", "signature", "keyId"]},
   "withdrawnAt": {"type": ["string", "null"], "format": "date-time"}},
  ["listId", "addressHash", "method", "requestedAt", "confirmedAt", "proof"],
  {"description": "Consent is a signed record (Ed25519), not a checkbox state. "
                  "Addresses are stored hashed in exports; the raw address lives only in the sending boundary."}))
w("contracts/post/suppression.schema.json", schema(
  "https://docs.rout.be/spec/0.1.0/post/suppression.schema.json", "Suppression entry",
  {"listId": STR, "addressHash": HASH,
   "reason": {"enum": ["unsubscribed", "hard-bounce", "complaint", "manual", "breaker"]},
   "occurredAt": TS, "source": {"enum": ["one-click", "web", "smtp", "feedback-loop", "api"]}},
  ["listId", "addressHash", "reason", "occurredAt", "source"]))
w("contracts/post/policy.json", {
  "version": VERSION, "attribution": "ROUT / Delplanche",
  "rules": [
    "Signed GDPR double opt-in before the first send; no purchased or scraped lists.",
    "RFC 8058 one-click unsubscribe on every campaign message; honoured immediately.",
    "Content identifiers (CID) carry no per-recipient tracking; no open pixels by default.",
    "Complaint breaker: sending pauses automatically at or above 0.08% complaints.",
    "Web archives live on a separate sandbox registrable domain from the sending backend.",
    "Suppression is checked at send time, not at list-build time."
  ],
  "breaker": {"complaintRateThreshold": 0.0008, "action": "pause-and-review",
              "hardBounceRateThreshold": 0.02}
})

# dev: OpenAPI + webhook signing
def op(summary, tag):
    return {"summary": summary, "tags": [tag],
            "responses": {"200": {"description": "OK"},
                          "401": {"description": "Unauthenticated"},
                          "403": {"description": "Forbidden"},
                          "429": {"description": "Rate limited"}}}
openapi = {
  "openapi": "3.1.0",
  "info": {"title": "ROUT Developer API", "version": VERSION,
           "description": "Contract draft. No endpoint in this document is live by virtue of being listed here.",
           "contact": {"name": "ROUT / Delplanche", "url": "https://docs.rout.be"}},
  "servers": [{"url": "https://dev.rout.be", "description": "Developer origin (contract only in v0.1.0)"}],
  "security": [{"oauth2": ["profile:read"]}],
  "components": {
    "securitySchemes": {
      "oauth2": {"type": "oauth2", "flows": {"authorizationCode": {
        "authorizationUrl": "https://id.rout.be/oauth2/authorize",
        "tokenUrl": "https://id.rout.be/oauth2/token",
        "scopes": {"profile:read": "Read the public profile",
                   "mail:send": "Send mail as the account",
                   "post:send": "Send campaigns to consented lists",
                   "webhooks:manage": "Manage webhook endpoints"}}}},
      "dpop": {"type": "http", "scheme": "DPoP",
               "description": "Sender-constrained tokens: DPoP proof required on every request."}
    },
    "schemas": {
      "Profile": {"type": "object", "additionalProperties": False,
                  "properties": {"handle": STR, "displayName": STR,
                                 "profileUrl": {"type": "string", "format": "uri"},
                                 "signature": STR, "keyId": STR},
                  "required": ["handle", "profileUrl", "signature", "keyId"]},
      "Problem": {"type": "object", "additionalProperties": False,
                  "properties": {"type": STR, "title": STR,
                                 "status": {"type": "integer"}, "detail": STR},
                  "required": ["type", "title", "status"]}
    }
  },
  "paths": {
    "/v1/profiles/{handle}": {"get": {**op("Read a signed public profile", "profiles"),
        "parameters": [{"name": "handle", "in": "path", "required": True, "schema": STR}]}},
    "/v1/mail/messages": {"post": op("Queue a mail message (mail:send)", "mail")},
    "/v1/mail/messages/{messageId}/status": {"get": {**op("Read delivery status", "mail"),
        "parameters": [{"name": "messageId", "in": "path", "required": True, "schema": STR}]}},
    "/v1/post/campaigns": {"post": op("Create a campaign draft (post:send)", "post")},
    "/v1/post/lists/{listId}/consents": {"get": {**op("List consent records (hashed addresses)", "post"),
        "parameters": [{"name": "listId", "in": "path", "required": True, "schema": STR}]}},
    "/v1/webhooks": {"post": op("Register a webhook endpoint (webhooks:manage)", "webhooks"),
                     "get": op("List webhook endpoints", "webhooks")}
  }
}
w("contracts/dev/openapi.json", openapi)

w("contracts/dev/webhook-signing.json", {
  "name": "rout-webhook-signing", "version": VERSION, "attribution": "ROUT / Delplanche",
  "algorithm": "Ed25519",
  "headers": {
    "ROUT-Webhook-Id": "Unique delivery identifier (UUID). Receivers deduplicate on this value.",
    "ROUT-Webhook-Timestamp": "Unix seconds at signing time.",
    "ROUT-Webhook-Key-Id": "Identifier of the signing key; keys rotate without downtime by overlap.",
    "ROUT-Webhook-Signature": "Base64 Ed25519 signature over the canonical string."
  },
  "canonicalString": "v1.<timestamp>.<webhook-id>.<raw-request-body>",
  "rules": [
    "Sign the raw body bytes exactly as sent; never re-serialise JSON before verifying.",
    "Reject deliveries whose timestamp differs from receiver time by more than 300 seconds.",
    "Reject a webhook-id already processed within the retention window (replay).",
    "Compare and verify with a constant-time, audited Ed25519 implementation.",
    "A 2xx response acknowledges; anything else retries with exponential backoff and jitter.",
    "No shared HMAC secret: receivers hold only the public key, so a receiver leak cannot forge deliveries."
  ],
  "eventTypes": ["mail.delivered", "mail.bounced", "mail.complained",
                 "post.campaign.sent", "post.unsubscribed", "post.breaker.tripped",
                 "profile.updated", "handle.tombstoned"],
  "testVector": {"status": "BLOCKED",
                 "reason": "No signing key exists yet in this bundle; a fabricated vector would be theatre. "
                           "Publish a real vector with the first key ceremony."}
})
w("contracts/dev/webhook-signing.md", """# Webhook signing contract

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
""")

w("VERSION", VERSION + "\n")
w("README.md", f"""# rout-spec v{VERSION}

Attribution: ROUT / Delplanche. Licence intent: CC0 for prose,
MPL-2.0 for schemas, per ADR-000 (final licence files land with the
repository cut; this bundle is the content, not the repository).

This directory contains **0 executable code**. Generators and
validators live outside `spec/` in `tools/`.

## Contents

- `tokens/design-tokens.json` — archive paper and obsidian palettes,
  0 radius, 1px grid, serif/sans/mono stacks, tabular slashed-zero
  numerals, declared contrast pairs.
- `brand/` — BIMI SVG Tiny P/S marks (placeholder geometric rabbit;
  no logo source was available, nothing fetched or copied).
- `contracts/origins.json` — origin matrix: id, app, dev, docs,
  apexes, app.mail, app.post, admin. No God-Mode.
- `contracts/mail/` — tiers, RFC conformance matrix, delivery status,
  domain policy and append-only ledger schemas.
- `contracts/post/` — campaign, signed consent and suppression
  schemas, plus the sending policy (RFC 8058, 0.08% breaker).
- `contracts/dev/` — OpenAPI 3.1 contract draft and the Ed25519
  webhook signing contract (test vector BLOCKED, no key exists yet).
- `MANIFEST.sha256` — SHA-256 of every other file in this bundle.

Release tarball: built deterministically by `tools/build_release.py`
(sorted entries, fixed mtime/owner/mode, gzip mtime 0) and proven by
building twice and comparing hashes.
""")
print("done")
