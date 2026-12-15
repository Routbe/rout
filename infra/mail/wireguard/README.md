# WireGuard EU relay — the port-25-blocked path

Feature flag: `MAIL_EGRESS_MODE=direct|wireguard-relay` (default
`direct`, see `../domains.json`). This directory is config intent only;
no relay is provisioned and no key material exists here.

## Why

If Infomaniak Public Cloud blocks outbound/inbound port 25 or cannot
set forward-confirmed PTR on the mail IPs (open question in the
INK-WZY-83648-794 family), Stalwart still runs on the Swiss stack and
only the SMTP edge moves: one own EU relay node with clean IPs, PTR
control and port 25, connected over WireGuard. Same Stalwart queue,
same DKIM/SPF/DMARC identity, flag flip instead of re-architecture.
The relay is a dumb pipe: it holds no mailboxes, no DKIM keys and no
queue at rest, so its compromise leaks transit metadata, not mail.

## Shape

- Inbound: MX -> relay:25 -> WireGuard -> Stalwart:25 with PROXY
  protocol v2, so SPF, rate limits and abuse signals see the real
  client IP, never the relay's.
- Outbound: Stalwart -> WireGuard -> relay egress IP (PTR
  `mx1.rout.be`, SPF `mx` covers it, DKIM alignment unchanged).
- Only SMTP crosses the tunnel. Submission (465/587), IMAP (993) and
  JMAP stay on the Swiss stack behind the own edge.
- Fail-closed: tunnel down = queue holds and alarms
  (`on-egress-failure = hold-and-alarm`). There is no fallback to
  ImprovMX, Brevo or Infomaniak in either egress mode.
- Relay nftables: default-deny; forward only 25/tcp to/from the tunnel
  peer; no SSH from the internet (WireGuard management plane only).

## Files

- `relay.conf.example` — relay side (placeholders only).
- `stalwart.conf.example` — Stalwart node side (placeholders only).

Keys are generated on the nodes at provision time and never enter this
repo; the examples name the slots, not values.
