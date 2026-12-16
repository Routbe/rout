# Apex golf 5 — Stalwart dual transport / relay / anti-loop

CI-bewijs (`apex-mail.yml`, €0, geen live DNS/mail):
- Anti-loop: alias-graaf cyclusdetectie bij aanmaak (A→B→A en
  self-ref geweigerd), own-Received hop-cap 10 met queue-hold zonder
  DSN-storm, Message-ID dedup-venster, null reverse-path nooit
  forwarden, fan-out/diepte-caps, auto-reply-onderdrukking
  (Auto-Submitted/List-Id/Precedence + auth/system nooit), echo-loop
  stopt op cap door telling (10), niet door timeout.
- SRS rewrite/verify (HMAC, expiry, tamper geweigerd); ARC-keten-
  validatie (contigu, geen pass-na-fail).
- Dual transport fail-closed: direct alleen met port-25 + FCrDNS-PTR
  proof, wireguard-relay alleen met tunnel-proof, onbekende modus
  (brevo) geweigerd — nooit provider-fallback.
- WireGuard-relay e2e in netns: echte WG-handshake, SMTP via relay
  met PROXY v2 (client-IP behouden), tunnel-down = 421 queue-hold.
- DNS-auth desired-state validatie per zone: MX, SPF exact
  `mx -all`, DMARC p=reject, MTA-STS, TLS-RPT, dual DKIM
  ed25519+rsa, TLSA 3 1 1 uit echt certificaat, BIMI-formaat als
  aanwezig (afwezig vóór DMARC-soak is correct; CMC/VMC-besluit Jona).
- Dual DKIM-rotatiegate: successor gepubliceerd, overlap ≥ TTL,
  geen gat, oude selector retireert.
- At-rest queue-sealing AES-256-CTR+HMAC EtM: onleesbaar zonder DEK,
  tamper geweigerd.
- Warmup caps 50→5000 met pauze bij bounce >2%/complaint >0,1%,
  auth/system nooit warmup; decommission-sequentie add-don't-swap →
  demote-50 → 7d-soak → remove → provider-deletion alleen met akkoord.

GAP (staging, eigen akkoord): Stalwart ARC-sealing (verify-only
native; sidecar nodig, blokkeert dlp.li-forwarding-cutover), echte
relay-IP/PTR/port-25-reputatie of dc4-a direct-proof, extern SMTP-e2e
met validators, Transit-wrapped DEK voor at-rest (CI bewijst
onleesbaar-zonder-DEK op infra-laag), BIMI-activering na soak,
kapotte-TLSA queue-hold op staging-peer.
