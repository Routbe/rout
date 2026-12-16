# Apex golf 4 — OpenBao trio / HNDL / cutover / DR / Neon-wipe

CI-bewijs (`apex-vault.yml`, echte digest-gepinde containers, €0, geen
live infra): 3-node OpenBao Raft met mTLS (TLS 1.3, client-cert
verplicht, geen-cert geweigerd), Shamir 5/3 (2 shares + foute share
blijven sealed), KV/Transit replicatie, dynamische PG-creds 900s
(login werkt, revoke = login dood), leader-kill quorum + herstart
rejoin, Raft-snapshot → blanco node restore met oude shares,
PG logical-replication cutover (0334-marker, Merkle 0-drift,
1-rij-tamper = abort-detectie, drain <5s), blanco DR-restore met
gemeten synthetische RTO, HNDL-envelope ML-KEM-768+X25519+
AES-256-GCM-SIV (roundtrip/tamper/wrong-seed) waarmee de DR-dump
wordt geseald en heropend vóór restore-assert in dezelfde job.

Eerlijke grenzen / GAP (staging, eigen akkoord):
- At-rest/ZK blijft RVE1 ML-KEM-1024+X25519 (sterker); 768 is het
  transport/backup-profiel, geen afzwakking.
- Productie-PKI-ceremonie, Shamir-share-custody, host swap/mlock-gate
  (OpenBao ≥2.x dropte mlock: swap uit/versleuteld is de gate),
  snapshot via object-storage-diode: staging.
- Echte Neon-publisher, productieload-drain, gemeten prod-RPO/RTO
  (budget RPO ≤60s / RTO ≤3600s): staging; CI-RTO is synthetisch.
- OpenBao-imagepin is de amd64-digest uit #127; productiepin +
  mirror/Cosign/SBOM in pins.json blijft vereist vóór staging-pull.

## Neon wipe-runbook (na cutover, apart akkoord)
1. Crypto-shred eerst: Transit-keys/DEKs vernietigen, 404-readback.
2. Blanco DR-restore geverifieerd (Merkle-match) vóór elke deletie.
3. Sweep: rows/objects/snapshots/WAL/api-keys/branches allemaal 0 —
   `wipe_gate.py` weigert anders (plan-only, verwijdert niets).
4. Provider-deletion aanvragen, afwezigheid verifiëren (API + DNS).
5. Provider-deletion-proof zelf is GAP tot Neon dat aantoonbaar levert.
File-overwrite wordt nergens als wipe-bewijs geclaimd (SSD/CoW).
