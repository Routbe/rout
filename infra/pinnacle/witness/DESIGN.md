# Externe transparency witness — tweede EU-jurisdictie

- Log: CH (Infomaniak Public Cloud Genève, eigen account/operator).
- Witness 1: NL, andere provider + andere operator.
- Witness 2: DE, derde provider + derde operator.
- Quorum: 2 cosignatures uit 2 verschillende jurisdicties vóór een
  checkpoint "anchored" heet; nodes weigeren start zonder quorum
  (behalve expliciete first-checkpoint provisioning).
- Witness ziet alleen checkpoints (size/root/timestamp), nooit
  entries of user data. State durable vóór cosign (fsync+rename).
- Sleutels: Ed25519, gegenereerd op de witness-host (HSM voorkeur),
  vkey gepubliceerd via gesigneerde commit + DNSSEC TXT; enrolment
  is operator-werk met eigen akkoord, geen CI/agent-actie.
- PoC in deze PR bewijst protocolmechaniek (cosign, equivocation-
  weigering, rollback-weigering, quorum, persistentie). GAP: echte
  NL/DE-hosts, operator-onafhankelijkheid en DNSSEC-publicatie zijn
  deployment-eigenschappen die localhost-PoC niet kan bewijzen.
