# Pinnacle CMS: nameConstraints + OCSP + cargo-vet GAP

Gestapeld op #140 (wave6 CMS chain/CRL profile). Prepare-only.

- `nameConstraints` (RFC 5280 4.2.1.10) geparseerd + afgedwongen in
  `verify_certificate_chain`: permitted/excluded subtrees voor
  dNSName, rfc822Name, URI-host, iPAddress CIDR, directoryName;
  onbekende GeneralName-vorm onder actieve constraints weigert.
  Voorheen weigerde kritieke NC als unknown-critical.
- OCSP (RFC 6960) bedraad in dezelfde verificatiepad:
  `verify_certificate_chain_with_ocsp` + CMS-profiel
  `verify_hybrid_pades_cms_with_chain_ocsp`. SHA-256 CertID only
  (SHA-1 weigert), issuer- of gedelegeerde responder (EKU OCSP
  Signing), nextUpdate verplicht, nonce-binding, good/revoked/
  unknown/stale/missing/tampered allemaal exact geweigerd.
- Harness `pinnacle_cms_ocsp_harness`: echte hybrid CMS onder
  NC-constrained intermediate, 11+ negatieve gevallen.
- cargo-vet: net-scope 0, crypto/auth exact GAP-lijst in GAP.md
  met ratchet (97), geen verborgen exemptions.
