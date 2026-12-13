/**
 * RFC 9116 security.txt body.
 *
 * Prepared unsigned: ROUT has no published PGP signing key yet, and a key
 * must never be invented in code. Once the owner generates the security
 * key offline (custody note in docs/security/BROWSER-HARDENING.md), this
 * exact body gets PGP-clearsigned and an Encryption field pointing at the
 * published public key; the route then serves the signed text verbatim.
 */
export const SECURITY_TXT = [
  "Contact: mailto:hallo@rout.be",
  "Contact: https://rout.be/contact",
  "Expires: 2027-06-12T00:00:00.000Z",
  "Preferred-Languages: nl, en, fr, de",
  "Canonical: https://rout.be/.well-known/security.txt",
  "Policy: https://rout.be/security",
  "",
].join("\n");
