#!/bin/sh
# Nitrokey GPG-bridge SIMULATION. No token is present in CI/local
# sandbox: a software Ed25519 OpenPGP key in a throwaway GNUPGHOME
# stands in for the card, exercising the exact file-exchange
# interface the ceremony uses (pub.asc out, msg in, sig.asc out,
# verify). This proves the bridge interface, NOT hardware.
# Real Nitrokey 3C card interaction remains BLOCKED until hardware.
set -eu
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export GNUPGHOME="$T/gnupg"; mkdir -p "$GNUPGHOME"; chmod 700 "$GNUPGHOME"
if gpg --batch --card-status >/dev/null 2>&1; then
  echo "NOTE: a card is present; simulation still uses software key"
else
  echo "BLOCKED-HARDWARE: no OpenPGP card present (expected); running SIMULATION"
fi
gpg --batch --passphrase '' --quick-generate-key 'ROUT Genesis Sim <sim@rout.be>' ed25519 sign never
gpg --batch --armor --export 'sim@rout.be' > "$T/pub.asc"
printf 'rout genesis v0 bridge rehearsal\n' > "$T/msg.txt"
gpg --batch --yes --pinentry-mode loopback --passphrase '' --armor --detach-sign -o "$T/sig.asc" "$T/msg.txt"
# Fresh verifier homedir: import pub, verify. Tamper must fail.
export GNUPGHOME="$T/verify"; mkdir -p "$GNUPGHOME"; chmod 700 "$GNUPGHOME"
gpg --batch --import "$T/pub.asc" 2>/dev/null
gpg --batch --verify "$T/sig.asc" "$T/msg.txt" 2>&1 | grep -i 'Good signature'
printf 'tampered\n' > "$T/msg2.txt"
if gpg --batch --verify "$T/sig.asc" "$T/msg2.txt" >/dev/null 2>&1; then
  echo "FAIL tampered message verified"; exit 1
fi
echo "PASS gpg bridge SIMULATION (software key, interface only, no hardware claim)"
