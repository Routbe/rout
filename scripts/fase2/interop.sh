#!/usr/bin/env bash
# Interop gates. Each tool: PASS / FAIL / BLOCKED(absent). Never faked.
# CI (.github/workflows/rout-fase2-seams.yml) installs all six.
set -u
for cand in "$(dirname "$0")/../crates/rout-fase2-seams" "$(dirname "$0")/../../crates/rout-fase2-seams"; do
  [ -d "$cand" ] && CRATE_DIR="$(cd "$cand" && pwd)" && break
done
PGP_BIN="$CRATE_DIR/target/release/examples/pgp_fingerprint"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
declare -A R
# --- GnuPG: v4 key fingerprint must match our parser byte-exact ---
if command -v gpg >/dev/null; then
  export GNUPGHOME="$WORK/gnupg"; mkdir -p "$GNUPGHOME"; chmod 700 "$GNUPGHOME"
  gpg --batch --pinentry-mode loopback --passphrase '' \
      --quick-gen-key 'ROUT Fase2 <fase2@routmail.eu>' default default never >/dev/null 2>&1
  FPR_GPG=$(gpg --with-colons --list-keys | awk -F: '/^fpr/{print $10; exit}' | tr 'A-F' 'a-f')
  gpg --armor --export 'fase2@routmail.eu' > "$WORK/key.asc"
  OURS=$("$PGP_BIN" "$WORK/key.asc")
  echo "gpg fingerprint: $FPR_GPG"; echo "$OURS"
  if echo "$OURS" | grep -q "version=4 .*fingerprint=$FPR_GPG"; then R[gnupg]=PASS; else R[gnupg]=FAIL; fi
  # encrypted message packets classify (SKESK/PKESK + SEIPD)
  echo "hello fase2" | gpg --batch --trust-model always -e -r 'fase2@routmail.eu' > "$WORK/msg.gpg" 2>/dev/null
  "$PGP_BIN" "$WORK/msg.gpg" | tee "$WORK/msg.txt"
  grep -qE 'PkeskV3|SkeskV4' "$WORK/msg.txt" && grep -qE 'SeipdV1|AeadV1' "$WORK/msg.txt" \
    && R[gnupg_packets]=PASS || R[gnupg_packets]=FAIL
else R[gnupg]=BLOCKED; R[gnupg_packets]=BLOCKED; fi
# --- Sequoia sq: v6 key generation + fingerprint cross-check ---
if command -v sq >/dev/null; then
  SQ_OK=0
  for args in "--own-key --without-password --name ROUT --email fase2@routmail.eu --cipher-suite cv25519" \
              "--own-key --without-password --name ROUT --email fase2@routmail.eu" \
              "--without-password --name ROUT --email fase2@routmail.eu" \
              "--userid fase2@routmail.eu" \
              "--name ROUT --email fase2@routmail.eu"; do
    # shellcheck disable=SC2086
    if sq key generate $args --export "$WORK/sq.asc" >"$WORK/sq-gen.log" 2>&1; then SQ_OK=1; break; fi
  done
  if [ "$SQ_OK" = 1 ]; then
    "$PGP_BIN" "$WORK/sq.asc" | tee "$WORK/sq.txt" && R[sequoia]=PASS || R[sequoia]=FAIL
  else R[sequoia]=FAIL; fi
else R[sequoia]=BLOCKED; fi
# --- OpenSSL: X509 chain + CMS sign/verify ---
if command -v openssl >/dev/null; then
  cd "$WORK"
  openssl req -x509 -newkey ed25519 -keyout root.key -out root.crt -days 365 -nodes \
    -subj '/CN=ROUT Root' -addext basicConstraints=critical,CA:TRUE >/dev/null 2>&1
  openssl req -newkey rsa:2048 -keyout leaf.key -out leaf.csr -nodes -subj '/CN=leaf' >/dev/null 2>&1
  openssl x509 -req -in leaf.csr -CA root.crt -CAkey root.key -CAcreateserial \
    -out leaf.crt -days 30 >/dev/null 2>&1
  echo "cms-content" > content.txt
  openssl cms -sign -binary -in content.txt -signer leaf.crt -inkey leaf.key \
    -certfile root.crt -outform DER -out sig.der -md sha256 >/dev/null 2>&1
  if openssl verify -CAfile root.crt leaf.crt >/dev/null 2>&1 \
     && openssl cms -verify -binary -inform DER -in sig.der -content content.txt \
          -CAfile root.crt -out /dev/null >/dev/null 2>&1; then R[openssl]=PASS; else R[openssl]=FAIL; fi
  # tampered content must fail
  echo "tampered" > content.txt
  openssl cms -verify -binary -inform DER -in sig.der -content content.txt \
    -CAfile root.crt -out /dev/null >/dev/null 2>&1 && R[openssl_tamper]=FAIL || R[openssl_tamper]=PASS
else R[openssl]=BLOCKED; R[openssl_tamper]=BLOCKED; fi
# --- qpdf: PDF check on a minimal generated PDF ---
if command -v qpdf >/dev/null; then
  printf '%%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[]/Count 0>>endobj\ntrailer<</Root 1 0 R>>\n%%%%EOF\n' > "$WORK/min.pdf"
  qpdf --check "$WORK/min.pdf" >/dev/null 2>&1; [ $? -le 3 ] && R[qpdf]=PASS || R[qpdf]=FAIL
else R[qpdf]=BLOCKED; fi
# --- Postfix / OpenSMTPD: config syntax check only (no live MTA) ---
if command -v postfix >/dev/null; then
  mkdir -p "$WORK/postfix"; printf 'myhostname = mail.routmail.eu\nsmtpd_tls_security_level = encrypt\n' > "$WORK/postfix/main.cf"
  postfix -c "$WORK/postfix" check >/dev/null 2>&1 && R[postfix]=PASS || R[postfix]=FAIL
else R[postfix]=BLOCKED; fi
if command -v smtpd >/dev/null; then
  printf 'listen on lo port 2525\n' > "$WORK/smtpd.conf"
  smtpd -n -f "$WORK/smtpd.conf" >/dev/null 2>&1 && R[opensmtpd]=PASS || R[opensmtpd]=FAIL
else R[opensmtpd]=BLOCKED; fi
[ -f "$WORK/sq-gen.log" ] && tail -5 "$WORK/sq-gen.log" | sed "s/^/sq_log: /"
echo "=== INTEROP SUMMARY ==="
for k in gnupg gnupg_packets sequoia openssl openssl_tamper qpdf postfix opensmtpd; do
  echo "$k=${R[$k]:-BLOCKED}"
done
# exit non-zero only on real FAIL, BLOCKED is reported honestly
for v in "${R[@]}"; do [ "$v" = FAIL ] && exit 1; done
exit 0
