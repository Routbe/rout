#!/usr/bin/env bash
# ROUT internal PKI: separate service mTLS CA and admin client CA.
# Roots offline, issuing intermediates on tmpfs, no key in git.
# See infra/pki/README.md. Requires openssl 3.x.
set -euo pipefail
umask 077

die() { echo "FAIL $*" >&2; exit 1; }
need_openssl() { command -v openssl >/dev/null || die "openssl not installed"; }

guard_outdir() {
  local dir="$1"
  case "$dir" in
    /run/*|/dev/shm/*) ;;
    *) [ "${ROUT_PKI_ALLOW_DISK:-}" = 1 ] ||
         die "refusing to write CA material outside tmpfs ($dir); set ROUT_PKI_ALLOW_DISK=1 only for tests";;
  esac
}

ca_config() {
  # $1 dir, $2 ca cert, $3 ca key, $4 policy section name
  cat > "$1/openssl.cnf" <<CNF
[ ca ]
default_ca = rout_ca
[ rout_ca ]
database = $1/index.txt
serial = $1/serial
new_certs_dir = $1/certs
certificate = $2
private_key = $3
default_md = sha384
policy = policy_any
copy_extensions = none
[ policy_any ]
commonName = supplied
[ req ]
distinguished_name = dn
[ dn ]
[ v3_root ]
basicConstraints = critical,CA:true,pathlen:1
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[ v3_issuing ]
basicConstraints = critical,CA:true,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[ v3_server ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[ v3_client ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[ crl_ext ]
authorityKeyIdentifier = keyid:always
CNF
}

init_ca() {
  # $1 kind (service|admin), $2 dir
  local kind="$1" dir="$2"
  need_openssl; guard_outdir "$dir"
  [ -e "$dir/root.key" ] && die "$dir already initialised"
  mkdir -p "$dir/certs"; chmod 700 "$dir"
  : > "$dir/index.txt"; echo 1000 > "$dir/serial"; echo 1000 > "$dir/crlnumber"
  # Offline root, EC P-384, 10 years.
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$dir/root.key" 2>/dev/null
  ca_config "$dir" "$dir/root.crt" "$dir/root.key"
  openssl req -x509 -new -key "$dir/root.key" -days 3650 -sha384 \
    -subj "/CN=rout-$kind-root" -extensions v3_root -config "$dir/openssl.cnf" \
    -out "$dir/root.crt" 2>/dev/null
  # Issuing intermediate, 3 years, pathlen 0.
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$dir/issuing.key" 2>/dev/null
  openssl req -new -key "$dir/issuing.key" -subj "/CN=rout-$kind-issuing" \
    -config "$dir/openssl.cnf" -out "$dir/issuing.csr" 2>/dev/null
  openssl ca -batch -config "$dir/openssl.cnf" -extensions v3_issuing -days 1095 \
    -in "$dir/issuing.csr" -out "$dir/issuing.crt" 2>/dev/null
  rm -f "$dir/issuing.csr"
  # Re-point the CA config at the issuing intermediate for leaf work.
  ca_config "$dir" "$dir/issuing.crt" "$dir/issuing.key"
  cat "$dir/issuing.crt" "$dir/root.crt" > "$dir/chain.crt"
  chmod 600 "$dir"/*.key
  echo "initialised rout-$kind CA in $dir (root offline after ceremony; chain: chain.crt)"
}

issue_leaf() {
  # $1 dir, $2 name, $3 cn, $4 profile (v3_server|v3_client), $5 days, $6 SAN or empty
  local dir="$1" name="$2" cn="$3" profile="$4" days="$5" san="${6:-}"
  need_openssl; guard_outdir "$dir"
  [ -f "$dir/issuing.key" ] || die "$dir is not an initialised CA"
  [ -e "$dir/certs/$name.key" ] && die "$name already issued; revoke and use a new name"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 \
    -out "$dir/certs/$name.key" 2>/dev/null
  openssl req -new -key "$dir/certs/$name.key" -subj "/CN=$cn" \
    -config "$dir/openssl.cnf" -out "$dir/certs/$name.csr" 2>/dev/null
  if [ -n "$san" ]; then
    # SAN leaves need the full extension set in one extfile section;
    # -extfile alone would replace the profile extensions.
    local eku="serverAuth"; [ "$profile" = v3_client ] && eku="clientAuth"
    cat > "$dir/.leaf-ext.cnf" <<EXT
[ leaf_ext ]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = $eku
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
subjectAltName = $san
EXT
    openssl ca -batch -config "$dir/openssl.cnf" -extfile "$dir/.leaf-ext.cnf" \
      -extensions leaf_ext -days "$days" \
      -in "$dir/certs/$name.csr" -out "$dir/certs/$name.crt" 2>/dev/null ||
      die "issuance failed for $name"
    rm -f "$dir/.leaf-ext.cnf"
  else
    openssl ca -batch -config "$dir/openssl.cnf" -extensions "$profile" -days "$days" \
      -in "$dir/certs/$name.csr" -out "$dir/certs/$name.crt" 2>/dev/null ||
      die "issuance failed for $name"
  fi
  rm -f "$dir/certs/$name.csr"
  chmod 600 "$dir/certs/$name.key"
  echo "issued $name (CN=$cn, $profile, ${days}d) -> $dir/certs/$name.crt"
}

san_list() {
  # $1 dns csv, $2 ip csv -> subjectAltName value
  local out="" d i
  local IFS=','
  for d in $1; do [ -n "$d" ] && out="${out}DNS:$d,"; done
  for i in ${2:-}; do [ -n "$i" ] && out="${out}IP:$i,"; done
  printf '%s' "${out%,}"
}

cmd="${1:-}"; shift || true
case "$cmd" in
  init-service) init_ca service "${1:?output dir required}";;
  init-admin)   init_ca admin "${1:?output dir required}";;
  issue-service-server)
    dir="${1:?ca dir}"; name="${2:?name}"; dns="${3:?dns csv}"; ips="${4:-}"
    issue_leaf "$dir" "$name" "$name" v3_server 90 "$(san_list "$dns" "$ips")";;
  issue-service-client)
    dir="${1:?ca dir}"; cn="${2:?client CN = database role}"
    case "$cn" in rout_app|rout_admin|rout_omni_worker|rout_migrator|replicator|etcd-client|rout_edge) ;;
      *) die "service client CN must be a known role identity";;
    esac
    issue_leaf "$dir" "client-$cn" "$cn" v3_client 90 "";;
  issue-admin-client)
    # Local-key variant for staging/tests; production uses a hardware
    # token CSR via sign-admin-csr so the key never exists on a server.
    dir="${1:?ca dir}"; cn="${2:?admin identity}"
    issue_leaf "$dir" "$cn" "$cn" v3_client 30 "";;
  sign-admin-csr)
    dir="${1:?ca dir}"; csr="${2:?csr file}"; cn="${3:?admin identity}"
    need_openssl; guard_outdir "$dir"
    [ -f "$csr" ] || die "csr not found"
    openssl ca -batch -config "$dir/openssl.cnf" -extensions v3_client -days 30 \
      -in "$csr" -out "$dir/certs/$cn.crt" 2>/dev/null || die "CSR signing failed"
    echo "signed admin client certificate CN=$cn (30d) -> $dir/certs/$cn.crt";;
  revoke)
    dir="${1:?ca dir}"; cert="${2:?certificate to revoke}"
    need_openssl; guard_outdir "$dir"
    openssl ca -config "$dir/openssl.cnf" -revoke "$cert" 2>/dev/null ||
      die "revocation failed"
    echo "revoked $cert; run gencrl and publish to both edge nodes";;
  gencrl)
    dir="${1:?ca dir}"
    need_openssl; guard_outdir "$dir"
    openssl ca -config "$dir/openssl.cnf" -gencrl -crldays 7 \
      -out "$dir/crl.pem" 2>/dev/null || die "CRL generation failed"
    echo "CRL written to $dir/crl.pem (7d validity; regenerate on schedule)";;
  verify)
    dir="${1:?ca dir}"; cert="${2:?certificate}"; purpose="${3:?sslserver|sslclient}"
    need_openssl
    openssl verify -CAfile "$dir/root.crt" -untrusted "$dir/issuing.crt" \
      -purpose "$purpose" "$cert" || die "verification failed";;
  *) echo "usage: $0 init-service|init-admin|issue-service-server|issue-service-client|issue-admin-client|sign-admin-csr|revoke|gencrl|verify ..." >&2; exit 2;;
esac
