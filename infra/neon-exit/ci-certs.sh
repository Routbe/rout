#!/usr/bin/env bash
# Throwaway CI PKI for the Neon-exit harness: one internal CA,
# server certs for both PG18 containers, and client certs that
# mirror the OpenBao PKI role (CN = login role, 15-minute TTL)
# plus the two negatives the auth matrix needs (wrong CN, expired).
# Nothing here is production material; the directory is deleted
# with the runner. Usage: ci-certs.sh <output-dir>
set -euo pipefail
dir="${1:?output dir required}"
mkdir -p "$dir" && cd "$dir"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout ca.key -out ca.crt -days 2 -subj "/CN=rout-exit-ci-ca" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

# Server certs (SAN covers both container hostnames + localhost).
for name in server-src server-dst; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$name.key" -out "$name.csr" -subj "/CN=rout-exit-src" 2>/dev/null
  openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key \
    -CAcreateserial -out "$name.crt" -days 2 -copy_extensions none \
    -extfile <(printf "subjectAltName=DNS:rout-exit-src,DNS:rout-exit-dst,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n") \
    2>/dev/null
done

# Client certs via openssl ca so validity windows are exact:
# 15 minutes for the real roles (the OpenBao PKI TTL), already
# expired for the negative.
cat > ca.cnf <<'CNF'
[ca]
default_ca = CA_default
[CA_default]
database = ca-db.txt
serial = ca-serial.txt
new_certs_dir = .
private_key = ca.key
certificate = ca.crt
default_md = sha256
policy = policy_any
copy_extensions = none
x509_extensions = v3_client
unique_subject = no
[policy_any]
commonName = supplied
[v3_client]
basicConstraints = critical,CA:FALSE
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
CNF
touch ca-db.txt
echo 1000 > ca-serial.txt

issue_client() { # name cn startdate enddate
  local name="$1" cn="$2" start="$3" end="$4"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$name.key" -out "$name.csr" -subj "/CN=$cn" 2>/dev/null
  openssl ca -batch -config ca.cnf -in "$name.csr" -out "$name.crt" \
    -startdate "$start" -enddate "$end" 2>/dev/null
}

now_start="$(date -u -d '-1 minute' +%y%m%d%H%M%SZ)"
in_15min="$(date -u -d '+15 minutes' +%y%m%d%H%M%SZ)"
yesterday="$(date -u -d '-1 day' +%y%m%d%H%M%SZ)"
hour_ago="$(date -u -d '-1 hour' +%y%m%d%H%M%SZ)"

issue_client client-rout_runtime_app rout_runtime_app "$now_start" "$in_15min"
issue_client client-rout_admin rout_admin "$now_start" "$in_15min"
issue_client client-replicator replicator "$now_start" "$in_15min"
issue_client client-expired rout_runtime_app "$yesterday" "$hour_ago"

cat > pg_hba.conf <<'HBA'
# CI throwaway only: local trust for setup inside the containers.
# Production template is pg_hba.conf.template (peer, no trust).
local all all trust
hostssl all all 0.0.0.0/0 scram-sha-256 clientcert=verify-full
hostssl all all ::/0 scram-sha-256 clientcert=verify-full
hostssl replication replicator 0.0.0.0/0 scram-sha-256 clientcert=verify-full
hostssl replication replicator ::/0 scram-sha-256 clientcert=verify-full
host all all 0.0.0.0/0 reject
host all all ::/0 reject
host replication all 0.0.0.0/0 reject
host replication all ::/0 reject
HBA

openssl x509 -in client-rout_runtime_app.crt -noout -subject -enddate
chmod 600 ./*.key
# Containers run postgres as uid 70; keys readable by it alone.
if [ "$(id -u)" = "0" ] || sudo -n true 2>/dev/null; then
  sudo chown -R 70:70 "$dir" 2>/dev/null || chown -R 70:70 "$dir" || true
  sudo chmod 700 "$dir" 2>/dev/null || chmod 700 "$dir" || true
fi
echo "ci certs ready in $dir"
