# OpenBao production rehearsal config: Raft integrated storage, mTLS listener,
# Shamir seal (3-of-5) until auto-unseal KMS decision.
# CI runs this exact shape for real (openbao_rehearsal.py, digest-pinned
# image from images.lock.json): non-dev raft, mTLS listener requiring a
# client certificate, Shamir init 5 shares / threshold
# 3, seal/unseal cycle, restart persistence. Dynamic DB creds (900s) are
# proven by the #122 neon-exit harness against real PG18; staging repeats
# both with production PKI (GAP until Level 2 + dc4-a).
ui = false
# OpenBao >= 2.x dropped mlock support: enabling mlock is a fatal
# config error (proven in rehearsal CI). The host MUST run with swap
# disabled or encrypted instead (single_sovereign host hardening gate).
api_addr = "https://bao.internal:8200"
cluster_addr = "https://bao.internal:8201"
storage "raft" {
  path = "/var/lib/openbao/raft"
  node_id = "bao-single-1"
}
listener "tcp" {
  address = "[::]:8200"
  tls_cert_file = "/etc/openbao/tls/cert.pem"
  tls_key_file = "/etc/openbao/tls/key.pem"
  tls_min_version = "tls13"
  tls_require_and_verify_client_cert = true
  tls_client_ca_file = "/etc/openbao/tls/ca.pem"
}
# Seal: Shamir 3-of-5 at init (bao operator init -key-shares=5 -key-threshold=3).
# Shares held offline by Jona + sealed envelopes; never in git/env/CI secrets.
# Dynamic creds: database secrets engine, default_ttl=900s max_ttl=900s (see
# infra/neon-exit/openbao-database-dynamic-roles.json from #122).
# Telemetry must not log client IPs:
telemetry {
  disable_hostname = true
  usage_gauge_period = "0s"
}
