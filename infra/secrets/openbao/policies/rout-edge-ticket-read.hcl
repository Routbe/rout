# Policy: rout-edge-ticket-read — edge nodes read the current TLS
# session-ticket key set, nothing else. Rotation writes happen only
# under rout-ticket-rotator. Keys are RAM-only on the edge
# (tmpfs, mode 0600, infra/scripts/ticket-key-rotation.py).
path "secret/data/rout/edge/ticket-keys" {
  capabilities = ["read"]
}
path "secret/metadata/rout/edge/ticket-keys" {
  capabilities = ["read"]
}
path "secret/data/rout/*" {
  capabilities = ["deny"]
}
path "transit/*" {
  capabilities = ["deny"]
}
path "sys/*" {
  capabilities = ["deny"]
}
