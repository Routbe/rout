# Policy: rout-ticket-rotator — the hourly rotation job writes the
# next ticket-key set and reads the current one to demote it to
# previous. No other path, no delete, no transit access.
path "secret/data/rout/edge/ticket-keys" {
  capabilities = ["read", "create", "update"]
}
path "secret/metadata/rout/edge/ticket-keys" {
  capabilities = ["read"]
}
path "secret/delete/rout/edge/ticket-keys" {
  capabilities = ["deny"]
}
path "transit/*" {
  capabilities = ["deny"]
}
path "sys/*" {
  capabilities = ["deny"]
}
