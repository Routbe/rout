# 3-zone immutable-node policy (Edge / Connector-Broker / Core)

ADR-000 topology prep for Knip 1/4: every node belongs to exactly
one zone, boots a dm-verity read-only root, runs one hardened
systemd service, and sits behind default-drop nftables whose
accepts are exactly the zone allowlist.

| zone | inbound tcp | egress tcp | capabilities |
|---|---|---|---|
| edge | 80, 443 | 8443 (to broker) | CAP_NET_BIND_SERVICE |
| connector-broker | 8443 (from edge) | 8443 (to core), 443 (provider APIs) | none |
| core | 8443 (from broker) | none | none |

No SSH anywhere (port 22 is rejected by the verifier even if a
zone contract asks for it). Core zero-egress is a fixed ceiling:
`zone.json` may narrow a zone, never widen it past the ceilings
hard-coded in `verify.py`.

## Verify

```sh
python3 infra/zones/verify.py
python3 -m unittest infra.tests.test_zones_policy
sudo infra/zones/netns_test.sh   # runtime packet-drop proof
```

`netns_test.sh` builds real Linux network namespaces joined by
veth pairs, loads each shipped `node.nft` verbatim inside its
zone namespace, and probes actual packets: allowed inbound and
egress ports connect; denied ports (SSH 22 everywhere, all core
egress incl. 443/8443) time out against listeners proven alive
over loopback; UDP gets no reply on any zone; peer-to-peer
traffic through the zone drops even with `ip_forward=1`.
Namespaces are deleted on exit and the host ruleset is never
touched. An environment that cannot create namespaces exits
`BLOCKED` (3) with the exact refusal, never a silent pass.

`verify.py` cross-checks artifacts against contract: nftables
policy/ports/wildcards, 21 systemd hardening directives with
exact values, capability sets, non-root user, minimal address
families, and the dm-verity policy (required, read-only root,
`restart|panic`, no writable overlay, sha256 root-hash pin).

Honest state: root hashes are `PINNED_AT_BUILD` templates — the
real hash exists only once an image is built, so the verifier
reports `TEMPLATE`, not a pinned PASS, and rejects the token
outside template mode and all-zero hashes. No node image, host
or firewall is changed by this directory; it is policy + proof
that a weakened policy fails (15 negative mutation tests)
and that the shipped rulesets drop real packets as contracted.
