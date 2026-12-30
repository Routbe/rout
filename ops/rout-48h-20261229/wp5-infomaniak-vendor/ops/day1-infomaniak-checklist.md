# ROUT / Delplanche — Day-1 Infomaniak checklist: 7 empty projects

Owner steps only. No credentials in this file, none requested in chat.
Goal of day 1: seven **empty** projects with correct names/quotas and
nothing running, nothing billed beyond the project containers themselves.
Do NOT touch the existing `rout-staging` project (PCP-7C2W7G3).
Production gen59 stays frozen throughout.

## Before you start

- [ ] Log in to the Infomaniak Manager with the owner account (2FA on).
- [ ] Open Public Cloud; confirm you are in the correct organisation and
      that `rout-staging` is visible — and leave it exactly as it is.
- [ ] Decide the region once (same region for all seven; record it in the
      apply-gate change, not in chat).

## Create each project (repeat 7×, one at a time)

Names, exactly: `rout-prod-edge`, `rout-prod-core`, `rout-prod-admin`,
`rout-prod-mail`, `rout-prod-post`, `rout-prod-connectors`, `rout-worm-vault`.

For each name:

- [ ] Public Cloud → create project → name exactly as above.
- [ ] No users invited, no application credential created yet (credentials
      are issued per generation at apply time, single-project, TTL ≤ 24h).
- [ ] No instance, volume, network, floating IP or object container created.
- [ ] Quota check: request/confirm quota headroom for the node plan in
      `iac/projects.yaml` (edge 2×4 GiB, core 2×8 GiB, admin 1×4 GiB,
      mail 2×8 GiB, post 1×4 GiB, connectors 1×8 GiB, worm 1×4 GiB).
      If quota is insufficient, open a support request naming the project
      and the numbers — do not oversize flavors to "make it fit".
- [ ] Screenshot or note the new project ID next to its name in your own
      records (IDs are identifiers; they go in the apply-gate change,
      not in chat).

## After all seven

- [ ] Project list shows 8 projects total: existing `rout-staging` +
      the 7 new empty ones. Nothing else created, nothing renamed.
- [ ] Each new project: 0 instances, 0 volumes, 0 floating IPs,
      0 application credentials, billing shows no running resources.
- [ ] Stop here. Day 1 ends with empty projects; OpenTofu apply, image
      pinning, credentials and DNS are separate gates with their own GO.

## If something looks wrong

- Wrong name created → delete the empty project immediately and recreate
  with the exact name (empty = no data loss; never rename-and-keep).
- Quota refusal → stop, note the exact message, ask before paying for a
  higher tier. No resource creation/spending without explicit GO.
- Anything prompts for a secret/token to paste somewhere → stop; secrets
  go through the secure card flow only, never chat, never this checklist.
