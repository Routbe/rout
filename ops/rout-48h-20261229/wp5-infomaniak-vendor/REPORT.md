# ROUT / Delplanche — WP5 REPORT

Blueprint + local proof only. Production gen59 frozen; 0 deploys/merges/tokens/revokes/paid provisioning/DNS/live mutations. Existing rout-staging (PCP-7C2W7G3) untouched, read-only reference.

## Counts: PASS 109 / FAIL 0 / BLOCKED 4 / TOTAL 113

Deterministic fixture bundle SHA-256 (built twice, identical): `c4519b9f31c60492272f6da64cb8bd43c32e22fd7179f09de600fcfd572b87bc`

## Results

| Group | Check | Status | Detail |
|---|---|---|---|
| dns | zone rout.be.zone (active) | PASS | clean |
| dns | zone routmail.eu.profile-a-defensive.zone (defensive) | PASS | clean |
| dns | zone routmail.eu.profile-b-active.zone (active) | PASS | clean |
| dns | zone routpost.eu.zone (defensive) | PASS | clean |
| dns | zone rout.dlp.li.zone (defensive) | PASS | clean |
| dns | zone dlp.li.target.zone (active) | PASS | clean |
| dns-mutation | spf softfail ~all accepted? | PASS | rejected: routmail.eu: SPF must end -all: v=spf1 ~all; routmail.eu: defensive SPF must be exactly 'v=spf1 -all' |
| dns-mutation | spf +all accepted? | PASS | rejected: routmail.eu: SPF must end -all: v=spf1 +all; routmail.eu: defensive SPF must be exactly 'v=spf1 -all' |
| dns-mutation | dmarc p=none accepted? | PASS | rejected: _dmarc.routmail.eu: DMARC weaker than reject forbidden |
| dns-mutation | dmarc pct=50 accepted? | PASS | rejected: _dmarc.routmail.eu: DMARC missing pct=100: v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; pct=50; rua=mailto:hallo@rout.be; fo=1 |
| dns-mutation | null-mx removed accepted? | PASS | rejected: routmail.eu: defensive profile requires Null MX '0 .', found ['10 mx.evil.example.'] |
| dns-mutation | caa removed accepted? | PASS | rejected: CAA issue pin (letsencrypt.org) missing; CAA issuewild ";" (deny wildcard issuance) missing; CAA iodef missing |
| dns-mutation | wildcard A accepted? | PASS | rejected: wildcard A forbidden: * IN A 192.0.2.99 |
| dns-mutation | private A accepted? | PASS | rejected: A routmail.eu=10.0.0.10 not in documentation range (blueprint) |
| dns-mutation | second spf accepted? | PASS | rejected: routmail.eu: exactly one SPF required, found 2; routmail.eu: defensive SPF must be exactly 'v=spf1 -all' |
| dns-mutation | empty wildcard dkim removed accepted? | PASS | rejected: routmail.eu: defensive empty wildcard DKIM required, found [] |
| dns-mutation | dkim test mode t=y accepted? | PASS | rejected: routmail.eu: DKIM s1 test mode t=y forbidden |
| dns-mutation | dual dkim -> single accepted? | PASS | rejected: routmail.eu: DKIM s2 (rsa, apply-gate key) missing/invalid: [] |
| dns-mutation | dane tlsa removed accepted? | PASS | rejected: routmail.eu: DANE TLSA 3 1 1 missing |
| dns-mutation | mx target cname accepted? | PASS | rejected: MX target mx.routmail.eu is a CNAME (forbidden) |
| dns-mutation | send dmarc weakened accepted? | PASS | rejected: _dmarc.send.rout.be: DMARC weaker than reject forbidden |
| dns-mutation | id host removed accepted? | PASS | rejected: required host id.rout.be has no address record |
| dns-mutation | spf include provider accepted as -all? | PASS | rejected: send.rout.be: SPF must end -all: v=spf1 include:_spf.provider.example ~all |
| dns | named-checkzone | BLOCKED | binary not found (bind9-utils not installed); own zone parser in tools/rout_validate.py used for all zone checks above |
| iac | inventory 8 projects/invariants | PASS | clean |
| iac | project count == 8 | PASS |  |
| iac | managed projects == 7 | PASS |  |
| iac | all 10 nodes <=8192MiB | PASS | max=8192MiB |
| iac | tf files present | PASS | 9 files |
| iac | opentofu blueprint structure | PASS | clean |
| iac | tofu validate/fmt | BLOCKED | neither tofu nor terraform binary present; structural validation via tools/rout_validate.py only |
| rbac | keystone matrix 0 cross-project | PASS | clean |
| rbac-mutation | admin role accepted? | PASS | rejected: edge-deploy: admin role forbidden |
| rbac-mutation | cross-project credential accepted? | PASS | rejected: edge-deploy: credential spans projects (cross-project) |
| rbac-mutation | unrestricted=true accepted? | PASS | rejected: unrestricted must be false |
| network | security groups default-deny | PASS | clean |
| network-mutation | ssh ingress in core accepted? | PASS | rejected: sg-core: SSH ingress forbidden; sg-core: public ingress in non-public project |
| ssrf | egress deny ranges | PASS | clean |
| ssrf-mutation | metadata range removal accepted? | PASS | rejected: SSRF policy does not deny 169.254.169.254; SSRF policy does not deny 169.254.170.2 |
| iac-mutation | 16GiB node accepted? | PASS | rejected: rout-prod-core/core-1: RAM 16384 > 8192 |
| iac-mutation | staging managed accepted? | PASS | rejected: rout-staging must be unmanaged read-only reference |
| nft | edge.nft own-parser | PASS | clean |
| cloud-init | edge zero-ssh/pinned | PASS | clean |
| caddy | edge headers/mtls | PASS | clean |
| nft | core.nft own-parser | PASS | clean |
| cloud-init | core zero-ssh/pinned | PASS | clean |
| caddy | core headers/mtls | PASS | clean |
| nft | admin.nft own-parser | PASS | clean |
| cloud-init | admin zero-ssh/pinned | PASS | clean |
| caddy | admin headers/mtls | PASS | clean |
| nft | mail.nft own-parser | PASS | clean |
| cloud-init | mail zero-ssh/pinned | PASS | clean |
| caddy | mail headers/mtls | PASS | clean |
| nft | post.nft own-parser | PASS | clean |
| cloud-init | post zero-ssh/pinned | PASS | clean |
| caddy | post headers/mtls | PASS | clean |
| nft | connectors.nft own-parser | PASS | clean |
| cloud-init | connectors zero-ssh/pinned | PASS | clean |
| caddy | connectors headers/mtls | PASS | clean |
| nft | worm.nft own-parser | PASS | clean |
| cloud-init | worm zero-ssh/pinned | PASS | clean |
| caddy | worm headers/mtls | PASS | clean |
| nft-mutation | policy accept accepted? | PASS | rejected: edge: chain input must default policy drop |
| nft-mutation | ssh port added accepted? | PASS | rejected: edge: SSH port 22 present |
| cloud-init-mutation | ssh_pwauth true accepted? | PASS | rejected: core: ssh_pwauth must be false |
| nft | nft -c kernel syntax check | BLOCKED | exit=3 stderr='mnl.c:61: Unable to initialize Netlink socket: Operation not permitted' (netlink not permitted in this sandbox; own parser used) |
| vendor-exit | gate order custody->improvmx->brevo->neon->vercel-last | PASS | custody,improvmx-dogfood,brevo-warmup,brevo-cutover,neon-cutover,vercel-teardown |
| vendor-exit | only vercel teardown irreversible | PASS |  |
| vendor-exit | every step GO-gated | PASS |  |
| vendor-exit | dependencies precede dependents | PASS |  |
| vendor-exit | vercel-326.md covers required facts | PASS | missing=[] |
| vendor-exit | neon-325.md covers required facts | PASS | missing=[] |
| vendor-exit | improvmx.md covers required facts | PASS | missing=[] |
| vendor-exit | brevo-phase2b.md covers required facts | PASS | missing=[] |
| vendor-exit | order-gates-rollback.md covers required facts | PASS | missing=[] |
| ops | day1 checklist names rout-prod-edge | PASS |  |
| ops | day1 checklist names rout-prod-core | PASS |  |
| ops | day1 checklist names rout-prod-admin | PASS |  |
| ops | day1 checklist names rout-prod-mail | PASS |  |
| ops | day1 checklist names rout-prod-post | PASS |  |
| ops | day1 checklist names rout-prod-connectors | PASS |  |
| ops | day1 checklist names rout-worm-vault | PASS |  |
| ops | day1 checklist: staging untouched + no credentials | PASS |  |
| e2e | bundle built twice byte-identical | PASS | sha256=c4519b9f31c60492272f6da64cb8bd43c32e22fd7179f09de600fcfd572b87bc |
| e2e | manifest covers fixture files | PASS | ['app.js', 'index.html', 'style.css'] |
| e2e | deploy v1 | PASS |  |
| e2e | deploy v2 | PASS |  |
| e2e | previous generation retained for rollback | PASS |  |
| e2e | corrupt bundle rejected (fail-closed) | PASS | KeyError: "filename 'MANIFEST.json' not found" |
| e2e | live untouched after corrupt deploy attempt | PASS |  |
| e2e | rollback to previous generation | PASS |  |
| e2e-http | GET / 200 | PASS |  |
| e2e-http | header Strict-Transport-Security | PASS | max-age=63072000; includeSubDomains; preload |
| e2e-http | header Content-Security-Policy | PASS | default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none' |
| e2e-http | header X-Content-Type-Options | PASS | nosniff |
| e2e-http | header Referrer-Policy | PASS | no-referrer |
| e2e-http | header Cross-Origin-Opener-Policy | PASS | same-origin |
| e2e-http | header Cross-Origin-Embedder-Policy | PASS | require-corp |
| e2e-http | no Set-Cookie on static apex | PASS |  |
| e2e-http | no Server banner leak beyond stdlib default check | PASS | server=BaseHTTP/0.6 Python/3.12.3 |
| e2e-http | 0 external resources in HTML | PASS | [] |
| e2e-http | no inline script | PASS |  |
| e2e-http | path traversal 404 | PASS |  |
| e2e-http | missing file 404 | PASS |  |
| e2e-http | __Host- cookie policy (Secure/HttpOnly/SameSite=Strict/Path=/) | PASS |  |
| e2e-ssrf | egress to 169.254.169.254 denied | PASS |  |
| e2e-ssrf | egress to 127.0.0.1 denied | PASS |  |
| e2e-ssrf | egress to ::ffff:127.0.0.1 denied | PASS |  |
| e2e-ssrf | egress to public 1.1.1.1 allowed by range policy | PASS |  |
| netns | isolated netns loopback serve+fetch | PASS | unshare -rn, lo up, HTTP 200 inside namespace |
| netns | namespace port unreachable from parent | PASS | parent curl exit=7 |
| netns | nft -c inside netns | BLOCKED | exit=3 stderr='mnl.c:61: Unable to initialize Netlink socket: Operation not permitted' |
| attribution | no private first name in deliverables (ROUT / Delplanche only) | PASS |  |

## BLOCKED meaning

BLOCKED = environment capability limit with exact error above (named-checkzone/tofu binaries absent; nft kernel netlink not permitted). Own parsers covered the same files; BLOCKED is never counted as PASS. DNSSEC DS publication, real DKIM keys, real IPs, flavor/region/image IDs and all applies remain apply-gate items.

## Deliverables

- iac/ OpenTofu modules (8 projects), projects.yaml, RBAC matrix, Neutron/SG/SSRF design, cloud-init/nftables/Caddy templates x7 roles
- dns/ 6 zone blueprints + profiles.yaml, validators + 17 negative spoofing mutations
- vendor-exit/ Vercel #326, Neon #325, ImprovMX dlp.li, Brevo Phase 2B, order/gates/rollback, gates.yaml
- ops/day1-infomaniak-checklist.md (7 empty projects, owner steps)
- evidence/results.json + evidence/e2e/ bundle/rollback artefacts
