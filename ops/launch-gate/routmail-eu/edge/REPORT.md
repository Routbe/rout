# ROUT / Delplanche — Block 1B edge REPORT

Declarative only. Production gen59 frozen; 0 live/cloud/DNS mutations,
0 merges, PQ-day PRs untouched, no GitHub push.

## Counts: PASS 108 / FAIL 0 / BLOCKED 6 / TOTAL 114

| Group | Check | Status | Detail |
|---|---|---|---|
| tofu | apply_enabled default false | PASS |  |
| tofu | edge_node_count 1|2 validation | PASS |  |
| tofu | no hardcoded UUIDs / key_pair / SSH | PASS | [] |
| tofu | dynamic data lookups (image/flavor/external) | PASS |  |
| tofu | data sources count-gated on apply_enabled | PASS |  |
| tofu | launch_guard SHA precondition | PASS |  |
| tofu | RAM ceiling 8192 | PASS |  |
| tofu | anti-affinity only when 2 nodes | PASS |  |
| tofu | icmpv6 SG types incl 133-136+PMTUD | PASS |  |
| tofu | tfvars example fail-closed + staging | PASS |  |
| tofu-mutation | hardcoded UUID rejected | PASS |  |
| tofu-mutation | key_pair rejected | PASS |  |
| tofu | tofu fmt/validate | BLOCKED | neither tofu nor terraform binary present; structural validation only |
| cloud-init | tmpfs /tmp | PASS |  |
| cloud-init | tmpfs srv | PASS |  |
| cloud-init | tmpfs caddy state | PASS |  |
| cloud-init | 0 swap swapoff+mask | PASS |  |
| cloud-init | users empty | PASS |  |
| cloud-init | ssh_pwauth false | PASS |  |
| cloud-init | journald volatile | PASS |  |
| cloud-init | no package fetch | PASS |  |
| cloud-init | caddy systemd sandbox | PASS |  |
| cloud-init | nft injected single-source | PASS |  |
| cloud-init | caddy injected single-source | PASS |  |
| cloud-init | swap target masked | PASS |  |
| cloud-init | KSPP sysctl set (11 keys) | PASS | missing=[] |
| cloud-init | rendered YAML parses + mounts tmpfs-only | PASS |  |
| nft | own-parser clean | PASS | [] |
| nft | only 80/443 tcp + 443 udp inbound | PASS |  |
| nft-mutation | policy accept rejected | PASS | ['not all chains policy drop'] |
| nft-mutation | PTB removal rejected | PASS | ['missing PMTUD packet-too-big'] |
| nft-mutation | ssh port rejected | PASS | ['port 22 present'] |
| nft-mutation | ND removal rejected | PASS | ['missing nd-neighbor-advert (133-136)'] |
| nft | nft -c kernel syntax | BLOCKED | exit=3 stderr='mnl.c:61: Unable to initialize Netlink socket: Operation not permitted' |
| netns | isolated netns loopback serve+fetch | PASS | unshare -rn HTTP 200 |
| caddy | own-parser clean | PASS | [] |
| caddy-mutation | tls1.2 rejected | PASS | ['tls1.3-only missing', 'tls1.2 enabled'] |
| caddy-mutation | Server strip removal rejected | PASS | ['Server header not stripped in all blocks'] |
| caddy-mutation | prod ACME rejected | PASS | ['ACME prod active (staging-first violated)'] |
| caddy-mutation | CORP split removal rejected | PASS | ['CORP cross-origin public matcher missing'] |
| caddy | caddy validate | BLOCKED | caddy binary absent |
| dns | Profile A zone own-parser clean | PASS | [] |
| dns | CAA phase2 + TLSA toggle present but commented | PASS |  |
| dns-mutation | spf softfail rejected | PASS | ['@ SPF -all missing'] |
| dns-mutation | dmarc none rejected | PASS | ['_dmarc strict DMARC missing'] |
| dns-mutation | null-mx removal rejected | PASS | ['@ Null MX missing'] |
| dns-mutation | wildcard A rejected | PASS | ['wildcard address record'] |
| dns-mutation | caa dual-ca removal rejected | PASS | ['CAA second CA (dual-CA) missing'] |
| dns-mutation | dkim wildcard removal rejected | PASS | ['empty wildcard DKIM missing'] |
| dns-mutation | tlsa half-activation rejected | PASS | ['active record contains REPLACE placeholder', 'TLSA active while toggle must be OFF in Profile A'] |
| dns-mutation | private A rejected | PASS | ['A @=10.0.0.10 not documentation range (blueprint)'] |
| dns | named-checkzone | BLOCKED | binary not found (bind9-utils not installed); own parser used |
| rust | cargo test --features https (24 tests) | PASS | test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s |
| rust | landlock applied + outside read/write denied | PASS | LANDLOCK=APPLIED abi=8 |
| rust | probe read-outside DENIED | PASS |  |
| rust | probe write-outside DENIED | PASS |  |
| rust | seccomp applied + exec/socket denied (activate) | PASS |  |
| https | musl release build (offline, https feature) | PASS |     Finished `release` profile [optimized] target(s) in 19.69s |
| https | rout-fetch static musl (1770120 bytes) | PASS | ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked, BuildID[sha1]=282aeab0aa1e2ca0fbbaa30f23ad2ea687045887, stripped; ldd: statically linked |
| https | rout-activate static musl (426552 bytes) | PASS | ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked, BuildID[sha1]=6968f6337a25ad2133d5f4d1ba58375e88616949, stripped; ldd: statically linked |
| https | rout-activate links no TLS (feature gate) | PASS | no rustls strings in activate binary |
| https | test CA + localhost leaf generated (openssl, temp dir) | PASS |  |
| https | https fetch manifest+targets (TLS1.3, pinned CA/host) | PASS | rout-fetch: staged version=1 dest=/tmp/rout-https-e2e-3ep594p3/staging-v1 total_bytes=5791 |
| https | staged targets byte-identical + MANIFEST.json commit marker | PASS |  |
| https | rout-activate atomic symlink flip | PASS | rout-activate: current -> /tmp/rout-https-e2e-3ep594p3/staging-v1 |
| https | serve activated staging -> curl 200, body == dist index | PASS | http_code=200 bytes=4938 |
| https | single-object --url fetch, sha256 pinned | PASS | rout-fetch: staged bundle.bin bytes=4951 sha256=0d0c4666dc48d4d9f365948bbb5d2abad7071b92da2af4cbfed35a0c3443fc85 TLSv1.3 TLS13_AES_256_GCM_SHA384 peer=127.0.0.1:40029 dest=/tmp/rou |
| https | hash-pinned manifest mode (freshness still enforced) | PASS | rout-fetch: staged version=1 dest=/tmp/rout-https-e2e-3ep594p3/staging-pin total_bytes=5791 |
| https | corrupt target rejected (sha256) | PASS | rc=1 rout-fetch: target index.html: sha256 mismatch actual=95102f5ea3070c6f931b8897ff475288f720c7ad936bcff2c5aa8aa0bd187a91 expected=0d0c4666dc48d4d9f365948bbb5d2aba |
| https | anti-freeze: old issuance + future expiry rejected | PASS | rc=1 rout-fetch: manifest rejected: anti-freeze: manifest age 7201s exceeds max_age 3600s |
| https | expired manifest rejected | PASS | rc=1 rout-fetch: manifest rejected: manifest expired |
| https | redirect to private IP rejected, never followed | PASS | rc=1 rout-fetch: HTTPS GET localhost:40029 via 127.0.0.1:40029 rejected: redirect rejected: HTTP 302 -> https://10.0.0.1 to private/reserved IP (redirects are never  |
| https | redirect target never contacted (1 hit, manifest only) | PASS | hits=['/bundle/manifest.json'] |
| https | wrong CA rejected | PASS | rc=1 rout-fetch: HTTPS GET localhost:40029 via 127.0.0.1:40029 rejected: TLS handshake/write to localhost: invalid peer certificate: UnknownIssuer |
| https | allow-host mismatch rejected pre-connect | PASS | rc=1 rout-fetch: host localhost not in --allow-host list ["swift.example.eu"] (exact match required) |
| https | cert name mismatch (127.0.0.1 vs SAN localhost) rejected | PASS | rc=1 rout-fetch: HTTPS GET 127.0.0.1:40029 via 127.0.0.1:40029 rejected: TLS handshake/write to 127.0.0.1: invalid peer certificate: certificate not valid for name " |
| https | private/loopback without --allow-private-test rejected | PASS | rc=1 rout-fetch: resolved address 127.0.0.1 for 127.0.0.1 is private/loopback/reserved; refusing (SSRF guard) |
| https | SSRF guard fired before connect (no new server hit) | PASS | hits 1 -> 1 |
| https | byte limit enforced | PASS | rc=1 rout-fetch: target index.html size 4951 exceeds --max-bytes 10 (total 4951) |
| https | wrong trust root rejected (threshold) | PASS | rc=1 rout-fetch: manifest rejected: threshold not met: 0 valid < 1 |
| https | tampered signature rejected (threshold) | PASS | rc=1 rout-fetch: manifest rejected: threshold not met: 0 valid < 1 |
| https | plain http URL rejected | PASS | rc=1 rout-fetch: URL scheme must be https:// (plain http rejected) |
| https | rollback version rejected | PASS | rc=1 rout-fetch: manifest rejected: rollback: version 1 <= last seen 1 |
| https | non-empty dest refused (no staging mixing) | PASS | rout-fetch: --dest must be empty (refusing to mix into existing staging): /tmp/rout-https-e2e-3ep594p3/nonempty |
| https | TLS 1.2-only server rejected (TLS1.3-only client) | PASS | rc=1 rout-fetch: HTTPS GET localhost:40449 via 127.0.0.1:40449 rejected: TLS handshake/write to localhost: received fatal alert: ProtocolVersion |
| https | rout-fetch sandbox escape denied (read/write/exec, socket=ALLOWED) | PASS | LANDLOCK=APPLIED abi=8 SECCOMP=APPLIED PROBE read-outside=DENIED kind=PermissionDenied PROBE write-outside=DENIED kind=PermissionDenied PROBE socket=ALLOWED PROBE exec=DENIED errno |
| https | rout-activate sandbox escape denied (read/write/exec, socket=DENIED) | PASS | LANDLOCK=APPLIED abi=8 SECCOMP=APPLIED PROBE read-outside=DENIED kind=PermissionDenied PROBE write-outside=DENIED kind=PermissionDenied PROBE socket=DENIED errno=1 PROBE exec=DENIE |
| tuf | ROUTMF03 unittest (18 tests) | PASS | OK |
| controller | bash -n controller/launch-routmail.sh | PASS |  |
| controller | bash -n controller/preflight-openstack.sh | PASS |  |
| controller | bash -n controller/sentinel.sh | PASS |  |
| controller | bash -n uki/build-uki.sh | PASS |  |
| controller | launch dry-run default, 0 mutations | PASS |  |
| controller | launch bad mode rejected | PASS |  |
| controller | launch bad SHA rejected | PASS |  |
| controller | execute wrong typed SHA aborts pre-mutation | PASS |  |
| controller | hardware-signed without signature rejected | PASS |  |
| controller | preflight offline PASS | PASS | preflight offline structural done (0 cloud reads) |
| controller | preflight online (no creds/CLI) | BLOCKED | correctly refuses without OpenStack env/CLI; read-only by construction |
| controller | sentinel fixture PASS | PASS |  |
| controller | sentinel tampered fixture FAIL detected | PASS |  |
| uki | build-uki dry-run | PASS |  |
| uki | build-uki execute | BLOCKED | toolchain/owner-signing gate absent; no fake image |
| ci | tofu validate job | PASS |  |
| ci | named-checkzone job | PASS |  |
| ci | gitleaks job | PASS |  |
| ci | playwright job | PASS |  |
| ci | cargo test job | PASS |  |
| ci | https e2e job | PASS |  |
| ci | no tofu apply in CI | PASS |  |
| ci | workflow YAML parses, 7 jobs | PASS | ['validators', 'tofu', 'dns', 'nftables', 'rust', 'secrets', 'playwright-headers'] |
| cost | estimate marked + exact pricing BLOCKED | PASS |  |
| meta | attribution ROUT/Delplanche only | PASS | [] |
| meta | no private keys in tree | PASS | [] |

## HTTPS transport (rout-fetch)

Real rustls TLS 1.3-only client (ring provider, `tls12` feature compiled out, versions pinned in code), pinned CA (`--ca-pem` replaces webpki-roots) + exact `--allow-host`, SSRF guard (DNS + IP classification pre-sandbox, connect to validated IP, private/loopback/reserved rejected; `--allow-private-test` = loopback only), zero redirects, strict HTTP/1.1 with byte caps and timeouts, ROUTMF03 Ed25519 + anti-freeze verification in pure safe Rust (`forbid(unsafe_code)`), MANIFEST.json written last as the activation commit marker. Socket/TLS/HTTP run inside the Landlock+seccomp Fetch profile; rout-activate links no TLS at all (feature gate, asserted in E2E).

E2E (tests/e2e_https.py, local TLS 1.3 mock Swift + real dist targets): PASS 30 / FAIL 0 / BLOCKED 0. Static musl binaries (file: static-pie, ldd: statically linked); sizes in the https rows above.

Honest limits: no live Swift endpoint was contacted (0 live); ring key exchange is classical X25519/P-256, not PQ hybrid; DNS resolution happens pre-sandbox by design (validated IPs only, no re-resolution); hash-pinned manifest mode replaces signature trust with the operator pin (freshness/schema still enforced) and prints that fact.

## BLOCKED meaning

BLOCKED = environment/gate limit with exact reason above (tofu/named-checkzone/caddy binaries absent, nft kernel netlink not permitted, OpenStack creds/CLI absent, UKI toolchain/signing gate). BLOCKED is never counted as PASS. Own parsers + real Landlock/seccomp probes + ROUTMF03 negative tests cover the same files where the kernel/toolchain allows it.

## Launch gates still open (owner GO per step)

- Exact Infomaniak pricing (cost/COST-ESTIMATE.md: BLOCKED, source unknown)
- Image build + hardware signing (uki/), ACME account URIs (CAA phase 2)
- DNSSEC DS publication, real IPs from tofu output, ACME prod flip
- hardware-signed verifier command (ROUT_MANIFEST_VERIFIER)
