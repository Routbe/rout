# Architecture

Status: describes the system as deployed on 2026-12-25 (production
generation 57). Draft decisions that would change this picture live in
[`docs/adr/`](docs/adr/README.md) and are marked Draft there; nothing in
this file depends on them.

## Shape

ROUT is one product with several surfaces: public profiles
(`rout.be/@handle`), an OpenID Connect provider ("Sign in with ROUT"),
NFC/QR cards and wallet passes, workspaces, and an admin portal that can be
split onto its own origin (`APP_MODE=admin`). The codebase is a TanStack
Start (React 19, SSR + server functions) monolith with a separate Omni
worker daemon, PostgreSQL as the only authoritative store, and
S3-compatible object storage for media and sealed blobs.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"primaryColor": "#ffffff", "primaryTextColor": "#000000", "primaryBorderColor": "#000000", "lineColor": "#000000", "secondaryColor": "#e5e5e5", "tertiaryColor": "#f5f5f5", "fontFamily": "monospace"}}}%%
flowchart TB
    subgraph browser["Browser (untrusted)"]
        ui["React 19 UI<br/>TanStack Router/Query"]
        enclave["Crypto enclave worker<br/>keys, E2EE, sealing"]
        ui --- enclave
    end
    subgraph edge["Own edge (EU)"]
        caddy["Caddy<br/>TLS, headers, on-demand cert gate"]
    end
    subgraph app["Web runtime (single node today)"]
        ssr["TanStack Start SSR<br/>src/routes/*"]
        fn["Server functions + API routes<br/>guarded, own caller checks"]
        auth["Better Auth<br/>passkeys, 2FA, step-up"]
        ssr --- fn
        fn --- auth
    end
    subgraph data["Data plane"]
        pg[("PostgreSQL<br/>RLS, rout_app NOBYPASSRLS")]
        obj[("Object storage (fr-par)<br/>media, sealed blobs")]
    end
    subgraph async["Async"]
        worker["Omni worker (Bun)<br/>media, render, SSE"]
        cron["Cron timers<br/>/api/public/cron/*"]
    end
    browser -->|HTTPS| caddy --> app
    fn -->|transaction-local RLS context| pg
    fn --> obj
    pg -->|LISTEN/NOTIFY| worker
    cron -->|bearer CRON_SECRET| fn
    classDef mono fill:#ffffff,stroke:#000000,color:#000000;
    classDef grey fill:#e5e5e5,stroke:#000000,color:#000000;
    class ui,enclave,caddy,ssr,fn,auth,worker,cron mono;
    class pg,obj grey;
```

## Request lifecycle

1. **Routing.** File routes in `src/routes` render via SSR; protected areas
   sit under the `_authenticated` layout. Route gates hide UI only; they
   are not an authorization boundary.
2. **Server boundary.** App-internal calls use `createServerFn`
   (`*.functions.ts`), each guarded by `requireAuth`,
   `requireDeveloperAccess` or `optionalAuth`, or explicitly listed public
   (a test fails on unguarded or stale entries). External callers use
   server routes (`api_.*`, `api_.public.*`) and verify their own caller
   with signatures, tokens or proof-of-work.
3. **Request context.** Server code reads cookies/headers through
   `src/lib/request-context.ts`, never framework internals directly, which
   keeps server code out of the browser bundle. A bundle leak gate fails CI
   if admin markers appear in the public build.
4. **Auth.** Better Auth sessions; passkey first factor, scanner-proof
   e-mail link/code, OPAQUE password on the `/secure/password*` pages.
   2FA is mandatory for admins; sensitive actions require step-up.
5. **Database.** Handlers run in `withDbContext(...)`: every batch switches
   to `rout_app` and sets transaction-local identity GUCs; the transport
   asserts the role is not owner/superuser/BYPASSRLS. RLS decides
   visibility. One HTTP request is one transaction; there are no
   interactive transactions and no session state leaks between requests.

## Deployment

- Production: own Infomaniak Public Cloud node (Geneva) behind an own
  Caddy edge, dual-stack IPv4+IPv6, digest-pinned mirrored images verified
  with Cosign + SBOM. Deploys are numbered generations delivered by a
  GitOps pull agent; each generation has a rollback pin and must prove
  health on both hostnames and both address families before the next one.
- Database: PostgreSQL on Neon (EU) today; an EU self-hosted PostgreSQL
  exit is prepared (parity tooling, roles, pgBackRest WORM design) but the
  cutover has not happened. Do not describe ROUT as database-self-hosted
  yet.
- Self-hosting the app itself: `docker-compose.yml` + `docs/SELFHOST.md`
  (build with `bun run build:selfhost`, verify with
  `bun run verify:selfhost`). The compose stack is app + Caddy + Valkey,
  with opt-in profiles for the Omni worker and a local PostgreSQL.
- Vercel is exited as a runtime (Git disconnected, wildcard removed);
  project teardown and final secret rotation are still gated. New work
  must not add Vercel dependencies.

## Trust boundaries

The short version is in [`THREAT_MODEL.md`](THREAT_MODEL.md). The load-
bearing boundaries today:

| Boundary | Mechanism | Proof |
|---|---|---|
| Browser UI <-> keys | Crypto enclave worker, zeroed buffers | `enclave.test.ts` |
| Public build <-> admin code | `APP_MODE` route split + bundle leak gate | CI app-mode builds |
| App <-> database | `rout_app` NOBYPASSRLS + RLS + GUC context | RLS audits, Z3 `verify:rls` |
| Member <-> relying party | Pairwise OIDC subjects, sealed signing keys | OIDC tests, JWKS |
| Node <-> supply chain | Digest pins, mirror, Cosign + SBOM gate | containers CI |
| Operator <-> secrets | Sealed overlay delivery, dual-recipient age custody | custody proof procedure |

## Where things live

| Path | Contents |
|---|---|
| `src/routes/` | Pages, API routes, `.well-known`, sitemaps |
| `src/lib/` | Domain + server logic; per-folder `AGENTS.md` are binding design notes |
| `db/` | Ordered, immutable SQL migrations + schema snapshot |
| `worker/` | Omni daemon (Bun, FFmpeg, Chromium) |
| `infra/` | Edge, single-sovereign node, supply chain, DNS, mail designs |
| `formal/` | Tamarin/TLA models (auth, FAPI2, recovery, mail) |
| `docs/security/` | Dated security designs and audits |
| `docs/adr/` | Draft architecture decisions (not yet accepted) |

## Known structural debt (named, not hidden)

- `APP_MODE` is a route/build split, not yet a physical split into
  separate binaries, databases roles per zone, and origins. ADR-0001
  (Draft) proposes four trust zones.
- One production node: availability is single-homed until HA is proven.
- Mail still depends on an external transactional provider for auth mail;
  ADR-0002 (Draft) proposes the five-layer replacement.
- The Ed25519 audit signer delivery path is live (generation 57) but the
  signer key is not provisioned; checkpoints are HMAC-signed until the
  offline ceremony happens.
