# No credentials or database connections are used while building.
# Bun is pinned to 1.3.3 everywhere (app, worker, CI); see docs/SELFHOST.md.
# Digest-pinned so a moved tag cannot change the build.
#
# Reproducible builds (docs/security/ASSURANCE-GRAPH.md): pass
# --build-arg SOURCE_DATE_EPOCH=<commit time> and export with
# rewrite-timestamp=true. The builder pins TZ/locale, touches the whole
# source tree to SOURCE_DATE_EPOCH before building and dist/ after, and
# build:selfhost normalizes Nitro's wall-clock stamps (dist/nitro.json
# date, public-asset manifest mtimes). Two clean builds of
# the same commit then produce bit-identical OCI tars; CI proves it.
# linux/amd64 manifest digest (Swiss nodes), not the multi-arch index:
# infra/supply-chain/pins.json is the pin record, supply-chain-check.py enforces it.
FROM oven/bun:1.3.3@sha256:b8b7c63f5236c6aae5c28687b902c3dbb7dd8396f29af1aac93aad0e29faefa9 AS dependencies
ARG SOURCE_DATE_EPOCH=0
WORKDIR /app
COPY package.json bun.lock bunfig.toml ./
# Bun patchedDependencies (library TT/CSP sink fixes) must be present
# before install, or the frozen install cannot apply them.
COPY patches ./patches
# Bounded + one retry: a blackholed build-bridge egress (gen4: nftables
# forward-drop) hung this step for the agent's full 1500s timeout, twice,
# with no progress. 300s per attempt fails fast with a stderr tail; the
# retry reuses the partial download cache for transient registry faults.
RUN (timeout -k 10 300 bun install --frozen-lockfile --ignore-scripts \
 || timeout -k 10 300 bun install --frozen-lockfile --ignore-scripts) \
 && find /app -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

FROM dependencies AS builder
ARG SOURCE_DATE_EPOCH=0
ARG VITE_APP_MODE=public
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} TZ=UTC LC_ALL=C LANG=C VITE_APP_MODE=${VITE_APP_MODE} APP_MODE=${VITE_APP_MODE}
RUN test "$VITE_APP_MODE" = public -o "$VITE_APP_MODE" = admin
COPY . .
RUN find /app -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} + \
 && bun run build:selfhost \
 && find /app/dist -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

FROM node:22.23.5-bookworm-slim@sha256:d20a7b8b4184bf74fe77499b5460a3d69e582bc733d50287e40c3fe791764851 AS runtime
WORKDIR /app
ARG VITE_APP_MODE=public
ENV NODE_ENV=production HOST=0.0.0.0 PORT=3000 SELFHOST_ENABLED=true APP_MODE=${VITE_APP_MODE}
COPY --from=builder /usr/local/bin/bun /usr/local/bin/bun
COPY --from=builder --chown=node:node /app/dist ./dist
COPY --from=builder --chown=node:node /app/scripts/cleanup-nightly.ts /app/scripts/verify-selfhost.ts ./scripts/
COPY --from=builder --chown=node:node /app/src/lib/selfhost-policy.ts /app/src/lib/client-ip.ts /app/src/lib/schema-version.ts /app/src/lib/db-tls.ts ./src/lib/
# postgres has no runtime dependencies; needed by the independent pre-flight only.
COPY --from=builder --chown=node:node /app/node_modules/postgres ./node_modules/postgres
USER node
EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --retries=3 CMD bun -e 'const t=process.env.READYZ_TOKEN??"";const r=await fetch("http://127.0.0.1:3000/api/readyz",{headers:t?{authorization:`Bearer ${t}`}:{}});process.exit(r.ok?0:1)'
CMD ["sh", "-c", "bun scripts/verify-selfhost.ts --config-only && exec node dist/server/index.mjs"]
# Migration runner image: same digest-pinned Bun, non-root, read-only
# rootfs in compose/CI. Runs scripts/migrate.ts with MIGRATION_URL only;
# never receives runtime secrets. Build: docker build --target migrator .
FROM oven/bun:1.3.3-slim@sha256:a67a3dbf9a9c370d36814fe6d375054bb71f14d6323594e17a7553b593bc12fb AS migrator
WORKDIR /app
ENV NODE_ENV=production
COPY --from=dependencies --chown=bun:bun /app/node_modules ./node_modules
COPY --chown=bun:bun package.json bunfig.toml ./
COPY --chown=bun:bun db ./db
COPY --chown=bun:bun scripts/migrate.ts scripts/migration-plan.ts scripts/security-definer-policy.ts scripts/security-definer-legacy.ts ./scripts/
COPY --chown=bun:bun src/lib/db-tls.ts ./src/lib/
USER bun
ENTRYPOINT ["bun", "scripts/migrate.ts"]
# Local DNSSEC-validating recursive resolver (one instance per app
# egress network; no published port). Debian-signed packages on the
# same digest-pinned base as runtime.
FROM node:22.23.5-bookworm-slim@sha256:d20a7b8b4184bf74fe77499b5460a3d69e582bc733d50287e40c3fe791764851 AS unbound
RUN apt-get update && apt-get install -y --no-install-recommends unbound dns-root-data \
 && rm -rf /var/lib/apt/lists/*
COPY infra/single-sovereign/unbound/rout.conf /etc/unbound/rout.conf
RUN mkdir -p /var/lib/unbound && cp /usr/share/dns/root.key /var/lib/unbound/root.key && chown -R unbound:unbound /var/lib/unbound && unbound-checkconf /etc/unbound/rout.conf
EXPOSE 53/udp 53/tcp
ENTRYPOINT ["sh","-c","mkdir -p /var/lib/unbound && cp -n /usr/share/dns/root.key /var/lib/unbound/root.key 2>/dev/null || true; chown -R unbound:unbound /var/lib/unbound; exec unbound -d -c /etc/unbound/rout.conf"]
