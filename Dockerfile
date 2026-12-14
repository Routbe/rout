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
FROM oven/bun:1.3.3@sha256:fbf8e67e9d3b806c86be7a2f2e9bae801f2d9212a21db4dcf8cc9889f5a3c9c4 AS dependencies
ARG SOURCE_DATE_EPOCH=0
WORKDIR /app
COPY package.json bun.lock bunfig.toml ./
RUN bun install --frozen-lockfile --ignore-scripts \
 && find /app -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

FROM dependencies AS builder
ARG SOURCE_DATE_EPOCH=0
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} TZ=UTC LC_ALL=C LANG=C
COPY . .
RUN find /app -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} + \
 && bun run build:selfhost \
 && find /app/dist -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

FROM oven/bun:1.3.3-slim@sha256:5d55d9702e1c634a931f048d0ec84d35583450d6059327cb88d82edd55068556 AS runtime
WORKDIR /app
ENV NODE_ENV=production HOST=0.0.0.0 PORT=3000 SELFHOST_ENABLED=true
COPY --from=builder --chown=bun:bun /app/dist ./dist
COPY --from=builder --chown=bun:bun /app/scripts/cleanup-nightly.ts /app/scripts/verify-selfhost.ts ./scripts/
COPY --from=builder --chown=bun:bun /app/src/lib/selfhost-policy.ts /app/src/lib/schema-version.ts ./src/lib/
# postgres has no runtime dependencies; needed by the independent pre-flight only.
COPY --from=builder --chown=bun:bun /app/node_modules/postgres ./node_modules/postgres
USER bun
EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --retries=3 CMD bun -e 'const t=process.env.READYZ_TOKEN??"";const r=await fetch("http://127.0.0.1:3000/api/readyz",{headers:t?{authorization:`Bearer ${t}`}:{}});process.exit(r.ok?0:1)'
CMD ["sh", "-c", "bun scripts/verify-selfhost.ts --config-only && exec bun dist/server/index.mjs"]
# Migration runner image: same digest-pinned Bun, non-root, read-only
# rootfs in compose/CI. Runs scripts/migrate.ts with MIGRATION_URL only;
# never receives runtime secrets. Build: docker build --target migrator .
FROM oven/bun:1.3.3-slim@sha256:5d55d9702e1c634a931f048d0ec84d35583450d6059327cb88d82edd55068556 AS migrator
WORKDIR /app
ENV NODE_ENV=production
COPY --from=dependencies --chown=bun:bun /app/node_modules ./node_modules
COPY --chown=bun:bun package.json bunfig.toml ./
COPY --chown=bun:bun db ./db
COPY --chown=bun:bun scripts/migrate.ts scripts/migration-plan.ts scripts/security-definer-policy.ts scripts/security-definer-legacy.ts ./scripts/
COPY --chown=bun:bun src/lib/db-tls.ts ./src/lib/
USER bun
ENTRYPOINT ["bun", "scripts/migrate.ts"]
