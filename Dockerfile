# No credentials or database connections are used while building.
FROM oven/bun:1.3.3 AS dependencies
WORKDIR /app
COPY package.json bun.lock bunfig.toml ./
RUN bun install --frozen-lockfile --ignore-scripts

FROM dependencies AS builder
COPY . .
RUN bun run build:selfhost

FROM oven/bun:1.3.3-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production HOST=0.0.0.0 PORT=3000 SELFHOST_ENABLED=true
COPY --from=builder --chown=bun:bun /app/dist ./dist
COPY --from=builder --chown=bun:bun /app/scripts/cleanup-nightly.ts /app/scripts/verify-selfhost.ts ./scripts/
COPY --from=builder --chown=bun:bun /app/src/lib/selfhost-policy.ts /app/src/lib/schema-version.ts ./src/lib/
# postgres has no runtime dependencies; needed by the independent pre-flight only.
COPY --from=builder --chown=bun:bun /app/node_modules/postgres ./node_modules/postgres
USER bun
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 CMD bun -e 'const r=await fetch("http://127.0.0.1:3000/api/public/health");const b=await r.json();process.exit(r.ok&&b.status==="operational"?0:1)'
CMD ["sh", "-c", "bun scripts/verify-selfhost.ts --config-only && exec bun dist/server/index.mjs"]