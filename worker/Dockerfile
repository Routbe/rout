# Omni-worker image. Bun version is identical to the app image (1.3.3,
# digest-pinned); Debian variant because FFmpeg and Chromium come from apt.
# linux/amd64 manifest digest, see infra/supply-chain/pins.json.
FROM --platform=linux/amd64 oven/bun:1.3.3-debian@sha256:599ad8f1446d3c552b432b9f6748fb21ec9106939a41a9cb6da9b37b44cebff8
USER root
RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg chromium ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY worker/package.json worker/bun.lock ./worker/
RUN bun install --cwd worker --frozen-lockfile --ignore-scripts
RUN ln -s /app/worker/node_modules /app/node_modules
COPY worker/main.ts worker/queue.ts worker/media.ts worker/fetch.ts worker/events.ts worker/render.ts worker/render-hosts.ts worker/child-env.ts ./worker/
COPY src/lib/omni-ingest.ts src/lib/omni-realtime.ts src/lib/db-tls.ts ./src/lib/
USER bun
ENV NODE_ENV=production HOST=0.0.0.0 PORT=8090 CHROMIUM_PATH=/usr/bin/chromium
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 CMD bun -e 'const r=await fetch("http://127.0.0.1:8090/health");process.exit(r.ok?0:1)'
CMD ["bun", "run", "worker/main.ts"]
