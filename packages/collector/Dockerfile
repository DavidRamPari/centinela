# syntax=docker/dockerfile:1
# Centinela syslog collector. Build from the repository root:
#   docker build -f packages/collector/Dockerfile -t centinela-collector .
# Run it with the configuration at /etc/centinela-collector/collector.yml, the token in
# COLLECTOR_TOKEN and a volume at /var/lib/centinela-collector for the spool.
ARG NODE_IMAGE=node:22-bookworm-slim

# --- Workspace manifests only, so dependency layers are cached across code changes.
FROM ${NODE_IMAGE} AS manifests
WORKDIR /app
COPY package.json package-lock.json ./
COPY packages/shared/package.json packages/shared/
COPY packages/server/package.json packages/server/
COPY packages/web/package.json packages/web/
COPY packages/loggen/package.json packages/loggen/
COPY packages/collector/package.json packages/collector/

# --- Compile the collector with the full dependency set.
FROM manifests AS build
RUN npm ci --no-audit --no-fund
COPY tsconfig.base.json ./
COPY packages/collector packages/collector
RUN npm run build -w packages/collector

# --- Production dependencies of the collector workspace only.
FROM manifests AS prod-deps
RUN npm ci --omit=dev --no-audit --no-fund --workspace @centinela/collector

# --- Runtime: compiled code only, files owned by root, process running as `node`.
FROM ${NODE_IMAGE} AS runtime
ENV NODE_ENV=production
WORKDIR /app
COPY --from=prod-deps /app/package.json ./
COPY --from=prod-deps /app/node_modules ./node_modules
COPY --from=build /app/packages/collector/package.json packages/collector/
COPY --from=build /app/packages/collector/dist packages/collector/dist
RUN mkdir -p /var/lib/centinela-collector && chown node:node /var/lib/centinela-collector
USER node
EXPOSE 6514 5514 5514/udp
CMD ["node", "packages/collector/dist/main.js", "--config", "/etc/centinela-collector/collector.yml"]
