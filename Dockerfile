# syntax=docker/dockerfile:1.7
ARG NODE_IMAGE=node:22.22.2-bookworm-slim

FROM ${NODE_IMAGE} AS build
WORKDIR /app
ENV CI=1
COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm \
    npm ci --ignore-scripts --no-audit --no-fund
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
COPY migrations ./migrations
COPY agent-rules ./agent-rules
COPY openapi.yaml README.md LICENSE NOTICE ./
COPY docs/directory-groups-openapi.yaml ./docs/
COPY LICENSES ./LICENSES
RUN npm run build \
 && npm pack --pack-destination /tmp

FROM ${NODE_IMAGE} AS runtime
ARG IMAGE_REVISION=unknown
ARG IMAGE_VERSION=0.1.0-dev
WORKDIR /app
ENV NODE_ENV=production PORT=3000 HOST=0.0.0.0 SELFHOST_IMAGE_VERSION=${IMAGE_VERSION}
LABEL org.opencontainers.image.source="https://github.com/AgentWorkforce/relay-control" \
      org.opencontainers.image.revision="${IMAGE_REVISION}" \
      org.opencontainers.image.version="${IMAGE_VERSION}" \
      org.opencontainers.image.licenses="FSL-1.1-ALv2"
COPY --from=build /tmp/relay-control-*.tgz /tmp/package.tgz
# Keep the installed application and command paths, but resolve dependencies
# with the exact source lock instead of a second packed-package npm install.
RUN mkdir -p node_modules/relay-control \
 && tar -xzf /tmp/package.tgz -C node_modules/relay-control --strip-components=1 \
 && rm /tmp/package.tgz
# --omit=peer leaves out @relayfile/sdk, a peer of @relayfile/mcp-events that
# brings two native binaries Control never runs.
COPY --from=build /app/package-lock.json node_modules/relay-control/package-lock.json
RUN cd node_modules/relay-control \
 && npm ci --omit=dev --omit=peer --ignore-scripts --no-audit --no-fund \
 && chown -R node:node /app
# npm ci inside the package does not link the package's own bins: put each
# one (agent-relay-selfhost-migrate, agent-relay-selfhost-relaycast-rekey, ...)
# on PATH so Jobs can run them by name.
RUN node -e 'const bin = require("/app/node_modules/relay-control/package.json").bin; \
      for (const [name, file] of Object.entries(bin)) { \
        const target = require("path").resolve("/app/node_modules/relay-control", file); \
        require("fs").chmodSync(target, 0o755); \
        require("fs").symlinkSync(target, "/usr/local/bin/" + name); \
      }'
USER node
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+process.env.PORT+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "node_modules/relay-control/dist/server.js"]
