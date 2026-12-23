FROM node:22-bookworm-slim
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --omit=dev --no-audit --no-fund && mkdir /data && chown node:node /data
COPY migrations ./migrations
COPY examples ./examples
ENV PILOT_PORT=8080 PILOT_DATA_DIR=/data/pilot PILOT_CREDENTIALS_FILE=/run/secrets/pilot-digests.json
USER node
EXPOSE 8080
CMD ["node","examples/assistant-pilot/server.mjs"]
