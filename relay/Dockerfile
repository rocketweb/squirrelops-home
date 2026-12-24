FROM node:26.12.0-bookworm-slim@sha256:742a0fe7320e09e0321222b68165e6ac731d30470e7ea7f98f9bfc3a6e1034fe AS base

FROM base AS replica-amd64
ADD --checksum=sha256:c6bf22d41d4d33a1b7bdcab72babba74f412d20b3404ac4079dd32902c914cb6 https://github.com/benbjohnson/litestream/releases/download/v0.5.21/litestream-0.5.21-linux-x86_64.tar.gz /tmp/replica.tar.gz

FROM base AS replica-arm64
ADD --checksum=sha256:9633042e7586712b44412c8e4326175cb27ffd23f44696a2cea82100685be066 https://github.com/benbjohnson/litestream/releases/download/v0.5.21/litestream-0.5.21-linux-arm64.tar.gz /tmp/replica.tar.gz

FROM replica-${TARGETARCH} AS replica
RUN tar -xzf /tmp/replica.tar.gz -C /usr/local/bin litestream && chmod 755 /usr/local/bin/litestream

FROM base
COPY --from=replica /usr/local/bin/litestream /usr/local/bin/litestream
# The slim base has no system CA bundle. Give the Go subprocess the same
# public roots as this pinned Node runtime without installing extra packages.
RUN mkdir -p /etc/ssl/certs && node -e 'require("node:fs").writeFileSync("/etc/ssl/certs/ca-certificates.crt",require("node:tls").rootCertificates.join("\n")+"\n")'
WORKDIR /srv/relay
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY src/ ./src/
COPY entrypoint.mjs ./
# Hosts may build from an owner-only checkout. UID 1000 needs read access
# after the entrypoint drops privileges. Keep application files root-owned.
RUN chmod -R a+rX,go-w src entrypoint.mjs package.json
EXPOSE 8080
ENTRYPOINT ["node","entrypoint.mjs"]
