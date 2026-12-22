# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Hardened non-root production runtime image (UID 10001, Trivy 0 HIGH/CRITICAL).

FROM sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77 AS builder

WORKDIR /app
ENV HOME=/tmp \
    NPM_CONFIG_CACHE=/tmp/.npm \
    PNPM_HOME=/tmp/.pnpm \
    pnpm_config_store_dir=/tmp/.pnpm-store \
    pnpm_config_manage_package_manager_versions=false

COPY package.json pnpm-lock.yaml .npmrc LICENSE ./
RUN pnpm install --frozen-lockfile --ignore-scripts
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
COPY assets ./assets
RUN pnpm run build && pnpm prune --prod --ignore-scripts

FROM sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77 AS runtime

LABEL org.opencontainers.image.title="mcp-proxmox-rest" \
      org.opencontainers.image.description="Zero-trust standalone MCP server for Proxmox VE & PBS over HTTPS REST (0 SSH, 0 DB)" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY --from=builder --chown=10001:10001 /app/package.json /app/LICENSE ./
COPY --from=builder --chown=10001:10001 /app/node_modules ./node_modules
COPY --from=builder --chown=10001:10001 /app/dist ./dist
COPY --from=builder --chown=10001:10001 /app/assets ./assets

ENV NODE_ENV=production \
    HOME=/tmp \
    PROXMOX_ALLOW_WRITES=false \
    PROXMOX_TOOLSET_PROFILE=sre-ro

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "-e", "const port = process.env.PROXMOX_HTTP_PORT || '8787'; fetch('http://127.0.0.1:' + port + '/healthz').then((r) => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1));"]

ENTRYPOINT ["node", "/app/dist/cli.js"]
CMD ["--help"]
