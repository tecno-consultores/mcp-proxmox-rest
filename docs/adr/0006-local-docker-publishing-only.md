<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 0006. 100% Local Non-Root Docker Publishing (Superseding CI Release Workflows)

- **Date:** 2026-12-23
- **Status:** Accepted (Supersedes `REQ-025` CI release workflow `.github/workflows/release.yml`)

## Context
`REQ-025` (`v1.0.0`) initially proposed a tag-triggered GitHub Actions deployment workflow (`.github/workflows/release.yml`) publishing to GHCR and npm. Subsequent operational security review (`REQ-032`) established that long-lived publishing credentials (`NPM_TOKEN`, `MCP_GITHUB_TOKEN`) must never live in cloud CI secrets, while PR validation CI (`.github/workflows/qa-11x-pr.yml`) remains strictly read-only (`permissions: contents: read`) using non-root Docker.

## Decision
1. **Strictly Local Publishing (`scripts/publicar-mcp.sh`):** Publish to `npmjs.org` (`pnpm publish`) and the Official MCP Registry (`mcp-publisher` pinned by SHA-256) exclusively from the operator's local workstation inside ephemeral non-root Docker containers.
2. **Hardened Local Credential Handling:** Never `source .env` (preventing arbitrary code execution) and never pass secrets on host CLI arguments or Docker `-e` flags. Parse only whitelisted keys (`NPM_TOKEN`, `MCP_GITHUB_TOKEN`) from a verified `0600` non-symlink `.env` file and mount ephemeral `0600` secret files read-only (`/run/secrets/.npmrc`, `/run/secrets/gh.token`) cleaned up via a script-level `EXIT` trap on exit, error, or signal (`SIGINT`/`SIGTERM`). Note: upstream `mcp-publisher login github` only accepts a non-interactive PAT via `--token`, which is strictly confined inside the ephemeral container's isolated PID namespace from `/run/secrets/gh.token`.
3. **Read-Only CI Validation Only:** Keep `.github/workflows/qa-11x-pr.yml` exclusively for read-only PR/push verification (`qa-fast`, `compat-node`, `e2e-compose`, and `mutation` jobs running `./scripts/qa.sh` inside non-root Docker with zero host `npx` and zero deployment tokens).
4. **Formal Amendment of `REQ-025`:** Mark the `.github/workflows/release.yml` clause of `REQ-025` as `SUPERSEDED by ADR-0006 / REQ-032`; the non-root `Dockerfile` and `docker-compose.yml` deliverables of `REQ-025` remain active and verified by `./scripts/qa.sh e2e`.

## Consequences
- **Positive:** Eliminates cloud CI publish token exposure and aligns release custody with Rule Zero local non-root Docker execution.
- **Trade-off:** Releases require explicit local execution of `./scripts/publicar-mcp.sh` after local QA-11X certification and manual `git push`.
