<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 0008. Expanded Stryker Mutation Scope, Real Docker Compose E2E & TCP Chaos Proxy

- **Date:** 2026-12-23
- **Status:** Accepted

## Context
Previously, Stryker mutation testing covered only 7 security files (`src/security/*.ts` subset), `docker-compose.yml` was never booted in an automated test, `test/api_test.feature` was unexecuted in CI, and the chaos suite mocked `fetch` in-process instead of injecting real TCP faults. Real-world integration defects (such as Node 20+ ignoring post-construction `headersTimeout` for connection checking intervals, TLS 1.3 session-ticket resumption clearing `getPeerCertificate()`, and host UID vs `0600` bind-mount permissions in Compose) can only be caught by executing real containers and sockets.

## Decision
1. **Expanded Stryker Scope (`stryker.config.json`):** Expand mutation targets to `src/security/**/*.ts`, `src/proxmox/**/*.ts`, `src/mcp/**/*.ts`, `src/runtime/**/*.ts`, and `src/semaphore/**/*.ts` (`!src/**/*.{unit,spec,test}.*`) with `break: 80` (`MSI >= 80%`) and `incremental: true`.
2. **Real Docker Compose E2E (`scripts/qa.sh e2e` + `docker-compose.e2e.yml`):** Validate `docker compose config -q`, build the production `Dockerfile` (asserting default `USER 10001:10001`), boot the production image alongside a real TLS 1.3 PVE replay container, assert runtime hardening via `docker inspect` (`healthy`, non-root user, `ReadonlyRootfs=true`, `CapDrop=ALL`), execute real MCP SDK `StreamableHTTPClientTransport` calls (`tests/e2e/e2e-probe.mjs`), run all `test/api_test.feature` BDD scenarios (`test/run-bdd-feature.mjs`), and verify a fail-closed missing-inventory negative test.
3. **Real TCP Fault-Injection Chaos (`tests/chaos/faultProxy.int.test.ts`):** Interpose a real Node `net.Server` TCP proxy between `ProxmoxRestClient` and a real HTTPS TLS 1.3 server to inject stalls, RSTs, mid-body truncations, and HTTP `403` vs `503` storms, asserting circuit-breaker isolation, UPID timeout safety, and Prometheus RED counters.
4. **Single Orchestrator & Split CI Jobs:** Make `./scripts/qa.sh` the single source of truth (thin `Makefile` wrapper delegating every target to `qa.sh`) and split `.github/workflows/qa-11x-pr.yml` into `qa`, `e2e`, and `mutation` (`60m` timeout) jobs running 100% under Rule Zero Docker.

## Consequences
- **Positive:** Caught 3 production-critical transport/container bugs during Wave C before release and guarantees every Compose/Dockerfile/socket change is verified end-to-end.
- **Trade-off:** Full mutation and E2E gates take longer than pure mocked unit runs, mitigated by incremental Stryker caching and dedicated CI jobs.
