<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Changelog

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](CHANGELOG.es.md)

All notable changes to **`@sinfallas/mcp-proxmox-rest`** are documented in this file (Keep a Changelog / SemVer).

## [Unreleased]

### Added
- **Milestone 1 (Graduated):** Initialized QA-11X v3.23 **Enterprise** governance baseline, FINOS CALM trust-boundary model ([architecture/mcp-proxmox-rest.calm.json](architecture/mcp-proxmox-rest.calm.json)), ADRs ([0001](docs/adr/0001-record-architecture-decisions.md), [0002](docs/adr/0002-rest-only-core-and-optin-semaphore-connector.md)), bilingual v1.0.0 architecture blueprint, approved EARS specs ([v010-foundation-security-and-clients.spec.md](docs/specs/features/v010-foundation-security-and-clients.spec.md)), and Rule Zero non-root Docker QA scaffold (`package.json`, `pnpm-lock.yaml`, `docker-compose.qa.yml`, `Makefile`, `lefthook.yml`, `.github/workflows/qa-11x-pr.yml`, and offline Trivy/cleanup scripts).
- **Wave 1 Foundation (`REQ-001..005`, `REQ-008`, `REQ-010`):**
  - Recursive secret redactor (`src/security/redactor.ts`, `34` key patterns + PVE/PBS/Bearer/PEM/cookie patterns).
  - POSIX `0600` & symlink escape file guard (`src/security/fileGuard.ts`, fail-closed exit code `6`).
  - HTTPS-only, IPv4 CIDR/host SSRF allowlist, 64-hex SHA-256 TLS TOFU pinning, and `PROXMOX_OFFLINE` guard (`src/security/ssrfGuard.ts`).
  - Split-credential `0600` YAML/JSON fleet inventory parser (`src/config/inventory.ts`) blocking cleartext secret fields.
  - 3-phase per-target circuit breaker (`src/proxmox/circuitBreaker.ts`, `CLOSED -> OPEN -> HALF_OPEN`).
  - Zero-SSH PVE/PBS/Semaphore HTTPS REST client (`src/proxmox/restClient.ts`) using `undici` TLS `>= 1.2` pinned dispatcher.
  - CLI entrypoint (`src/cli.ts`) enforcing `QA-CLI-TTY-01` anti-hang (`<= 5s`) and rejecting cleartext secret flags.
  - Certified offline Docker QA suite: `26/26` unit tests (`100%` lines, `99.06%` branches), `93.56%` Stryker MSI, `0` ESLint warnings (`CC <= 5`), and `0` Trivy HIGH/CRITICAL findings.
- **Wave 2A MCP Surface, RBAC/JWT & Streamable HTTP (`REQ-006`, `REQ-007`, `REQ-009`):**
  - Zero-`make` Rule Zero Docker orchestrator (`scripts/qa.sh`) wired into `.github/workflows/qa-11x-pr.yml`.
  - Canonical `26`-tool registry (`21` RO/plan/export + `5` opt-in fail-closed mutations), `5` scoped toolset profiles (`PROXMOX_TOOLSET_PROFILE`), and runtime Zod `outputSchema` dual `content` + `structuredContent` validator (`src/mcp/toolCatalog.ts`, `src/mcp/outputEnvelope.ts`, `src/server.ts`).
  - Local `ES256`/`RS256` PEM JWT verifier (`<= 30s` clock skew), `0600` scoped RBAC token YAML, and `>= 32`-char static bearer auth (`src/security/jwtVerifier.ts`, `src/security/rbac.ts`).
  - Stateless Streamable HTTP server (`POST /mcp`, `/healthz`, RFC 9728 `/.well-known/oauth-protected-resource`, fail-closed Host/CIDR allowlist) verified end-to-end alongside real MCP SDK `InMemoryTransport` contract tests (`35/35` tests, `99.88%` lines / `98.06%` branches).
