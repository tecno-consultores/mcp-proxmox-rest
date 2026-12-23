<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: Wave 2A (`v0.2.0`) — MCP Server Surface, 5 Toolset Profiles, Zod Output Validation & Streamable HTTP RBAC/JWT

- **Spec-ID:** SPEC-V020-MCP-TRANSPORT-RBAC
- **Status:** APPROVED
- **Lifecycle:** IMPLEMENTED (`v0.2.0`)
- **Origin:** FORWARD
- **Scope:** `src/security/rbac.ts`, `src/mcp/`, `src/server.ts`, `scripts/qa.sh`, `tests/`
- **Updated:** 2026-12-19
- **Approved-From:** `SPEC-MCP-PROXMOX-REST-V1` (user approved `2026-12-19`)

## 1. Requirements (EARS)

- **REQ-006** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL expose at most `26` MCP tools (`21` read-only/plan/export tools and `5` opt-in fail-closed mutation tools), each declaring explicit MCP `annotations`, strict Zod input schemas, and runtime-validated `outputSchema` returning dual `content` and `structuredContent`.
- **REQ-007** `[MUST]` (`State-driven`): WHILE a `PROXMOX_TOOLSET_PROFILE` (`full`, `sre-ro`, `secops-audit`, `pbs-backup`, or `vmware-migration`) or HTTP RBAC principal scope (`proxmox:read`, `proxmox:audit`, `proxmox:mutate`, `proxmox:semaphore`) is active, THE SYSTEM SHALL register and authorize strictly the tools permitted by both profile and principal scope.
- **REQ-009** `[MUST]` (`Unwanted`): WHILE executing over Stateless Streamable HTTP (`POST /mcp` + local `GET /healthz`), THE SYSTEM SHALL expose RFC 9728 `/.well-known/oauth-protected-resource` metadata and validate bearer tokens (`>= 32` chars) or `ES256`/`RS256` PEM JWTs (`iss`, `aud`, `exp` with `<= 30s` skew, `mcp_role`, `proxmox:*` scopes); IF the Host/CIDR allowlist fails THEN THE SYSTEM SHALL return HTTP `403`, and IF authentication is missing or invalid THEN THE SYSTEM SHALL reject the request with HTTP `401`.

## 2. Out of Scope (Anti-YAGNI)

- Live PVE/PBS diagnostic, CIS, CVE, Ed25519 drift, blast-radius, and VMware migration engines (`REQ-011..REQ-016`) -> Wave 2B (`v025`).
- Live Safe Mode execution, Semaphore REST dispatch, SARIF 2.1.0 export, and full 9-subcommand CLI (`REQ-017..REQ-020`) -> Wave 3 (`v030`).

## 3. Contracts & Behavioral Invariants

- **SDK Transport Verification (`QA-CONTRACT-SDK-01`):** Drive `createProxmoxMcpServer` over real `@modelcontextprotocol/sdk` `InMemoryTransport` + `Client` for `listTools()` and `callTool()`, asserting exact `26`-tool ceiling, profile filtering, fail-closed mutation locking, and dual `content` + `structuredContent` output validation.
- **Zero Host `make` Dependency:** All local and CI Docker QA commands run via `./scripts/qa.sh` (`100755`) wrapping non-root `docker compose -f docker-compose.qa.yml`.

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-006 | MUST | PASS | `src/server.ts:L155` | `tests/serverContract.test.ts:L49` | Original `26`-tool surface expanded to `28` (`23` RO + `5` mutations) via approved `v1.2.0` `REQ-035` (`DELTA-APPROVED`) |
| REQ-007 | MUST | PASS | `src/mcp/toolCatalog.ts:L324` | `tests/serverContract.test.ts:L81` | `5` profiles intersected with RBAC principal scopes (`QA-CONTRACT-SDK-01`) |
| REQ-009 | MUST | PASS | `src/mcp/httpTransport.ts:L226` | `tests/httpTransport.test.ts:L64` | Stateless Streamable HTTP `/mcp`, `/healthz`, RFC 9728, Host/CIDR, ES256/RS256 JWT & scoped tokens |
