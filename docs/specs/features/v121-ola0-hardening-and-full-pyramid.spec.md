<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: Wave 4 (`v1.2.1`) — Ola 0 Security Hardening, Acyclic Architecture, Real TLS 1.3 Pinning & Full-Pyramid QA

- **Spec-ID:** SPEC-V121-OLA0-HARDENING
- **Status:** APPROVED
- **Lifecycle:** IMPLEMENTED (`v1.2.1`)
- **Origin:** FORWARD
- **Scope:** `src/security/`, `src/proxmox/`, `src/mcp/`, `src/runtime/`, `src/services/`, `src/semaphore/`, `tests/`, `test/`, `ai-evals/`, `scripts/`, `Dockerfile`, `docker-compose.yml`
- **Updated:** 2026-12-22
- **Approved-From:** `AUDITORIA_DEBATE.md` & `implementation_plan.md` (user approved `2026-12-22`)

## 1. Requirements (EARS)

- **REQ-042** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL maintain an acyclic module dependency graph (`verify_topological_health.py --metrics` `EXIT=0`, zero cycles, zero `.agents/boundaries.json` violations) with leaf modules `src/security/policy.ts`, `src/security/pagination.ts`, `src/security/ipv6Canonical.ts`, and `src/security/httpSecurity.ts`, and split `src/services/docsGrounding.ts` into `docsCatalog.ts`, `docsSchemaParser.ts`, and `docsGrounding.ts`.
- **REQ-043** `[MUST]` (`Unwanted`): IF a Safe Mode remediation plan is tampered on `method`, `endpoint`, or `body`, replayed via reused `nonce`, signed with a secret `< 32` characters, or targets a protected/IaC-tagged workload resolved authoritatively from Proxmox `/config`, THEN THE SYSTEM SHALL reject execution fail-closed and report truthful `rolledBack: false` whenever no concrete rollback occurred.
- **REQ-044** `[MUST]` (`Unwanted`): IF a read-only API query contains percent-encoded, double/triple-encoded, NFKC-normalized, or delimiter (`?`, `#`, `//`, `..`, `\`, control chars) bypass payloads THEN `readonlyGuard.ts` SHALL reject the query with exit code `6`.
- **REQ-045** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL enforce real `undici` `buildConnector` SHA-256 certificate pinning (`restClient.ts`), singleton `OidcJwksVerifier` caching with 30s unknown-`kid` cooldown, 256 KiB cap, and pre-DNS SSRF blocking (`oidcJwks.ts`, `securityState.ts`), RSA `>= 2048` / EC `prime256v1` / `crit` rejection / numeric `nbf` (`jwtVerifier.ts`), and atomic `O_RDONLY | O_NOFOLLOW` + `fstatSync` reads (`fileGuard.ts`).
- **REQ-046** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL enforce canonical 128-bit IPv6 SSRF blocking (`ipv6Canonical.ts`), IPv6 CIDR matching (`ssrfGuard.ts`), HTTP sliding-window rate limiting (`429`), strict `Content-Type: application/json` (`415`), graceful `413` handling, anti-Slowloris timeouts, `0600` NDJSON audit logging (`httpTransport.ts`), Semaphore `dryRunTaskId` `GET` verification (`semaphore/client.ts`), and real HTTP `/healthz` probes in `Dockerfile` and `docker-compose.yml`.
- **REQ-047** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL pass deterministic Mode 1 `$0` offline MCP Tool-Poisoning checks across all `28/28` descriptors (`tests/security/ola0HardeningAndToolPoisoning.test.ts`) and blocking Promptfoo Mode 2 `$0` offline evaluation (`ai-evals/promptfooconfig.yaml`, `5/5` OWASP LLM checks).
- **REQ-048** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL verify all `6/6` `scripts/*.sh` via BATS + ShellCheck (`tests/bats/scripts.bats`, including `.env <= 0600` fail-closed gate), real TLS 1.3 + OIDC JWKS integration (`tests/integration/realHttpsTlsAndOidc.int.test.ts`), active HTTP DAST (`test/dast-audit.mjs`), Karate BDD (`test/api_test.feature`), `k6` smoke (`test/load-test.mjs`), production `--prod` pack smoke, and `>= 80%` Stryker MSI on core security modules.

## 2. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-042 | MUST | PASS | `src/security/policy.ts` | `tests/security/ola0HardeningAndToolPoisoning.test.ts` | `verify_topological_health.py --metrics` `EXIT=0`, `0` cycles, `0` boundary violations |
| REQ-043 | MUST | PASS | `src/proxmox/safeMode.ts` | `tests/security/ola0HardeningAndToolPoisoning.test.ts` | Signed method/endpoint/body/nonce + authoritative PVE tags (superseded/extended by Safe Mode v2 `REQ-057..059`) |
| REQ-044 | MUST | PASS | `src/proxmox/readonlyGuard.ts` | `tests/security/ola0HardeningAndToolPoisoning.test.ts` | 3x percent-decode + `NFKC` + delimiter rejection (`100%` cov) |
| REQ-045 | MUST | PASS | `src/proxmox/restClient.ts`, `src/security/oidcJwks.ts` | `tests/integration/realHttpsTlsAndOidc.int.test.ts` | Real `undici` TLS 1.3 cert pin (`maxCachedSessions=0`) + DNS-pinned JWKS cache + atomic `O_NOFOLLOW` |
| REQ-046 | MUST | PASS | `src/mcp/httpTransport.ts` | `test/dast-audit.mjs`, `tests/integration/realHttpsTlsAndOidc.int.test.ts` | Canonical 128-bit IPv6, 415/413/429, async `0600` NDJSON, `/healthz` |
| REQ-047 | MUST | PASS | `src/mcp/toolCatalog.ts`, `ai-evals/promptfooconfig.yaml` | `tests/security/ola0HardeningAndToolPoisoning.test.ts` | Mode 1 `$0` Tool-Poisoning (`28/28`) + real MCP Promptfoo provider & live prompt-injection E2E (`tests/e2e/promptInjection.e2e.test.ts`) |
| REQ-048 | MUST | PASS | `scripts/qa.sh` | `tests/bats/scripts.bats` | Functional BATS for all `7/7` `scripts/*.sh`, real Docker Compose E2E, expanded Stryker `MSI >= 80%` |
