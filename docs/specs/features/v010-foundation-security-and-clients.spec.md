<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: Wave 1 (`v0.1.0`) — Foundation Security Layer, PVE/PBS REST Clients, Circuit Breaker & CLI Anti-Hang

- **Spec-ID:** SPEC-V010-FOUNDATION
- **Status:** APPROVED
- **Lifecycle:** IMPLEMENTED (`v0.1.0`)
- **Origin:** FORWARD
- **Scope:** `src/config/`, `src/security/`, `src/proxmox/`, `src/cli.ts`, `tests/`
- **Updated:** 2026-12-19
- **Approved-From:** `SPEC-MCP-PROXMOX-REST-V1` (user approved `2026-12-19`)

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL communicate with Proxmox VE (`:8006`), Proxmox Backup Server (`:8007`), and optional Semaphore UI exclusively over HTTPS (`TLS >= 1.2`) REST APIs without invoking SSH, Telnet, embedded `ansible-core`, or external database engines.
- **REQ-002** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL load multi-cluster PVE/PBS fleet inventories from local YAML/JSON files referencing secrets exclusively by environment variable name (`token_secret_env`) and never accept cleartext API tokens inside inventory files or CLI arguments.
- **REQ-003** `[MUST]` (`Unwanted`): IF an inventory file, scoped RBAC file, or Ed25519 key file has permissions broader than `0600` (on POSIX) or traverses a symlink outside its canonical path THEN THE SYSTEM SHALL fail closed with a structured permission error and exit code `6` without reading secrets.
- **REQ-004** `[MUST]` (`Unwanted`): IF a target URL uses plain `http://`, fails DNS/CIDR SSRF allowlist validation, fails optional 64-hex SHA-256 TLS TOFU certificate pinning, or attempts external network access while `PROXMOX_OFFLINE=true` THEN THE SYSTEM SHALL reject the request before transmitting credentials.
- **REQ-005** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL pass all MCP tool payloads, error messages, task log tails, and compliance exports through recursive secret redaction covering at least `28` credential patterns (`PVEAPIToken`, `PBSAPIToken`, `PVEAuthCookie`, `CSRFPreventionToken`, `Bearer`, PEM blocks, private keys, passwords, and `camelCase` secret keys).
- **REQ-008** `[MUST]` (`Event-driven`): WHEN invoked via CLI without subcommands on an interactive TTY (`process.stdin.isTTY && !args.includes('--stdio')`), THE SYSTEM SHALL print CLI usage help and exit with code `0` within `<= 5000ms` (`QA-CLI-TTY-01`).
- **REQ-010** `[MUST]` (`State-driven`): WHILE a PVE or PBS target fails `>= 3` consecutive transport probes or exceeds request timeout (`default 15000ms`), THE SYSTEM SHALL transition that target's per-target circuit breaker (`CLOSED -> OPEN -> HALF_OPEN`) so degraded nodes do not stall fleet-wide diagnostics.

## 2. Out of Scope (Anti-YAGNI — Deferred to Wave 2 / Wave 3 or Permanently Excluded)

- MCP tool handlers (`REQ-006..REQ-007`, `REQ-009`, `REQ-011..REQ-016`) -> deferred to Wave 2 (`v020`).
- Safe Mode mutations, Semaphore REST dispatch, and SARIF 2.1.0 export (`REQ-017..REQ-020`) -> deferred to Wave 3 (`v030`).
- Direct SSH/Telnet/WinRM, embedded `ansible-core`, external DB/cache, Web UI, raw 250-tool CRUD wrappers -> permanently excluded from v1.

## 3. Contracts & Behavioral Invariants

- **Exit Codes:** `0` success, `1` runtime error, `2` invalid config/args, `4` auth/TLS/network failure, `6` security/permission/guardrail block.
- **Auth Headers:** `PVEAPIToken=<user>@<realm>!<tokenid>=<secret>` for Proxmox VE; `PBSAPIToken=<user>@<realm>!<tokenid>:<secret>` for Proxmox Backup Server.
- **Code Quality Invariants:** Strict TypeScript (`noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `verbatimModuleSyntax`), `CC <= 5`, Cognitive `<= 5`, `max-params <= 4`, `max-depth <= 3`, `>= 95%` per-file coverage, `0` ESLint warnings, Rule Zero non-root Docker QA.

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `src/proxmox/restClient.ts:L141` | `tests/restClient.test.ts:L31` | HTTPS-only PVE/PBS/Semaphore auth headers, 0 SSH/DB |
| REQ-002 | MUST | PASS | `src/config/inventory.ts:L122` | `tests/inventory.test.ts:L46` | Split-credential `token_secret_env`, blocks cleartext fields/flags |
| REQ-003 | MUST | PASS | `src/security/fileGuard.ts:L66` | `tests/fileGuard.test.ts:L42` | Enforces POSIX `0600` & rejects symlinks with exit code `6` |
| REQ-004 | MUST | PASS | `src/security/ssrfGuard.ts:L142` | `tests/ssrfGuard.test.ts:L30` | HTTPS-only, CIDR/host allowlist, SHA-256 TOFU pin, offline mode |
| REQ-005 | MUST | PASS | `src/security/redactor.ts:L120` | `tests/redactor.test.ts:L15` | `34` key patterns + regexes for PVE/PBS/Bearer/PEM/cookies |
| REQ-008 | MUST | PASS | `src/cli/runner.ts:L230` | `tests/cli.test.ts:L25` | `QA-CLI-TTY-01` bare TTY help + exit `0` in `<= 5000ms` |
| REQ-010 | MUST | PASS | `src/proxmox/circuitBreaker.ts:L24` | `tests/circuitBreaker.test.ts:L9` | 3-phase `CLOSED -> OPEN -> HALF_OPEN` breaker (`MSI 89.58%`) |
