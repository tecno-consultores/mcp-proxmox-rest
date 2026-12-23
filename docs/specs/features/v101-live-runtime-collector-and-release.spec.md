<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: Live Runtime (`v1.0.0` GA) — PVE/PBS REST Collector, Bounded UPID Polling, 26/26 Wired Tools, Live `serve` & Production Deployment

- **Spec-ID:** SPEC-V101-LIVE-RUNTIME
- **Status:** APPROVED
- **Lifecycle:** IMPLEMENTED (`v1.0.0`; `REQ-025` CI deploy superseded by ADR-0006)
- **Origin:** FORWARD
- **Scope:** `src/proxmox/restClient.ts`, `src/proxmox/upidPoller.ts`, `src/proxmox/liveCollector.ts`, `src/mcp/liveRoHandlers.ts`, `src/mcp/liveMutationHandlers.ts`, `src/runtime/bootstrap.ts`, `src/cli.ts`, `src/server.ts`, `src/mcp/httpTransport.ts`, `docker-compose.yml`, `.env.example`, `.github/workflows/release.yml`, `tests/`
- **Updated:** 2026-12-19
- **Approved-By:** User (`"ataca todo"`, `2026-12-19`)

## 1. Requirements (EARS)

- **REQ-021** `[MUST]` (`Event-driven`): WHEN `ProxmoxRestClient` issues an authorized mutation (`POST`/`PUT`/`DELETE`) or `pollUpidTask` tracks a Proxmox VE/PBS UPID task, THE SYSTEM SHALL enforce HTTPS/SSRF/TLS pinning and circuit-breaker checks, poll `/api2/json/nodes/{node}/tasks/{upid}/status` within bounded `maxPolls` and `pollIntervalMs`, and return redacted task logs; IF the remote API returns an error status, a non-`OK` task `exitstatus`, or exceeds `maxPolls` THEN THE SYSTEM SHALL fail closed with `ProxmoxSecurityError` (`TRANSPORT_ERROR`) and zero secret leaks.
- **REQ-022** `[MUST]` (`Event-driven`): WHEN any of the `21` read-only, audit, planning, or export MCP tools is invoked in the unified runtime, THE SYSTEM SHALL collect live telemetry over HTTPS REST from Proxmox VE (`/api2/json/cluster/status`, `/nodes`, `/cluster/resources`, `/cluster/firewall/*`, `/nodes/{node}/tasks`, `/version`) and PBS (`/api2/json/admin/datastore`, `/api2/json/status/datastore-usage`, `/api2/json/nodes/localhost/tasks`), supporting caller-provided fixture snapshots in `params` when explicitly passed, and marking HTTP `403` endpoints as `FAIL_CLOSED` in CIS audits.
- **REQ-023** `[MUST]` (`Event-driven`): WHEN any of the `5` Safe Mode mutation tools (`proxmox_apply_planned_change`, `proxmox_manage_snapshot`, `proxmox_trigger_backup_or_verify`, `proxmox_live_migrate_workload`, `proxmox_semaphore_run_template`) is invoked through the unified `26`-tool registry, THE SYSTEM SHALL enforce the triple-lock write gate (`PROXMOX_ALLOW_WRITES`, per-target `allow_writes`, RBAC scope), default `dry_run=true` for snapshot/backup/migration actions, enforce blast-radius and protected-tag locks before live migration, and execute bounded UPID-tracked REST calls when live writes are explicitly authorized; IF any safety lock or blast-radius check fails THEN THE SYSTEM SHALL reject the call fail-closed with zero remote HTTP mutations.
- **REQ-024** `[MUST]` (`Event-driven`): WHEN `mcp-proxmox-rest serve` starts in `--stdio` or `--http` mode via `startMcpRuntime`, THE SYSTEM SHALL load `PROXMOX_INVENTORY_FILE` (`0600`), wire all `26/26` MCP tools via `createFullRuntimeHandlers`, enforce `PROXMOX_TOOLSET_PROFILE` (default `sre-ro`) and `PROXMOX_ALLOW_WRITES=false` by default, connect `StdioServerTransport` (`--stdio`) or `createStreamableHttpServer` (`--http`), and fail closed with `ProxmoxSecurityError` (`PERMISSION_DENIED`, exit code `6`) IF `--http` is started without valid authentication configuration.
- **REQ-025** `[SHOULD]` (`Ubiquitous`): THE SYSTEM SHALL ship a hardened non-root production `docker-compose.yml` (UID `10001`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges: true`, zero hardcoded secrets), `.env.example`, and a tag-triggered GitHub Actions release workflow (`.github/workflows/release.yml`) for GHCR and npm provenance publishing passing Trivy offline IaC/secret checks with `0` HIGH/CRITICAL findings.
- **REQ-026** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL use `src/version.ts` as the single leaf source of `PACKAGE_VERSION` across `src/cli.ts`, `src/server.ts`, `src/mcp/httpTransport.ts`, and `src/services/complianceExport.ts` with zero AST import cycles.

## 2. Out of Scope (Anti-YAGNI)

- Direct SSH/Telnet/WinRM connections, embedded `ansible-core`, external databases, Web UI, and OpenTofu `.tfstate` mutations remain permanently excluded.

## 3. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-021 | MUST | PASS | `src/proxmox/upidPoller.ts:L121` | `tests/liveCollector.test.ts:L86` | Authenticated `POST`/`DELETE` REST writes (`src/proxmox/restClient.ts:L166`, `92.78%` MSI) + bounded UPID polling & redacted log tails (`94.94%` MSI) |
| REQ-022 | MUST | PASS | `src/proxmox/liveCollector.ts:L231` | `tests/liveCollector.test.ts:L206` | Live PVE 8/9 + PBS 3/4 collector (`88.13%` MSI) + all `21` RO/audit/plan/export handlers (`src/mcp/liveRoHandlers.ts`, `100%` coverage), HTTP `403` -> `FAIL_CLOSED` |
| REQ-023 | MUST | PASS | `src/mcp/liveMutationHandlers.ts:L298` | `tests/liveRuntime.test.ts:L180` | Full `26/26` MCP tools wired end-to-end (zero `NOT_CONFIGURED` stubs); triple-lock Safe Mode, `dry_run=true` default, protected tags & `DESTRUCTIVE` blast-radius block |
| REQ-024 | MUST | PASS | `src/runtime/bootstrap.ts:L331` | `tests/liveRuntime.test.ts:L550` | Live `serve --stdio` (`StdioServerTransport`) & `serve --http` (`createStreamableHttpServer`) via `src/cli.ts:runServeAsync`; fail-closed `PERMISSION_DENIED` when HTTP auth missing |
| REQ-025 | SHOULD | PASS | `docker-compose.yml:L1`, `Dockerfile:L1`, `scripts/publicar-mcp.sh:L1` | `tests/liveRuntime.test.ts:L703` | Non-root `docker-compose.yml` & `.env.example` verified in real Compose E2E (`scripts/qa.sh e2e`); `.github/workflows/release.yml` formally superseded by ADR-0006 / REQ-032 (100% local Docker publish only) |
| REQ-026 | MUST | PASS | `src/version.ts:L4` | `tests/liveRuntime.test.ts:L550` | Single leaf `PACKAGE_VERSION` source across `cli.ts`, `server.ts`, `httpTransport.ts`, `complianceExport.ts`; Graphify AST verified zero cycles |
