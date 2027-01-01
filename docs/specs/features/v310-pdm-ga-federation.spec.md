<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# EARS Specification — `mcp-proxmox-rest` v3.1.0 Proxmox Datacenter Manager (PDM) 1.0 GA Federation

- **Spec-ID:** SPEC-V310-PDM-GA-FEDERATION
- **Status:** APPROVED
- **Lifecycle:** COMPLETE
- **Target-Version:** `v3.1.0`
- **Origin:** FORWARD
- **Standard:** QA-11X v3.30 (Enterprise)
- **Scope:** `src/proxmox/collectorEndpoints.ts`, `src/proxmox/pdmCollector.ts`, `src/proxmox/liveCollector.ts`, `src/version.ts`, `package.json`, `server.json`, `Dockerfile`, `architecture/mcp-proxmox-rest.calm.json`, `stryker.proxmox.config.json`, `tests/fixtures/captures/pdm/`, `tests/v310PdmGaFederation.unit.ts`, `README.{md,es.md}`, `CHANGELOG.{md,es.md}`, `ROADMAP.{md,es.md}`, `TESTING.{md,es.md}`, `AGENTS.md`, `assets/SKILL.md`, `docs/architecture/mcp-proxmox-rest-architecture.{md,es.md}`
- **Updated:** 2027-01-01
- **Approved-From:** Explicit user authorization (`2027-01-01`: Wave 4 execution approval following `wave4_research_report.md`)

---

## 1. EARS Requirements

- **REQ-124** `[MUST]` (`Event-Driven` / `Unwanted`): WHEN `collectLiveFleetSnapshot` inspects a `kind: "pdm"` target (`src/proxmox/pdmCollector.ts`), THE SYSTEM SHALL query PDM 1.0 GA read-only REST endpoints (`/api2/json/remotes`, `/api2/json/resources` with graceful fallback to `/api2/json/resources/list` and `/api2/json/resources/status` for legacy `0.9` instances, `/api2/json/nodes/localhost/tasks`, plus optional `/api2/json/ceph` and `/api2/json/sdn` tolerating `404`/`501` without failing); IF every core PDM probe (`/remotes` and `/resources*`) fails, THEN THE SYSTEM SHALL fail loud by throwing `ProxmoxSecurityError` instead of returning a silent empty snapshot; IF any PDM probe returns HTTP `403`, THEN THE SYSTEM SHALL emit an explicit `PDMAPIToken` RBAC remediation warning advising the operator to grant `Auditor`/`ResourceAuditor` on `/resource` or `/folder/{path}`.
- **REQ-125** `[MUST]` (`Event-Driven`): WHEN PDM 1.0 GA `/api2/json/resources` (or `/api2/json/resources/list`) returns federated infrastructure rows across connected PVE and PBS remotes, THE SYSTEM SHALL correlate remote `node` entries into `NodeTelemetry[]` (`<remote>/<node>` with real `cpuRatio`, `cpuCores`, `memRatio`, `ramTotalGb`, `ramUsedGb`, and `online`), `qemu`/`lxc` guests into `WorkloadSummary[]` (preserving `remote:<id>` and `folder:<path>` correlation tags alongside native Proxmox tags), `storage` entries into `StoragePoolStatus[]`, `datastore`/`pbs-datastore` entries into `PbsDatastoreSummary[]`, worst-case federated Ceph health (`HEALTH_ERR` > `HEALTH_WARN` > `HEALTH_OK`) from `/api2/json/ceph`, failed 24h tasks from `/api2/json/nodes/localhost/tasks` (falling back to legacy `resources/status.failed_tasks`), and disabled/offline remote or degraded SDN alerts as explicit `warnings` while preserving backward-compatible remote-to-node fallback when `/resources` returns no node entries.
- **REQ-126** `[MUST]` (`Unwanted` / `Ubiquitous`): IF an inventory or caller sets `allow_writes: true` or invokes any Safe Mode mutation/remediation/provisioning tool against a `kind: "pdm"` target, THEN THE SYSTEM SHALL reject the operation fail-closed; THE SYSTEM SHALL maintain `CC <= 5`, `>= 95%` per-file coverage, `>= 80%` Stryker MSI on `src/proxmox/pdmCollector.ts`, `0` boundary/cycle violations (`scripts/verificar-arquitectura.mjs`), `0` 8-vector drift findings (`tests/docsDrift.unit.ts` aligned to `3.1.0` across all manifests, `Dockerfile`, CALM `13/12/3`, and EN/ES docs), refreshed Graphify AST, and PDM 1.0 GA Ground-Truth parity in `mcp-proxmox-lab v1.4.0`.

---

## 2. Out of Scope (Anti-YAGNI)

- Mutating PDM operations (`POST/DELETE /api2/json/remotes`, cross-cluster live migration via PDM) — `kind: "pdm"` remains strictly read-only (`allow_writes: false`).
- Adding new MCP tools beyond the curated 29-tool ceiling (`23` RO / `6` Mut).

---

## 3. Conformance Matrix

| REQ-ID  | Priority | Status | Implementation                                                            | Verification Test                                                     | Notes                                                                                |
| ------- | -------- | ------ | ------------------------------------------------------------------------- | --------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| REQ-124 | MUST     | PASS   | `src/proxmox/pdmCollector.ts:L284`, `src/proxmox/collectorEndpoints.ts:L69` | `tests/v310PdmGaFederation.unit.ts:L47`                               | PDM 1.0 GA probes, `/resources/list` fallback, fail-loud & 403 RBAC hint (`100%`)    |
| REQ-125 | MUST     | PASS   | `src/proxmox/pdmCollector.ts:L350`, `src/proxmox/liveCollector.ts:L980`   | `tests/v310PdmGaFederation.unit.ts:L231`                              | Federated nodes, workloads, storage, PBS datastores, Ceph, SDN, tasks (`80.68%` MSI) |
| REQ-126 | MUST     | PASS   | `package.json:L3`, `src/version.ts:L4`, `stryker.proxmox.config.json:L1`  | `tests/v310PdmGaFederation.unit.ts:L330`, `tests/docsDrift.unit.ts:L35` | Fail-closed PDM RO posture, `3.1.0` 8-vector parity, `244/244` tests (`99.00%`)      |
