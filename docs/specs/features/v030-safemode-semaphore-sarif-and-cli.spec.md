<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: Wave 3 (`v1.0.0`) — Safe Mode Mutations, Opt-In Semaphore REST Connector, SARIF 2.1.0 Export & 9-Subcommand CLI

- **Spec-ID:** SPEC-V030-SAFEMODE-SEMAPHORE-SARIF-CLI
- **Status:** APPROVED
- **Lifecycle:** IMPLEMENTED (`v1.0.0`)
- **Origin:** FORWARD
- **Scope:** `src/proxmox/safeMode.ts`, `src/semaphore/`, `src/services/remediationExport.ts`, `src/services/complianceExport.ts`, `src/mcp/wave3Handlers.ts`, `src/cli/`, `src/cli.ts`, `assets/SKILL.md`, `tests/`
- **Updated:** 2026-12-19
- **Approved-From:** `SPEC-MCP-PROXMOX-REST-V1` (user approved `2026-12-19`)

## 1. Requirements (EARS)

- **REQ-017** `[MUST]` (`Unwanted`): IF any of the `5` mutation tools (`proxmox_apply_planned_change`, `proxmox_manage_snapshot`, `proxmox_trigger_backup_or_verify`, `proxmox_live_migrate_workload`, `proxmox_semaphore_run_template`) is invoked while `PROXMOX_ALLOW_WRITES !== "true"`, target `allow_writes !== true`, or required RBAC scope is missing THEN THE SYSTEM SHALL fail closed and return `WRITES_DISABLED` with zero remote HTTP mutations.
- **REQ-018** `[MUST]` (`Event-driven`): WHEN `proxmox_apply_planned_change` executes a `plan_id` issued by `proxmox_plan_remediation`, THE SYSTEM SHALL verify plan signature and TTL (`<= 300s`), enforce `PROXMOX_APPROVAL_MODE` (`auto` | `elicitation-required` | `code-only`), block targets carrying protected tags (`prod`, `protected`, `quorum`) unless explicitly overridden, warn and emit `bpg/proxmox` HCL on IaC-tagged guests, capture a pre-mutation VM snapshot or config backup, execute a post-fix verification check, and perform automatic rollback (or emit a deterministic rollback receipt) IF post-fix verification fails.
- **REQ-019** `[SHOULD]` (`Optional`): WHERE Semaphore integration is configured (`SEMAPHORE_URL`, `SEMAPHORE_API_TOKEN`, `SEMAPHORE_PROJECT_ID`, `SEMAPHORE_ALLOWED_TEMPLATE_IDS`), THE SYSTEM SHALL allow `proxmox_semaphore_list_templates` to list only allowlisted templates and `proxmox_semaphore_run_template` to dispatch only allowlisted template IDs over HTTPS REST, requiring a prior `--check` dry-run `task_id` receipt before live execution; IF a requested template ID is outside `SEMAPHORE_ALLOWED_TEMPLATE_IDS` THEN THE SYSTEM SHALL reject the call fail-closed.
- **REQ-020** `[MUST]` (`Event-driven`): WHEN `proxmox_export_compliance_sarif` or CLI `export-compliance` runs, THE SYSTEM SHALL write a local `0600` **SARIF 2.1.0** report (aligned with `ops-11x` and `qa-11x-hub`: `4` severities `CRITICAL`..`LOW`, `partialFingerprints.primaryLocationLineHash`, zero secrets per `SEC-06`) and optional Ops/HostGrid Federation Bundle v1 with a `.sha256` digest file and zero external push.

## 2. Out of Scope (Anti-YAGNI)

- Direct SSH/Telnet/WinRM connections, embedded `ansible-core`, external databases, Web UI, and OpenTofu `.tfstate` mutations remain permanently excluded from `v1.0.0`.

## 3. Contracts & Behavioral Invariants

- **9 CLI Subcommands (`QA-CLI-TTY-01`):** `serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`, `export-compliance`, `completion` (`bash|zsh|fish`), `upgrade`, and `uninstall`.
- **Bundled Agent Skill:** Ship concise `<20KB` `assets/SKILL.md` in the npm tarball for instant installation via `mcp-proxmox-rest install-skill`.

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-017 | MUST | PASS | `src/proxmox/safeMode.ts:L141` | `tests/wave3.test.ts:L117` | Triple-lock write gate (`PROXMOX_ALLOW_WRITES`, `allow_writes`, RBAC scope) fail-closed `WRITES_DISABLED`; `99.33%` MSI |
| REQ-018 | MUST | PASS | `src/proxmox/safeMode.ts:L245` | `tests/wave3.test.ts:L164` | HMAC-SHA256 `<= 300s` signed plan, `auto`/`elicitation-required`/`code-only`, protected-tag locks, `bpg/proxmox` HCL, pre-snapshot, post-fix verify & auto-rollback |
| REQ-019 | SHOULD | PASS | `src/semaphore/client.ts:L58` | `tests/wave3.test.ts:L483` | Opt-in HTTPS REST connector enforcing `SEMAPHORE_ALLOWED_TEMPLATE_IDS` and mandatory `--check` `dry_run_task_id` receipt (`96.72%` MSI) |
| REQ-020 | MUST | PASS | `src/services/complianceExport.ts:L124` | `tests/wave3.test.ts:L627` | Local `0600` SARIF 2.1.0 (`SEC-06` redacted) + Ops/HostGrid Federation Bundle v1 + `.sha256` sidecars + `9` CLI subcommands (`tests/cli.test.ts:L70`, `95.29%` MSI) |
