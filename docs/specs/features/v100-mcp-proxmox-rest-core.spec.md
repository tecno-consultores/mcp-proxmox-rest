<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: `@sinfallas/mcp-proxmox-rest` v1.0.0 Core Architecture & Security Contracts

- **Spec-ID:** SPEC-MCP-PROXMOX-REST-V1
- **Status:** SUPERSEDED
- **Origin:** FORWARD
- **Scope:** `src/`, `tests/`, `architecture/mcp-proxmox-rest.calm.json`, `assets/SKILL.md`
- **Updated:** 2026-12-19
- **Superseded-By:** Approved by user on `2026-12-19` and decomposed with zero requirement loss into wave specs for incremental QA-11X certification:
  - Wave 1 (`v0.1.0`): [v010-foundation-security-and-clients.spec.md](v010-foundation-security-and-clients.spec.md) (`REQ-001..REQ-005`, `REQ-008`, `REQ-010`)
  - Wave 2 (`v0.2.0`): `v020-mcp-surface-ro-diagnostics-and-cis.spec.md` (`REQ-006..REQ-007`, `REQ-009`, `REQ-011..REQ-016`)
  - Wave 3 (`v0.3.0` / `v1.0.0`): `v030-safemode-semaphore-sarif-and-cli.spec.md` (`REQ-017..REQ-020`)

## 1. Requirements (EARS)

### A. Transport, Credentials, Inventory & Zero-Trust Boundaries

- **REQ-001** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL communicate with Proxmox VE (`:8006`), Proxmox Backup Server (`:8007`), and optional Semaphore UI exclusively over HTTPS (`TLS >= 1.2`) REST APIs without invoking SSH, Telnet, embedded `ansible-core`, or external database engines.
- **REQ-002** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL load multi-cluster PVE/PBS fleet inventories from local YAML/JSON files referencing secrets exclusively by environment variable name (`token_secret_env`) and never accept cleartext API tokens inside inventory files or CLI arguments.
- **REQ-003** `[MUST]` (`Unwanted`): IF an inventory file, scoped RBAC file, or Ed25519 key file has permissions broader than `0600` (on POSIX) or traverses a symlink outside its canonical path THEN THE SYSTEM SHALL fail closed with a structured permission error and exit code `6` without reading secrets.
- **REQ-004** `[MUST]` (`Unwanted`): IF a target URL uses plain `http://`, fails DNS/CIDR SSRF allowlist validation, fails optional 64-hex SHA-256 TLS TOFU certificate pinning, or attempts external network access while `PROXMOX_OFFLINE=true` THEN THE SYSTEM SHALL reject the request before transmitting credentials.
- **REQ-005** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL pass all MCP tool payloads, error messages, task log tails, and compliance exports through recursive secret redaction covering at least `28` credential patterns (`PVEAPIToken`, `PBSAPIToken`, `PVEAuthCookie`, `CSRFPreventionToken`, `Bearer`, PEM blocks, private keys, passwords, and `camelCase` secret keys).

### B. MCP Surface, Toolset Profiles, CLI Anti-Hang & Resilience

- **REQ-006** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL expose at most `26` MCP tools (`21` read-only/plan/export tools and `5` opt-in fail-closed mutation tools), each declaring explicit MCP `annotations`, strict Zod input schemas, and runtime-validated `outputSchema` returning dual `content` and `structuredContent`.
- **REQ-007** `[MUST]` (`State-driven`): WHILE a `PROXMOX_TOOLSET_PROFILE` (`full`, `sre-ro`, `secops-audit`, `pbs-backup`, or `vmware-migration`) or HTTP RBAC principal scope (`proxmox:read`, `proxmox:audit`, `proxmox:mutate`, `proxmox:semaphore`) is active, THE SYSTEM SHALL register and authorize strictly the tools permitted by both profile and principal scope.
- **REQ-008** `[MUST]` (`Event-driven`): WHEN invoked via CLI without subcommands on an interactive TTY (`process.stdin.isTTY && !args.includes('--stdio')`), THE SYSTEM SHALL print CLI usage help and exit with code `0` within `<= 5000ms` (`QA-CLI-TTY-01`).
- **REQ-009** `[MUST]` (`State-driven`): WHILE executing over Stateless Streamable HTTP (`POST /mcp` + local `GET /healthz`), THE SYSTEM SHALL enforce Host/proxy allowlists, reject unauthenticated requests with HTTP `401`, validate bearer tokens (`>= 32` chars) or `ES256`/`RS256` PEM JWTs (`iss`, `aud`, `exp` with `<= 30s` skew, `mcp_role`, `proxmox:*` scopes), and expose RFC 9728 `/.well-known/oauth-protected-resource` metadata.
- **REQ-010** `[MUST]` (`State-driven`): WHILE a PVE or PBS target fails `>= 3` consecutive transport probes or exceeds request timeout (`default 15000ms`), THE SYSTEM SHALL transition that target's per-target circuit breaker (`CLOSED -> OPEN -> HALF_OPEN`) so degraded nodes do not stall fleet-wide diagnostics.

### C. Fleet Diagnostics, PBS, CIS Audit, CVEs, Drift & VMware Migration

- **REQ-011** `[MUST]` (`Event-driven`): WHEN `proxmox_run_360_diagnostics` or domain inspection tools (`cluster_health`, `storage_and_ceph`, `workloads`, `network_and_firewall`, `ha_and_replication`, `pbs_datastores`, `backup_coverage`, `snapshots_and_orphans`) are invoked, THE SYSTEM SHALL correlate live PVE and PBS state with bounded pagination (`limit <= 100`) and flag quorum loss, Ceph `HEALTH_WARN`/`HEALTH_ERR`, TLS certs expiring in `<= 30` days, RPO backup gaps, stale snapshots (`> 7` days default), orphan disks, privileged LXCs, and IaC-managed tags (`managed-by:opentofu`, `terraform`, `iac`).
- **REQ-012** `[MUST]` (`Unwanted`): IF `proxmox_query_readonly` receives a non-GET verb, a path outside `/api2/json/`, or any path matching the 5-barrier denylist (auth tickets, `/access/ticket`, `/access/password`, `/access/tfa`, `vncproxy`, `spiceproxy`, `termproxy`, `agent/exec`, `shell`, or write verbs) THEN THE SYSTEM SHALL reject the call before issuing an HTTP request.
- **REQ-013** `[MUST]` (`Event-driven`): WHEN `proxmox_run_cis_audit` runs against a PVE or PBS target, THE SYSTEM SHALL evaluate all `30` canonical hardening directives (`PVE-SEC-*`, `PVE-HA-*`, `PVE-STOR-*`, `PBS-BAK-*`), and IF any endpoint returns HTTP `403` THEN THE SYSTEM SHALL record `FAIL_CLOSED` (never `PASS`) for the affected directive.
- **REQ-014** `[MUST]` (`Event-driven`): WHEN `proxmox_check_fleet_cves` runs, THE SYSTEM SHALL match detected PVE, PBS, QEMU, and Ceph versions against a bundled verified offline CVE catalog and, WHERE `PROXMOX_OFFLINE` is `false`, merge paginated NIST NVD v2.0 `cpeName` advisories with timeout `<= 15000ms`.
- **REQ-015** `[MUST]` (`Event-driven`): WHEN `proxmox_diff_config` compares live normalized cluster/VM/firewall/PBS configuration against a baseline file, THE SYSTEM SHALL strip volatile runtime counters, verify `.sha256` and optional detached `Ed25519` `<baseline>.sig` signatures (`PROXMOX_BASELINE_PUBKEY_PATH`), and IF signature or digest verification fails THEN THE SYSTEM SHALL abort with a fail-closed integrity error.
- **REQ-016** `[MUST]` (`Event-driven`): WHEN `proxmox_evaluate_change_blast_radius` or `proxmox_audit_vmware_migration` runs, THE SYSTEM SHALL deterministically classify impact as `LOW`, `MEDIUM`, `HIGH`, or `DESTRUCTIVE` (computing quorum survival, N+1 RAM/CPU failover headroom, Ceph/ZFS rebuild margin, VirtIO/SCSI/EFI/SDN readiness, and PBS backup verification) without mutating any remote resource.

### D. Fail-Closed Safe Mode Mutations, Remediation Bundles & Opt-In Semaphore Connector

- **REQ-017** `[MUST]` (`Unwanted`): IF any of the `5` mutation tools (`proxmox_apply_planned_change`, `proxmox_manage_snapshot`, `proxmox_trigger_backup_or_verify`, `proxmox_live_migrate_workload`, `proxmox_semaphore_run_template`) is invoked while `PROXMOX_ALLOW_WRITES !== "true"`, target `allow_writes !== true`, or required RBAC scope is missing THEN THE SYSTEM SHALL fail closed and return `WRITES_DISABLED` with zero remote HTTP mutations.
- **REQ-018** `[MUST]` (`Event-driven`): WHEN `proxmox_apply_planned_change` executes a `plan_id` issued by `proxmox_plan_remediation`, THE SYSTEM SHALL verify plan signature and TTL (`<= 300s`), enforce `PROXMOX_APPROVAL_MODE` (`auto` | `elicitation-required` | `code-only`), block targets carrying protected tags (`prod`, `protected`, `quorum`) unless explicitly overridden, warn and emit `bpg/proxmox` HCL on IaC-tagged guests, capture a pre-mutation VM snapshot or config backup, execute a post-fix verification check, and perform automatic rollback (or emit a deterministic rollback receipt) IF post-fix verification fails.
- **REQ-019** `[SHOULD]` (`Optional`): WHERE Semaphore integration is configured (`SEMAPHORE_URL`, `SEMAPHORE_API_TOKEN`, `SEMAPHORE_PROJECT_ID`, `SEMAPHORE_ALLOWED_TEMPLATE_IDS`), THE SYSTEM SHALL allow `proxmox_semaphore_list_templates` to list only allowlisted templates and `proxmox_semaphore_run_template` to dispatch only allowlisted template IDs over HTTPS REST, requiring a prior `--check` dry-run `task_id` receipt before live execution; IF a requested template ID is outside `SEMAPHORE_ALLOWED_TEMPLATE_IDS` THEN THE SYSTEM SHALL reject the call fail-closed.
- **REQ-020** `[MUST]` (`Event-driven`): WHEN `proxmox_export_compliance_sarif` or CLI `export-compliance` runs, THE SYSTEM SHALL write a local `0600` **SARIF 2.1.0** report (aligned with `ops-11x` and `qa-11x-hub`: `4` severities `CRITICAL`..`LOW`, `partialFingerprints.primaryLocationLineHash`, zero secrets per `SEC-06`) and optional Ops/HostGrid Federation Bundle v1 with a `.sha256` digest file and zero external push.

## 2. Out of Scope (Anti-YAGNI)

- Direct SSH/Telnet/WinRM connections to Proxmox hosts or guest VMs (deferred to `HostGrid` or optional evaluation in `v1.1`).
- Embedding `ansible-core`, Python runtimes, or SSH private keys inside the MCP package or container.
- External databases, Redis/KeyDB caches, or persistent web dashboards (stateless standalone runtime only).
- Raw 1:1 CRUD wrapping of all 250+ Proxmox REST endpoints (VM OS installers, arbitrary shell/VNC/SPICE consoles, raw cluster creation/destruction).
- Mutating OpenTofu/Terraform `.tfstate` files directly (emit `bpg/proxmox` HCL snippets only).
- Proxmox Datacenter Manager (PDM) write orchestration (read-only PDM discovery may be considered in `v1.2+`).

## 3. Contracts & Behavioral Invariants

- **Runtime & Distribution:** Node.js `>= 20.19.0`, ESM TypeScript `5.9+`, `pnpm`, published as `@sinfallas/mcp-proxmox-rest` with binary `mcp-proxmox-rest` exposing `9` CLI subcommands (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`, `export-compliance`, `completion`, `upgrade`, `uninstall`).
- **Exit Codes:** `0` success, `1` runtime error, `2` invalid config/args, `4` auth/TLS/network failure, `6` security/permission/guardrail block.
- **Authentication Headers:**
  - Proxmox VE: `Authorization: PVEAPIToken=<user>@<realm>!<tokenid>=<secret>`
  - Proxmox Backup Server: `Authorization: PBSAPIToken=<user>@<realm>!<tokenid>:<secret>`
  - Semaphore UI (opt-in): `Authorization: Bearer <token>` over HTTPS only.
- **QA-11X Verification Invariants:** Real SDK `InMemoryTransport` + `Client` contract tests (`QA-CONTRACT-SDK-01`), sanitized live PVE/PBS fixture parity (`QA-MOCK-PARITY-01`), `>= 95%` line/branch coverage, `CC <= 5`, `MSI >= 80%`, `0` `CRITICAL`/`HIGH` SAST/STIG findings, and Rule Zero non-root Docker execution (`--network none`).

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-002 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-003 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-004 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-005 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-006 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-007 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-008 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-009 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-010 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-011 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-012 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-013 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-014 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-015 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-016 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-017 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-018 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-019 | SHOULD | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
| REQ-020 | MUST | PENDING | `TBD` | `TBD` | Pre-implementation baseline |
