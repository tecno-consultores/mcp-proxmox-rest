<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: Curated Safe Mode v2 LXC & QEMU Guest Provisioning (`v2.2.0`)

- **Spec-ID:** SPEC-V220-CURATED-GUEST-PROVISIONING
- **Status:** APPROVED
- **Lifecycle:** IMPLEMENTED (`v2.2.0`)
- **Origin:** FORWARD
- **Scope:** `src/mcp/toolCatalog.ts`, `src/mcp/toolSchemas.ts`, `src/mcp/provisionHandler.ts`, `src/proxmox/provisionValidator.ts`, `src/proxmox/guestProvisioner.ts`, `src/server.ts`, `src/runtime/bootstrap.ts`, `docs/adr/0009-curated-guest-provisioning-over-rest-api.md`, `tests/guestProvisioning.unit.ts`
- **Updated:** 2026-12-24
- **Approved-From:** Operator Wave 3 directive (`2026-12-24`, `SPEC-V220-CURATED-GUEST-PROVISIONING`)

## 1. Requirements (EARS)

- **REQ-083** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL add a single curated provisioning tool `proxmox_provision_guest` updating `MAX_MCP_TOOLS` from `28` to `29` (`23` read-only/plan/export/docs + `6` opt-in mutations), exposed exclusively in profile `full`, requiring scope `proxmox:mutate`, strict Zod `.strict()` input schema, default `dry_run: true`, and full Safe Mode v2 triple-lock enforcement (`PROXMOX_ALLOW_WRITES=true`, target `allow_writes: true`, principal `proxmox:mutate` scope, and server-side `PlanStore` HMAC-SHA256 approval via `code-only` or MCP `elicitInput`, rejecting `auto` on HTTP); IF target kind is `pbs` or `pdm` THEN THE SYSTEM SHALL fail closed with `PERMISSION_DENIED`.
- **REQ-084** `[MUST]` (`Event-Driven`): WHEN `proxmox_provision_guest` is invoked in `dry_run: true` or live apply, THE SYSTEM SHALL inspect target node RAM/CPU headroom, active storage availability, bridge/VLAN existence, and resolve the next available `vmid` via `GET /api2/json/cluster/nextid` when `vmid` is omitted (validating `100 <= vmid <= 999999999` and non-collision when explicitly provided); IF `ostemplate` (LXC) or source Cloud-Init template (VM) is missing THEN THE SYSTEM SHALL fail closed with a diagnostic reporting available official templates from `GET /api2/json/nodes/{node}/aplinfo` unless `download_template_if_missing: true` is signed in the plan.
- **REQ-085** `[MUST]` (`Event-Driven`): WHEN `proxmox_provision_guest` provisions `kind: "lxc"`, THE SYSTEM SHALL execute `POST /api2/json/nodes/{node}/lxc` strictly with `PVEAPIToken`, `unprivileged: 1` by default (rejecting `unprivileged: 0` unless `approve_privileged_lxc: true`), validated OpenSSH `ssh-public-keys` (`ssh-ed25519`, `ecdsa-sha2-*`, `ssh-rsa >= 2048`; rejecting private keys, control chars, or shell metacharacters), `ostemplate`, `rootfs`, `cores`, `memory`, `net0`, `hostname`, and tags (`client:<slug>`, `env:<env>`); IF `require_docker_features: true` THEN THE SYSTEM SHALL never send `features`, SHALL force `start: 0`, and SHALL return a structured `manual_next_step` (`Nesting + keyctl` UI steps and `pct set` CLI); IF `require_docker_features: false` and `start: true` THEN THE SYSTEM SHALL start the container and wait for UPID completion via `pollUpidTask`.
- **REQ-086** `[MUST]` (`Event-Driven`): WHEN `proxmox_provision_guest` provisions `kind: "qemu"`, THE SYSTEM SHALL clone from an official Ubuntu 26.04 Cloud-Init template (`POST /api2/json/nodes/{node}/qemu/{template_vmid}/clone`) or configure an existing Cloud-Init VM, apply `PUT /api2/json/nodes/{node}/qemu/{vmid}/config` with `ciuser`, strictly URL-encoded `sshkeys`, `ipconfig0`, `cores`, `memory`, `tags`, optional grow-only `PUT /api2/json/nodes/{node}/qemu/{vmid}/resize` (rejecting disk shrink fail-closed), and optional `POST /api2/json/nodes/{node}/qemu/{vmid}/status/start`, polling every UPID with `pollUpidTask`.
- **REQ-087** `[MUST]` (`Unwanted`): AFTER guest creation completes, THE SYSTEM SHALL verify guest existence and state via `GET /api2/json/nodes/{node}/{kind}/{vmid}/status/current` and redacted `config` and cross-check `/api2/json/cluster/backup` to report `pbs_backup_coverage`; IF any UPID hits `UPID_TIMEOUT` THEN THE SYSTEM SHALL return `applied: "unknown"` with `timeout_upid` and `node` and SHALL never auto-delete or destructively roll back the guest.
- **REQ-088** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL record ADR-0009 amending ADR-0002, reject cleartext `password`/`cipassword` inputs fail-closed (`SEC-06`), maintain zero new runtime dependencies and clean acyclic boundaries (`.agents/boundaries.json`), update `architecture/mcp-proxmox-rest.calm.json`, achieve QA-11X Enterprise certification (`lint`, `unit >= 95%`, `e2e`, Stryker `MSI >= 80%`, `certify_11x_gate`), and add offline provisioning scenarios to `mcp-proxmox-lab`.

## 2. Out of Scope (Anti-YAGNI)

- Exposing raw CRUD endpoints (`delete_vm`, `destroy_lxc`, disk wiping, or `root@pam` ticket auth).
- Building or maintaining custom Proxmox Golden Templates.
- Executing SSH into provisioned guests inside `mcp-proxmox-rest` (`PVE-ZERO-SSH-01`).
- Automated `git push`, `npm publish`, or Docker Hub publishing (`QA-GIT-GATE-01`).

## 3. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-083 | MUST | PASS | `src/mcp/toolCatalog.ts:L14`, `src/mcp/toolSchemas.ts:L361`, `src/mcp/provisionHandler.ts:L367`, `src/server.ts:L113` | `tests/guestProvisioning.unit.ts:L313`, `tests/serverContract.test.ts:L49` | 29 tools (23 RO + 6 mutations), `full` profile only, `proxmox:mutate`, Safe Mode v2 + `PlanStore`, PBS/PDM fail-closed |
| REQ-084 | MUST | PASS | `src/proxmox/guestProvisioner.ts:L305` | `tests/guestProvisioning.unit.ts:L508` | Node RAM/CPU, storage, bridge/VLAN, `cluster/nextid`/collision & `aplinfo` template checks |
| REQ-085 | MUST | PASS | `src/proxmox/provisionValidator.ts:L530`, `src/proxmox/guestProvisioner.ts:L469` | `tests/guestProvisioning.unit.ts:L399`, `tests/guestProvisioning.unit.ts:L622` | LXC over `PVEAPIToken`, OpenSSH key & RSA>=2048 validation, Docker LXC `start: 0` + `manual_next_step` (zero `features`) |
| REQ-086 | MUST | PASS | `src/proxmox/provisionValidator.ts:L555`, `src/proxmox/guestProvisioner.ts:L487` | `tests/guestProvisioning.unit.ts:L779` | QEMU Cloud-Init clone/config, strictly URL-encoded `sshkeys`, grow-only resize & start |
| REQ-087 | MUST | PASS | `src/proxmox/guestProvisioner.ts:L367`, `src/proxmox/guestProvisioner.ts:L568` | `tests/guestProvisioning.unit.ts:L779` | Post-provision status/config verify, `/cluster/backup` PBS coverage & non-destructive `UPID_TIMEOUT` (`applied: "unknown"`) |
| REQ-088 | MUST | PASS | `docs/adr/0009-curated-guest-provisioning-over-rest-api.md:L1`, `src/proxmox/provisionValidator.ts:L90` | `tests/guestProvisioning.unit.ts:L399` | ADR-0009, cleartext password block (`SEC-06`), CALM `12/11/3`, `80.66%` MSI, Compose E2E & `mcp-proxmox-lab` 7/7 |
