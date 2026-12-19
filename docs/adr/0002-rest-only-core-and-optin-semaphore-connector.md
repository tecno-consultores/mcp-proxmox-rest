<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 0002. Native HTTPS REST Core (Zero SSH), Compact SRE Toolset, and Opt-In Semaphore Connector

- **Date:** 2026-12-19
- **Status:** Accepted

## Context
Existing Proxmox MCP servers expose 140–286 raw 1:1 REST CRUD endpoints, causing severe LLM context inflation, weak multi-layer diagnosis, and uncontrolled AI-driven ClickOps against production hypervisors. At the same time, brownfield Proxmox fleets (especially rapid VMware-to-Proxmox migrations) require exploratory fleet diagnostics and closed-loop safe remediation beyond static OpenTofu/Ansible provisioning.

Within the Tecno Consultores ecosystem:
- `ops-11x` already enforces `OPS-ZERO-CLEARTEXT-SECRETS-01` (SSH keys live exclusively in Semaphore Vault) and maintains a frozen `8/8` read-only delivery gate.
- `HostGrid` already provides offline CVE auditing, drift detection, and governed OS patching for Linux hosts and VMs via a zero-dependency pull agent.
- `ansible-semaphore-compose` already operates as the operator's Ansible execution control plane.
- `@sinfallas/mcp-mikrotik-rest` proved the zero-friction adoption model: standalone HTTPS REST, zero SSH, zero external DB, `npx -y`, compact intention-oriented tools, fail-closed Safe Mode, and SARIF 2.1.0 compliance export.

## Decision
1. **100% Native HTTPS REST Core (PVE `:8006` + PBS `:8007`) — Zero SSH & Zero External DB in v1:** Deliver immediate `npx -y` zero-dependency onboarding with scoped API tokens, TLS 1.2+ with optional SHA-256 TOFU pinning, SSRF/DNS allowlisting, and air-gap offline mode.
2. **Compact 26-Tool SRE Surface (21 Read-Only/Plan/Export + 5 Opt-In Fail-Closed Mutations):** Replace hundreds of raw CRUD wrappers with correlated multi-cluster diagnostic, CIS/hardening, CVE, Ed25519 drift, blast-radius, and VMware migration tools, grouped into 5 scoped toolset profiles (`full`, `sre-ro`, `secops-audit`, `pbs-backup`, `vmware-migration`).
3. **Fail-Closed Triple-Lock Safe Mode for API Mutations:** Lock all 5 mutation tools by default (`PROXMOX_ALLOW_WRITES=false`); require global opt-in + per-target `allow_writes: true` + `proxmox:mutate` scope + signed `plan_id` + protected-tag check (`prod`/`protected`/`quorum`) + IaC/OpenTofu drift warning + mandatory pre-mutation snapshot/backup + post-fix verification + rollback receipt.
4. **Opt-In Semaphore REST API Connector (Zero Embedded Ansible):** For OS-level host/guest gaps outside Proxmox API scope (ZFS ARC cap, `chrony`, `sshd`, fleet `qemu-guest-agent`), never bundle `ansible-core` or SSH keys inside the MCP. Instead:
   - Always support zero-dependency export of dynamic Ansible inventories, curated playbooks, and OpenTofu (`bpg/proxmox`) snippets (`proxmox_export_remediation_bundle`).
   - Optionally connect via HTTPS REST (`SEMAPHORE_URL` + `SEMAPHORE_API_TOKEN`) to list and dispatch allowlisted curated templates on `ansible-semaphore-compose`, enforcing `--check` dry-run before live apply.
5. **Defer Deep Host OS Probes to `HostGrid` (or v1.1 Opt-In Allowlisted Probe):** Avoid duplicating `HostGrid` OS auditing in v1; if standalone open-source users without `HostGrid` or Semaphore demonstrate demand for `journalctl`/LVM thin-pool metadata diagnostics, evaluate a strictly read-only allowlisted SSH probe behind an explicit opt-in flag in `v1.1+`.

## Consequences
- **Positive:** Preserves `OPS-ZERO-CLEARTEXT-SECRETS-01`, avoids overlapping `HostGrid` and `ops-11x`, keeps runtime lightweight (`npx -y` without Python/Ansible dependencies), and keeps all transports 100% HTTPS REST.
- **Trade-off:** Standalone open-source operators without `HostGrid` or Semaphore cannot inspect raw host `journald`/`dmesg` or LVM thin-pool metadata directly in v1 (documented transparently in `Out of Scope` and planned for evaluation in `v1.1`).
