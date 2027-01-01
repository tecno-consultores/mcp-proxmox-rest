<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 0010. On-Demand Guest Blueprints, Provisioning Manifests & Pre-Delete Tombstones (`v3.1.0`)

- **Date:** 2027-01-01
- **Status:** Accepted (Controlled Extension to [ADR-0009](0009-curated-guest-provisioning-over-rest-api.md) in `v3.1.0`)

## Context

In [ADR-0009](0009-curated-guest-provisioning-over-rest-api.md), `@sinfallas/mcp-proxmox-rest` replaced third-party `bpg/proxmox` OpenTofu and Ansible provisioning for Proxmox VE with direct curated HTTPS REST API provisioning (`proxmox_provision_guest`). However, once a VM or LXC container is created — or before an operator manually decommissions an existing brownfield guest — all provisioning parameters, Proxmox-side dependencies (guest firewall rules/aliases/IPSets, HA resources, ZFS replication, backup jobs, pools, ACLs), and backup recovery pointers remain ephemeral in chat responses or scattered across multiple PVE/PBS endpoints.

Operators and multi-agent workflows need a zero-Ansible, cryptographically verifiable, on-demand JSON manifest (`0600` + `.sha256`) that serves four tightly coupled purposes without weakening ADR-0009's zero-destructive-delete boundary:
1. **Provisioning Log & Multi-Agent Handoff:** Persist normalized `proxmox_provision_guest` inputs + execution receipts so another agent can replicate identical infrastructure without re-explaining parameters from scratch.
2. **Pre-Delete Tombstone & Rehydration Analysis:** Capture the full PVE/PBS dependency graph and multi-source backup readiness (PBS **and** native PVE `vzdump`, without making PBS mandatory) *before* manual deletion, so an agent can reconstruct the workload accurately if needed.
3. **Brownfield Documentation & Lab Portability:** Reverse-map existing VMs, LXCs, and templates (`template=1`) into partial blueprints with explicit `required_inputs_for_replay[]`, `extended_config`, `recreation_gaps[]`, and optional RFC 5737/3849 network sanitization (`sanitize_network: true`).
4. **Guest-Level Drift Detection:** Reuse saved manifests directly as `.sha256`/Ed25519-verified baselines in `proxmox_diff_config`.

## Decision

1. **Add Exactly One Read-Only/Export Tool (`MAX_MCP_TOOLS: 29 -> 30`) & Keep `DELETE` Forbidden:** Register `proxmox_export_guest_blueprint` (`24` non-mutation RO/plan/export/docs tools + `6` opt-in mutations) in profiles `['full', 'sre-ro', 'secops-audit', 'vmware-migration']`. Preserve ADR-0009's strict ban on raw/curated guest `DELETE` endpoints; instead, `purpose: "pre_delete"` emits a structured `decommission_gate` contract ready for any future decommission ADR.
2. **Dual RBAC Gate (`proxmox:read` + Write-File Guard):** `proxmox_export_guest_blueprint` requires `proxmox:read` for in-memory JSON responses (accessible to `viewer`, `secops`, `operator`, and `admin`), and enforces `proxmox:audit || proxmox:mutate` fail-closed whenever `write_file: true` is requested (blocking local filesystem writes by HTTP `viewer` principals without locking out `operator` principals).
3. **Dedicated Confined `PROXMOX_MANIFEST_DIR` & `O_EXCL` Immutability:** Introduce `PROXMOX_MANIFEST_DIR` (falling back to `${PROXMOX_EXPORT_DIR}/manifests`, default `$XDG_STATE_HOME/mcp-proxmox-rest/exports/manifests`). All manifest writes use `0700` dirs, `0600` atomic `O_CREAT | O_EXCL | O_NOFOLLOW` canonical JSON + `.sha256` sidecars, UTC-timestamped immutable default filenames, optional sanitized `filename` (never overwriting silently), and strict `SEC-06` redaction.
4. **Agnostic Multi-Source Backup Readiness (No Mandatory PBS):** Evaluate both PBS snapshots (when `kind: 'pbs'` targets exist in inventory) and native PVE `vzdump` storages (`content=backup`, capped at `8` storages/node), separating `config_rehydratable` from `data_backup_status` (`pbs_verified | pbs_unverified | pve_vzdump | none`). `rehydration_ready: true` accepts `pbs_verified <= rpo_hours`, `pve_vzdump <= rpo_hours`, or `allow_stateless: true`, while blocking on `protection=1`, protected tags (`prod`/`protected`/`quorum`/`pinned`), or `template=1` (`TEMPLATE_GUEST`). `pbs_unverified` emits a warning and never satisfies `rehydration_ready` alone.
5. **Provisioning Resilience & `proxmox_diff_config` Guest Drift Integration:** Extend `proxmox_provision_guest` with opt-in `export_manifest` (for both `dry_run: true` and `dry_run: false`), preflight-validating local file paths *before* PVE mutations and degrading post-create local I/O errors into `applied: true, created: true` + inline manifest + warning. Extend `proxmox_diff_config` with optional `guest` and `baseline_source` (`baseline | manifest`) comparing strictly `drift_baseline` and rejecting `sanitized_network: true` manifests fail-closed.

## Consequences

- **Positive:** Closes the declarative documentation, multi-agent replication, pre-delete analysis, and guest-level drift loop over 100% native Proxmox REST APIs (0 SSH, 0 Ansible, 0 external DB, 0 destructive `DELETE` risk), while supporting PVE clusters with or without PBS.
- **Trade-off:** Increases `MAX_MCP_TOOLS` from `29` to `30` and adds `PROXMOX_MANIFEST_DIR`; brownfield captures still require callers to supply `ostemplate` or `template_vmid` explicitly when replaying because Proxmox VE `/config` does not persist original creation templates.
