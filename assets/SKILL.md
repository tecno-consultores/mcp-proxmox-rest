---
name: mcp-proxmox-rest
description: >-
  Zero-trust Proxmox VE and Proxmox Backup Server (PBS) SRE diagnostics, 30-directive CIS hardening audit,
  NVD CVE intelligence, Ed25519 drift detection, VMware migration readiness, Safe Mode remediation, and opt-in
  Semaphore REST integration over HTTPS REST (0 SSH, 0 external DB).
---

# Proxmox Fleet SRE & SecOps Skill (`@sinfallas/mcp-proxmox-rest`)

## 1. Golden Operational Workflow (Read-First -> Ground -> Plan -> Safe Mode -> Verify)

1. **Discover & Triage (Read-Only — 23/28 Tools):** Start with `proxmox_list_targets` and `proxmox_run_360_diagnostics` (bounded pagination `limit <= 100`) instead of chaining raw API calls.
2. **Ground Official Proxmox API & Admin Guides:** Call `proxmox_search_docs` (searches PVE/PBS `apidoc.js` schemas with 24h cache, local-node air-gap support, and Admin Guide chapters) and `proxmox_get_doc_topic` (returns exact REST parameter/permission contracts or clean HTML guide excerpts) before drafting raw queries or changes.
3. **Audit Security, CVEs & Drift:** Run `proxmox_run_cis_audit` (`30` PVE+PBS directives, `FAIL_CLOSED` on HTTP `403`), `proxmox_check_fleet_cves` (`PROXMOX_OFFLINE` aware), and `proxmox_diff_config` (`.sha256` + Ed25519).
4. **Evaluate Blast Radius Before Any Change:** Always invoke `proxmox_evaluate_change_blast_radius` (or `proxmox_audit_vmware_migration` for VMware migrations) before touching nodes or workloads.
5. **Plan Before Mutate:** Generate a signed plan (`TTL <= 300s`) via `proxmox_plan_remediation`. If a guest carries OpenTofu/Terraform tags (`managed-by:opentofu`, `terraform`, `iac`), prefer `proxmox_export_remediation_bundle` (`bpg/proxmox` HCL) over direct live mutation.
6. **Safe Mode Execution (Triple-Lock Opt-In — 5/28 Tools):** Mutations require `PROXMOX_ALLOW_WRITES=true`, target `allow_writes: true`, and `proxmox:mutate` scope. Protected tags (`prod`, `protected`, `quorum`, `pinned`) block by default. Every apply captures a pre-mutation snapshot and auto-rolls back if post-fix verification fails.
7. **OS-Level Remediation via Semaphore REST (Opt-In):** For host/guest OS gaps outside PVE REST scope, list allowlisted templates (`proxmox_semaphore_list_templates`) and ALWAYS run `mode="check"` before `mode="apply"` with the returned `dry_run_task_id`.
8. **Compliance Export:** Export local `0600` SARIF 2.1.0 + Ops/HostGrid Federation Bundle v1 with `proxmox_export_compliance_sarif` or `mcp-proxmox-rest export-compliance --output-dir <dir>`.

## 2. Hard Invariants

- Never request or echo cleartext tokens (`PVEAPIToken`, `PBSAPIToken`, `Bearer`).
- Never bypass `0600` inventory permissions or TLS SHA-256 TOFU pinning.
- Never run SSH directly from the MCP; use `HostGrid` for Linux OS CVE/patching and `ansible-semaphore-compose` (Semaphore Vault) for Ansible execution.
