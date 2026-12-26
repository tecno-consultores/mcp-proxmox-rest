---
name: mcp-proxmox-rest
version: 2.3.1
description: >-
  Zero-trust Proxmox VE, Proxmox Backup Server (PBS) & experimental RO PDM SRE diagnostics, 30-directive CIS
  hardening audit, offline + opt-in NVD CVE intelligence, Ed25519 drift detection, VMware migration readiness,
  Safe Mode v2 remediation, and opt-in Semaphore REST integration over HTTPS REST (0 SSH, 0 external DB).
---

# Proxmox Fleet SRE & SecOps Skill (`@sinfallas/mcp-proxmox-rest` v2.3.1)

## 1. Golden Operational Workflow (Read-First -> Ground -> Plan -> Safe Mode v2 -> Verify)

1. **Discover & Triage (Read-Only — 23/29 Tools):** Start with `proxmox_list_targets` and `proxmox_run_360_diagnostics` (bounded pagination `limit <= 100`) instead of chaining raw API calls.
2. **Ground Official Proxmox API & Admin Guides:** Call `proxmox_search_docs` (searches PVE/PBS `apidoc.js` schemas with 24h cache, local-node air-gap support, and Admin Guide chapters) and `proxmox_get_doc_topic` (returns exact REST parameter/permission contracts or clean HTML guide excerpts) before drafting raw queries or changes.
3. **Audit Security, CVEs & Drift:** Run `proxmox_run_cis_audit` (`30` PVE+PBS directives, `NOT_APPLICABLE` cross-product scoring, `FAIL_CLOSED` on HTTP `403` or `CIRCUIT_OPEN`), `proxmox_check_fleet_cves` (offline catalog by default; live NVD v2.0 only when `PROXMOX_NVD_ENABLED=true` and `PROXMOX_OFFLINE!=true`), and `proxmox_diff_config` (mandatory `.sha256` sidecar + optional Ed25519 signature).
4. **Evaluate Blast Radius Before Any Change:** Always invoke `proxmox_evaluate_change_blast_radius` (or `proxmox_audit_vmware_migration` for VMware migrations) before touching nodes or workloads.
5. **Plan Before Mutate (Safe Mode v2):** Generate a server-side signed plan (`TTL <= 300s`, single-use `PlanStore`) via `proxmox_plan_remediation`. The tool returns `plan_id` only — never an approval code or HMAC signature. If a guest carries OpenTofu/Terraform tags (`managed-by:opentofu`, `terraform`, `iac`), prefer `proxmox_export_remediation_bundle` (`bpg/proxmox` HCL) over direct live mutation.
6. **Safe Mode v2 Execution (Triple-Lock Opt-In — 6/29 Tools):** Mutations require `PROXMOX_ALLOW_WRITES=true`, target `allow_writes: true`, and mandatory principal scope (`proxmox:mutate` for PVE/PBS tools including `proxmox_provision_guest`, `proxmox:semaphore` for Semaphore dispatch; set `PROXMOX_STDIO_SCOPES` on stdio). For `proxmox_provision_guest`, run default `dry_run: true` first to obtain a server-side `plan_id` and validate capacity/storage/bridge/template; for Docker LXC (`require_docker_features: true`), either clone a golden LXC template (`template_vmid` with `template=1` and `nesting=1,keyctl=1` already configured to start directly without `manual_next_step`) or create from `ostemplate` expecting a stopped container + `manual_next_step`. Pass `plan_id` to `proxmox_apply_planned_change` (which automatically hydrates signed `endpoint`/`method`/`body` from `PlanStore`, proactively checks `GET .../feature?feature=snapshot` before `POST .../snapshot`, and degrades `PUT .../config|firewall/options`, `POST .../firewall/rules`, and `PUT .../firewall/rules/{pos}` without `moveto` to deterministic `cfg_*` backups with exact-match `DELETE`/`PUT` rollback on snapshot-unsupported `dir`/`raw` storage) or `proxmox_provision_guest(dry_run: false)`:
   - `PROXMOX_APPROVAL_MODE=code-only` (default): ask the human operator for the 128-bit Base32 code emitted exclusively to server `stderr`.
   - `PROXMOX_APPROVAL_MODE=elicitation-required`: relies on real MCP SDK `elicitInput` human confirmation (fails closed with `APPROVAL_UNAVAILABLE` if unsupported by client).
   - `PROXMOX_APPROVAL_MODE=auto`: permitted strictly on stdio; rejected on HTTP.
   - Protected tags (`prod`, `protected`, `quorum`, `pinned`) block by default. Pre-mutation snapshots are preserved and reported (`preSnapshotId`); UPID timeouts return `applied: 'unknown'` without destructive auto-rollback.
7. **OS-Level Remediation via Semaphore REST (Opt-In):** For host/guest OS gaps outside PVE REST scope, list allowlisted templates (`proxmox_semaphore_list_templates`) and ALWAYS run `mode="check"` before `mode="apply"` with the single-use 15m TTL `dry_run_task_id` (requires `proxmox:semaphore` scope).
8. **Compliance Export:** Export server-computed local `0600` SARIF 2.1.0 + Ops/HostGrid Federation Bundle v1 confined to `PROXMOX_EXPORT_DIR` via `proxmox_export_compliance_sarif` or `mcp-proxmox-rest export-compliance --output-dir <dir>`.

## 2. Hard Invariants

- Never request or echo cleartext tokens (`PVEAPIToken`, `PBSAPIToken`, `PDMAPIToken`, `Bearer`, JWTs).
- Never bypass `0600` inventory permissions, mandatory `.sha256` sidecars, or TLS SHA-256 TOFU pinning.
- Never run SSH directly from the MCP; use `HostGrid` for Linux OS CVE/patching and `ansible-semaphore-compose` (Semaphore Vault) for Ansible execution.
