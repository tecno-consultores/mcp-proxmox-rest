---
name: mcp-proxmox-rest
version: 3.2.0
description: >-
  Zero-trust Proxmox VE, Proxmox Backup Server (PBS) & PDM 1.0 GA read-only SRE diagnostics, 30-directive CIS
  hardening audit, offline + opt-in NVD v2.0 CVE intelligence, Ed25519 drift detection, guest blueprints & pre-delete
  tombstones, VMware migration readiness, Safe Mode v2 remediation, and opt-in Semaphore REST over HTTPS (0 SSH, 0 DB).
---

# Proxmox Fleet SRE & SecOps Skill (`@sinfallas/mcp-proxmox-rest` v3.2.0)

## 1. Golden Operational Workflow (Read-First -> Ground -> Plan -> Safe Mode v2 -> Verify)

1. **Discover & Triage (Read-Only — 23/30 Default Tools; 24 Non-Mutation incl. `proxmox_plan_remediation` & `proxmox_export_guest_blueprint`):** Start with `proxmox_list_targets` and `proxmox_run_360_diagnostics` (bounded pagination `limit <= 100`) instead of chaining raw API calls. Use `proxmox_export_guest_blueprint` to capture existing guests (`purpose: "replica" | "pre_delete" | "audit"`) into reproducible `0600` + `.sha256` manifests confined to `PROXMOX_MANIFEST_DIR` (or pass `export_manifest: true` to `proxmox_provision_guest`).
2. **Ground Official Proxmox API & Admin Guides:** Call `proxmox_search_docs` (searches PVE/PBS `apidoc.js` schemas with 24h cache, local-node air-gap support, and Admin Guide chapters) and `proxmox_get_doc_topic` (returns exact REST parameter/permission contracts or clean HTML guide excerpts) before drafting raw queries or changes.
3. **Audit Security, CVEs & Drift:** Run `proxmox_run_cis_audit` (`30` PVE+PBS directives, multi-node audit, `NOT_APPLICABLE` cross-product & PDM scoring, `FAIL_CLOSED` on HTTP `403` or `CIRCUIT_OPEN`), `proxmox_check_fleet_cves` (full Debian `dpkg` comparator + offline catalog by default; live NVD v2.0 with optional `PROXMOX_NVD_API_KEY` only when `PROXMOX_NVD_ENABLED=true` and `PROXMOX_OFFLINE!=true`), and `proxmox_diff_config` (mandatory `PROXMOX_BASELINE_DIR` / `PROXMOX_MANIFEST_DIR` confinement + `.sha256` sidecar + optional Ed25519 signature + guest-level `drift_baseline` support).
4. **Evaluate Blast Radius Before Any Change:** Always invoke `proxmox_evaluate_change_blast_radius` (live cluster telemetry when `target_id` is passed) or `proxmox_audit_vmware_migration` before touching nodes or workloads.
5. **Plan Before Mutate (Safe Mode v2 — `PlanStore` v3):** Generate a server-side domain- and principal-bound signed plan (`TTL <= 300s`, single-use `PlanStore`, 3-attempt lockout) via `proxmox_plan_remediation` (requires `proxmox:mutate` scope). The tool returns `plan_id` only — never an approval code or HMAC signature. If a guest carries OpenTofu/Terraform tags (`managed-by:opentofu`, `terraform`, `iac`), prefer `proxmox_export_remediation_bundle` (`bpg/proxmox` HCL) over direct live mutation.
6. **Safe Mode v2 Execution (Triple-Lock Opt-In — 6/30 Tools):** Mutations require `PROXMOX_ALLOW_WRITES=true`, target `allow_writes: true`, and mandatory principal scope (`proxmox:mutate` for PVE/PBS tools including `proxmox_provision_guest`, `proxmox:semaphore` for Semaphore dispatch; set `PROXMOX_STDIO_SCOPES` on stdio). For `proxmox_provision_guest`, run default `dry_run: true` first to obtain a server-side `plan_id` and validate capacity/storage content/grow-only disk/bridge/template; for Docker LXC (`require_docker_features: true`), either clone a golden LXC template (`template_vmid` with `template=1` and `nesting=1,keyctl=1`) or create from `ostemplate` expecting a stopped container + `manual_next_step`. Pass `plan_id` to `proxmox_apply_planned_change` (hydrating signed `endpoint`/`method`/`body`, supporting 3-level cluster/node/guest firewall config-only rollback with refreshed post-mutation digest & concurrent-edit abort, proactive `/feature?feature=snapshot` + reactive fallback on `dir`/`raw` storage) or `proxmox_provision_guest(dry_run: false)`:
   - `PROXMOX_APPROVAL_MODE=code-only` (default; **only mode permitted on Stateless Streamable HTTP**): ask the human operator for the 26-char 128-bit Base32 code emitted exclusively to server `stderr` (invalidated after 3 failed attempts).
   - `PROXMOX_APPROVAL_MODE=elicitation-required` (**stdio-only**; rejected on HTTP with `EXIT_CONFIG`): relies on real MCP SDK `elicitInput` human confirmation (fails closed with `APPROVAL_UNAVAILABLE` if unsupported by client).
   - `PROXMOX_APPROVAL_MODE=auto` (**stdio-only**; rejected on HTTP with `EXIT_CONFIG`).
   - Protected tags (`prod`, `protected`, `quorum`, `pinned`) block by default. Pre-mutation snapshots are preserved and reported (`preSnapshotId`); UPID timeouts return `applied: 'unknown'` without destructive auto-rollback.
7. **OS-Level Remediation via Semaphore REST (Opt-In):** For host/guest OS gaps outside PVE REST scope, list allowlisted templates (`proxmox_semaphore_list_templates`) and ALWAYS run `mode="check"` before `mode="apply"` with an explicit `target_id` (`allow_writes: true`) and single-use 15m TTL `dry_run_task_id` (requires `proxmox:semaphore` scope).
8. **Compliance Export:** Export server-computed local `0600` SARIF 2.1.0 + Ops/HostGrid Federation Bundle v1 confined to `PROXMOX_EXPORT_DIR` (default `$XDG_STATE_HOME/mcp-proxmox-rest/exports`) via `proxmox_export_compliance_sarif` or `mcp-proxmox-rest export-compliance --output-dir <dir>`.

## 2. Hard Invariants

- Never request or echo cleartext tokens (`PVEAPIToken`, `PBSAPIToken`, `PDMAPIToken`, `Bearer`, JWTs).
- Never bypass `0600` inventory permissions, mandatory `.sha256` sidecars, or TLS SHA-256 TOFU pinning.
- Never run SSH directly from the MCP; use `HostGrid` for Linux OS CVE/patching and `ansible-semaphore-compose` (Semaphore Vault) for Ansible execution.
