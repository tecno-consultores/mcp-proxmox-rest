<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Architectural Blueprint — `@sinfallas/mcp-proxmox-rest` (`v1.0.0` Design)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](mcp-proxmox-rest-architecture.es.md)

**Status:** `SPEC_DRAFT_FOR_REVIEW` (See [ADR-0001](../adr/0001-record-architecture-decisions.md), [ADR-0002](../adr/0002-rest-only-core-and-optin-semaphore-connector.md), and [v100-mcp-proxmox-rest-core.spec.md](../specs/features/v100-mcp-proxmox-rest-core.spec.md))  
**Package & Distribution:** `@sinfallas/mcp-proxmox-rest` (`npx -y @sinfallas/mcp-proxmox-rest`, MIT Open Source)  
**Target Runtime:** TypeScript 5.9+ · Node.js `>= 20.19.0` · `pnpm` · Zero external DB · Zero SSH in v1  
**Architectural Sibling:** [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest)  

---

## 1. Purpose & Ecosystem Positioning

`@sinfallas/mcp-proxmox-rest` is a standalone, zero-trust Model Context Protocol (MCP) server and CLI lifecycle manager for **Proxmox VE 8.x/9.x** and **Proxmox Backup Server (PBS) 3.x/4.x** fleets over their native HTTPS REST APIs (`/api2/json`).

Unlike raw 200+ tool CRUD wrappers, it provides **26 intention-oriented SRE tools** (21 read-only/plan/export by default + 5 opt-in fail-closed mutation tools) focused on **multi-cluster diagnostics, CIS/hardening auditing, NVD CVE intelligence, Ed25519-signed drift detection, VMware-to-Proxmox migration readiness, Safe Mode remediation, and opt-in Semaphore REST integration**.

### Tecno Consultores Ecosystem Matrix (Zero Overlap)

| Domain | Standalone Zero-Trust MCP | Control Plane / Heavy Executor |
| :--- | :--- | :--- |
| **Code & SDLC** | `@sinfallas/mcp-qa-11x` (`qa-11x`) | `qa-11x-hub` |
| **IaC & Delivery Gates** | `@sinfallas/mcp-ops-11x` (`ops-11x`, frozen `8/8` RO) | `opentofu-all-in-one` + `ansible-semaphore-compose` |
| **Network Fleet (MikroTik)** | `@sinfallas/mcp-mikrotik-rest` (`29` tools, 0 SSH) | `RoSGrid` |
| **Linux OS Fleet** | *(SARIF 2.1.0 federation)* | `HostGrid` (Go static pull agent, offline CVEs, patching) |
| **Virtualization Fleet (Proxmox)** | **`@sinfallas/mcp-proxmox-rest` (`26` tools, 0 SSH)** | **`ansible-semaphore-compose` (REST API) + `HostGrid`** |

---

## 2. Six Constitutional Laws

| Law | Non-Negotiable Invariant |
| :--- | :--- |
| **`PVE-ZERO-SSH-01`** | v1 communicates strictly over HTTPS REST APIs (PVE `:8006`, PBS `:8007`, opt-in Semaphore REST API). Zero SSH clients, zero embedded `ansible-core`, zero external databases. |
| **`PVE-READONLY-DEFAULT-01`** | Server boots read-only (`PROXMOX_ALLOW_WRITES=false`). All 5 mutation tools remain inaccessible unless global write opt-in, per-target `allow_writes: true`, and `proxmox:mutate` (or `proxmox:semaphore`) RBAC scope all match. |
| **`PVE-SAFEMODE-MUTATE-01`** | Every live mutation requires a signed `plan_id`, blast-radius evaluation, protected-tag clearance (`prod`/`protected`/`quorum`), pre-mutation snapshot or config capture, post-fix verification probe, and rollback receipt. |
| **`PVE-ZERO-CLEARTEXT-SECRETS-01`** | Fleet inventory (`chmod 0600`) stores only environment variable names (`token_secret_env`), never cleartext secrets. SSH execution keys stay exclusively in Semaphore Vault (`OPS-ZERO-CLEARTEXT-SECRETS-01`). All outputs pass through recursive redaction (`>= 28` rules). |
| **`PVE-IAC-DRIFT-AWARE-01`** | Workloads carrying OpenTofu/Terraform metadata tags (`managed-by:opentofu`, `terraform`, `iac`) trigger explicit drift warnings and emit `bpg/proxmox` HCL snippets before any direct API mutation is allowed. |
| **`PVE-TOKEN-ECONOMY-01`** | Compact tool surface (`<= 26` tools), 5 scoped toolset profiles (`PROXMOX_TOOLSET_PROFILE`), strict pagination (`limit <= 100`), dual `content` + `structuredContent` validated by Zod `outputSchema`, and zero raw 1:1 REST bloat. |

---

## 3. Trust-Boundary Architecture

See the machine-validated FINOS CALM model in [architecture/mcp-proxmox-rest.calm.json](../../architecture/mcp-proxmox-rest.calm.json).

```mermaid
flowchart LR
    Client["AI Agent / MCP Client (stdio or Streamable HTTP)"]
    subgraph Runtime["@sinfallas/mcp-proxmox-rest (Stateless Node >=20.19, 0 DB, 0 SSH)"]
        Auth["RBAC / Scoped Tokens / JWT (ES256/RS256)"]
        Profiles["Toolset Profiles (5) + Zod Output Validator"]
        Guard["5-Barrier RO Guard + Safe Mode + IaC Drift Check"]
        Net["SSRF/CIDR Guard + TLS 1.2+ TOFU Pinning + Circuit Breaker"]
        Redact["Recursive Redactor (>=28 rules) + SARIF 2.1.0 Exporter"]
    end
    Files["Local 0600 Files (Inventory YAML, Ed25519 Baselines, SARIF/Playbooks)"]
    PVE["Proxmox VE Fleet (HTTPS :8006 /api2/json)"]
    PBS["Proxmox Backup Server (HTTPS :8007 /api2/json)"]
    Sem["Opt-In Semaphore REST API (SSH Vault Custodian)"]
    NVD["Opt-In NIST NVD v2.0 (Disabled in PROXMOX_OFFLINE=true)"]

    Client -->|"JSON-RPC"| Auth --> Profiles --> Guard --> Net
    Guard --> Redact --> Files
    Net -->|"PVEAPIToken"| PVE
    Net -->|"PBSAPIToken"| PBS
    Net -.->|"Opt-In HTTPS REST (--check first)"| Sem
    Net -.->|"Opt-In Read-Only"| NVD
```

---

## 4. Compact v1 Tool Catalog (`26` Tools: `21` RO/Plan/Export + `5` Opt-In Mutations)

### 4.1 Read-Only, Diagnostics, Compliance & Planning (`21` Tools)

| # | Tool Name | Domain | Mode / Annotation | Primary Purpose |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `proxmox_list_targets` | Fleet | `RO_LOCAL` | List PVE clusters/nodes & PBS instances from `0600` inventory with circuit-breaker state. |
| 2 | `proxmox_get_cluster_health` | Diagnostics | `RO_LOCAL` | Correlated Corosync quorum, node pressure, failed UPIDs, and TLS cert expiry (`<=30d`/`<=7d`). |
| 3 | `proxmox_inspect_storage_and_ceph` | Diagnostics | `RO_LOCAL` | ZFS pools, Ceph `HEALTH_*`/OSDs/PGs/nearfull, LVM/NFS utilization, SMART wearout, orphan disks. |
| 4 | `proxmox_inspect_workloads` | Diagnostics | `RO_LOCAL` | Paginated QEMU/LXC inventory (status, tags, HA, guest-agent, ballooning, privileged LXC, IaC tag). |
| 5 | `proxmox_inspect_network_and_firewall` | Diagnostics | `RO_LOCAL` | Bridges, VLANs, SDN zones/vnets, datacenter/node/guest firewall status & exposed admin ports. |
| 6 | `proxmox_inspect_ha_and_replication` | Diagnostics | `RO_LOCAL` | HA manager/groups/fencing, N+1 failover headroom simulation per node, ZFS replication lag. |
| 7 | `proxmox_run_360_diagnostics` | Diagnostics | `RO_LOCAL` | One-shot correlated SRE triage combining cluster, storage, workloads, HA, PBS freshness & tasks. |
| 8 | `proxmox_query_readonly` | Diagnostics | `RO_LOCAL` | 5-barrier denylisted read-only GET escape hatch against PVE/PBS `/api2/json` with pagination. |
| 9 | `proxmox_inspect_pbs_datastores` | PBS / DR | `RO_LOCAL` | PBS datastore capacity, dedup ratio, GC, verify/prune/sync schedules, and disk SMART health. |
| 10 | `proxmox_audit_backup_coverage` | PBS / DR | `RO_LOCAL` | Cross-correlate PVE guests vs PVE backup jobs & PBS verified snapshots to detect RPO gaps. |
| 11 | `proxmox_inspect_snapshots_and_orphans` | PBS / DR | `RO_LOCAL` | Detect stale snapshots (`> threshold`), locked guests, unused disks, and broken cloud-init drives. |
| 12 | `proxmox_run_cis_audit` | Security | `RO_LOCAL` | Canonical **30-directive PVE + PBS Security & Hardening Benchmark** (fail-closed on HTTP `403`). |
| 13 | `proxmox_check_fleet_cves` | Security | `RO_OPEN_WORLD` | NIST NVD v2.0 + offline curated PVE/PBS/QEMU/Ceph CVE matcher (`PROXMOX_OFFLINE` aware). |
| 14 | `proxmox_diff_config` | Drift | `CONDITIONAL_MUTATE_LOCAL` | Normalized config drift vs `.sha256` + detached **Ed25519** `<baseline>.sig` (`save_golden_snapshot`). |
| 15 | `proxmox_evaluate_change_blast_radius` | Governance | `RO_LOCAL` | Pre-change quorum, N+1 RAM/CPU headroom, Ceph/ZFS margin, IaC drift check (`LOW`..`DESTRUCTIVE`). |
| 16 | `proxmox_audit_vmware_migration` | Migration | `RO_LOCAL` | Pre/post VMware → Proxmox checklist: VirtIO/SCSI/EFI, VLAN/SDN mapping, storage, guest-agent, PBS. |
| 17 | `proxmox_get_task_logs` | Diagnostics | `RO_LOCAL` | Paginated PVE/PBS UPID task history and redacted log tails for failed jobs. |
| 18 | `proxmox_export_compliance_sarif` | Compliance | `CONDITIONAL_MUTATE_LOCAL` | Write local `0600` **SARIF 2.1.0** (`SEC-06` redacted) + Ops/HostGrid Federation Bundle v1 + SHA-256. |
| 19 | `proxmox_plan_remediation` | Remediation | `RO_LOCAL` | Build deterministic remediation plan from finding IDs (`PVE-*`/`PBS-*`), emit signed `plan_id` + rollback. |
| 20 | `proxmox_export_remediation_bundle` | Remediation | `CONDITIONAL_MUTATE_LOCAL` | Zero-dependency export of dynamic Ansible inventory, curated playbooks, and `bpg/proxmox` HCL snippets. |
| 21 | `proxmox_semaphore_list_templates` | Semaphore | `RO_OPEN_WORLD` | Opt-in RO discovery of allowlisted curated templates on `ansible-semaphore-compose` via HTTPS REST. |

### 4.2 Opt-In Fail-Closed Action & Remediation Tools (`5` Tools)

| # | Tool Name | Required Scope | Safe Mode Guardrail |
| :-: | :--- | :--- | :--- |
| 22 | `proxmox_apply_planned_change` | `proxmox:mutate` | Consumes signed `plan_id` (`TTL <= 300s`), checks protected tags & IaC guard, snapshots/backs up state, applies REST mutation, verifies post-fix, rolls back on error. |
| 23 | `proxmox_manage_snapshot` | `proxmox:mutate` | Create/rollback/prune snapshots (`dry_run: true` default), blocks protected tags (`prod`/`protected`). |
| 24 | `proxmox_trigger_backup_or_verify` | `proxmox:mutate` | Triggers on-demand `vzdump` to PBS or PBS datastore verify job; bounded UPID status check. |
| 25 | `proxmox_live_migrate_workload` | `proxmox:mutate` | Enforces pre-flight N+1 blast-radius gate; blocks `pinned`/`protected` guests without explicit override. |
| 26 | `proxmox_semaphore_run_template` | `proxmox:semaphore` | Dispatches **only** allowlisted curated template IDs via Semaphore HTTPS REST; requires `--check` dry-run receipt before live apply (`task_id` async polling). |

---

## 5. Scoped Toolset Profiles (`PROXMOX_TOOLSET_PROFILE`) & RBAC

| Profile | Included Tools | Target Operator Persona |
| :--- | :--- | :--- |
| `full` | All 26 (mutations gated by triple lock) | Full SRE / platform engineer |
| `sre-ro` | #1–#11, #15, #17 (13 tools, strictly RO) | L1/L2 NOC / SRE triage |
| `secops-audit` | #1, #2, #4, #5, #12–#14, #18–#20 (10 tools) | SecOps / compliance auditor |
| `pbs-backup` | #1, #9–#11, #17, #19, #23, #24 (8 tools) | Backup & DR operator |
| `vmware-migration` | #1–#6, #10, #15, #16, #19, #20 (11 tools) | VMware-to-Proxmox migration engineer |

**RBAC Roles & Scopes (Streamable HTTP & Multi-Operator):**
- `viewer`: `proxmox:read`
- `secops`: `proxmox:read`, `proxmox:audit`
- `operator`: `proxmox:read`, `proxmox:mutate`
- `admin`: `proxmox:read`, `proxmox:audit`, `proxmox:mutate`, `proxmox:semaphore`

---

## 6. Modular Source Layout & CLI Lifecycle (`9` Subcommands)

Mirrors `@sinfallas/mcp-mikrotik-rest` with strict core/transport separation:

```text
src/
├── cli.ts & src/cli/          # 9 subcommands: serve, doctor, init-inventory, install-skill, mcp-config, export-compliance, completion, upgrade, uninstall (QA-CLI-TTY-01)
├── config/                    # env.ts, inventory.ts (0600 YAML/JSON split-credential parser)
├── proxmox/                   # pveClient.ts, pbsClient.ts, circuitBreaker.ts, readonlyGuard.ts, safeMode.ts, normalizers.ts
├── semaphore/                 # client.ts (opt-in HTTPS REST connector to ansible-semaphore-compose)
├── security/                  # httpAuth.ts, rbac.ts, redactor.ts, ssrfGuard.ts, ipCidr.ts, symlinkGuard.ts, tlsPinning.ts
├── services/                  # diagnostics/, pbs/, cis/, cveMatcher.ts, configDiff.ts, blastRadius.ts, vmwareMigration.ts, remediation/, complianceExport.ts
├── mcp/                       # server wiring, schemas.ts, outputSchemas.ts, outputValidator.ts, toolProfiles.ts, tools/, resources.ts, prompts.ts
└── server.ts                  # Pure library entrypoint (SDK InMemoryTransport & stdio/HTTP)
```

---

## 7. Compliance & Ecosystem Interoperability Contracts

- **SARIF 2.1.0 (`ops-11x` & `qa-11x-hub` compatible):** 4 severity levels (`CRITICAL`..`LOW`), deterministic rule IDs (`PVE-SEC-*`, `PVE-HA-*`, `PVE-STOR-*`, `PBS-BAK-*`), `partialFingerprints.primaryLocationLineHash`, zero cleartext secrets or raw tokens (`SEC-06`), `0600` local file output + `.sha256` sidecar.
- **Ops/HostGrid Federation Bundle v1:** JSON envelope mapping Proxmox host FQDNs/IPs and Linux guest IDs so operators can cross-reference hypervisor findings with `HostGrid` OS CVE posture and `ops-11x` OpenTofu topologies without code coupling.
- **Semaphore REST Connector:** Zero-coupling HTTPS REST integration with `tecno-consultores/ansible-semaphore-compose` (`SEMAPHORE_URL`, `SEMAPHORE_API_TOKEN`, `SEMAPHORE_PROJECT_ID`, `SEMAPHORE_ALLOWED_TEMPLATE_IDS`).
