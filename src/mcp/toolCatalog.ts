// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { ToolAnnotations } from '@modelcontextprotocol/sdk/types.js';
import type { z } from 'zod';
import {
  principalHasScope,
  type McpScope,
  type ScopedPrincipal,
  type ToolsetProfileName,
} from '../security/rbac.js';
import { TOOL_INPUT_SCHEMAS } from './toolSchemas.js';

export const MAX_MCP_TOOLS = 30;

export interface ToolDescriptor {
  readonly name: string;
  readonly title: string;
  readonly description: string;
  readonly annotations: ToolAnnotations;
  readonly requiredScope: McpScope;
  readonly isMutation: boolean;
  readonly profiles: readonly ToolsetProfileName[];
}

const RO_LOCAL: ToolAnnotations = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
});

const RO_OPEN_WORLD: ToolAnnotations = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
});

const MUTATE_NON_DESTRUCTIVE: ToolAnnotations = Object.freeze({
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: false,
});

const MUTATE_SAFE: ToolAnnotations = Object.freeze({
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: false,
});

const MUTATE_OPEN_WORLD: ToolAnnotations = Object.freeze({
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: true,
});

export const ALL_TOOL_DESCRIPTORS: readonly ToolDescriptor[] = Object.freeze([
  {
    name: 'proxmox_list_targets',
    title: 'List Proxmox Fleet Targets',
    description: 'List configured PVE clusters/nodes and PBS servers with circuit-breaker state.',
    annotations: RO_LOCAL,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full', 'sre-ro', 'secops-audit', 'pbs-backup', 'vmware-migration'],
  },
  {
    name: 'proxmox_get_cluster_health',
    title: 'Get Cluster Health',
    description: 'Inspect Corosync quorum, node pressure, failed tasks, and TLS cert expiry.',
    annotations: RO_LOCAL,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full', 'sre-ro', 'secops-audit', 'vmware-migration'],
  },
  {
    name: 'proxmox_inspect_storage_and_ceph',
    title: 'Inspect Storage and Ceph',
    description: 'Audit ZFS pools, Ceph health/OSDs/nearfull, LVM/NFS usage, SMART, and orphans.',
    annotations: RO_LOCAL,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full', 'sre-ro', 'vmware-migration'],
  },
  {
    name: 'proxmox_inspect_workloads',
    title: 'Inspect QEMU VMs and LXC Workloads',
    description: 'Paginated QEMU/LXC inventory with HA, guest-agent, privileged LXC, and IaC tags.',
    annotations: RO_LOCAL,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full', 'sre-ro', 'secops-audit', 'vmware-migration'],
  },
  {
    name: 'proxmox_inspect_network_and_firewall',
    title: 'Inspect Network, SDN and Firewall',
    description:
      'Inspect bridges, VLANs, SDN zones/vnets, firewall posture, and exposed admin ports.',
    annotations: RO_LOCAL,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full', 'sre-ro', 'secops-audit', 'vmware-migration'],
  },
  {
    name: 'proxmox_inspect_ha_and_replication',
    title: 'Inspect HA and ZFS Replication',
    description: 'Audit HA manager groups, fencing, N+1 failover headroom, and replication lag.',
    annotations: RO_LOCAL,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full', 'sre-ro', 'vmware-migration'],
  },
  {
    name: 'proxmox_run_360_diagnostics',
    title: 'Run 360 Fleet Diagnostics',
    description: 'One-shot correlated SRE triage across cluster, storage, HA, workloads, and PBS.',
    annotations: RO_LOCAL,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full', 'sre-ro'],
  },
  {
    name: 'proxmox_query_readonly',
    title: 'Query Proxmox API (Read-Only)',
    description:
      "5-barrier denylisted read-only GET (path MUST start with '/api2/json/') with allowlisted query params and pagination.",
    annotations: RO_LOCAL,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full', 'sre-ro'],
  },
  {
    name: 'proxmox_inspect_pbs_datastores',
    title: 'Inspect PBS Datastores',
    description:
      'Audit PBS datastore capacity, dedup ratio, GC, verify/prune/sync schedules, SMART.',
    annotations: RO_LOCAL,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full', 'sre-ro', 'pbs-backup'],
  },
  {
    name: 'proxmox_audit_backup_coverage',
    title: 'Audit Backup Coverage and RPO',
    description: 'Cross-correlate PVE guests with PVE backup jobs and verified PBS snapshots.',
    annotations: RO_LOCAL,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full', 'sre-ro', 'pbs-backup', 'vmware-migration'],
  },
  {
    name: 'proxmox_inspect_snapshots_and_orphans',
    title: 'Inspect Stale Snapshots and Orphan Disks',
    description: 'Find stale snapshots (> threshold), locked guests, and unattached disks.',
    annotations: RO_LOCAL,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full', 'sre-ro', 'pbs-backup'],
  },
  {
    name: 'proxmox_run_cis_audit',
    title: 'Run 30-Directive PVE+PBS CIS Audit',
    description: 'Evaluate 30 canonical PVE/PBS hardening directives (fail-closed on HTTP 403).',
    annotations: RO_LOCAL,
    requiredScope: 'proxmox:audit',
    isMutation: false,
    profiles: ['full', 'secops-audit'],
  },
  {
    name: 'proxmox_check_fleet_cves',
    title: 'Check Fleet CVEs (Offline + NVD v2.0)',
    description: 'Match PVE/PBS/QEMU/Ceph versions against offline catalog and opt-in NVD v2.0.',
    annotations: RO_OPEN_WORLD,
    requiredScope: 'proxmox:audit',
    isMutation: false,
    profiles: ['full', 'secops-audit'],
  },
  {
    name: 'proxmox_diff_config',
    title: 'Diff Normalized Config vs Signed Baseline',
    description: 'Detect config drift verified with .sha256 and optional Ed25519 signature.',
    annotations: RO_LOCAL,
    requiredScope: 'proxmox:audit',
    isMutation: false,
    profiles: ['full', 'secops-audit'],
  },
  {
    name: 'proxmox_evaluate_change_blast_radius',
    title: 'Evaluate Pre-Change Blast Radius',
    description: 'Classify quorum, N+1 RAM/CPU, Ceph/ZFS, and IaC drift impact (LOW..DESTRUCTIVE).',
    annotations: RO_LOCAL,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full', 'sre-ro', 'vmware-migration'],
  },
  {
    name: 'proxmox_audit_vmware_migration',
    title: 'Audit VMware to Proxmox Migration Readiness',
    description: 'Verify VirtIO/SCSI/EFI, VLAN/SDN, storage mapping, guest-agent, and PBS backup.',
    annotations: RO_LOCAL,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full', 'vmware-migration'],
  },
  {
    name: 'proxmox_get_task_logs',
    title: 'Get PVE/PBS Task History and Redacted Logs',
    description: 'Inspect paginated UPID task history and redacted log tails for failed jobs.',
    annotations: RO_LOCAL,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full', 'sre-ro', 'pbs-backup'],
  },
  {
    name: 'proxmox_export_compliance_sarif',
    title: 'Export Local 0600 SARIF 2.1.0 & Federation Bundle',
    description: 'Write local 0600 SARIF 2.1.0 (SEC-06) + Ops/HostGrid bundle with .sha256 digest.',
    annotations: MUTATE_NON_DESTRUCTIVE,
    requiredScope: 'proxmox:audit',
    isMutation: false,
    profiles: ['full', 'secops-audit'],
  },
  {
    name: 'proxmox_export_guest_blueprint',
    title: 'Export Guest Blueprint & Pre-Delete Tombstone',
    description:
      'Capture PVE guest config, firewall, HA, replication, pools, ACLs & PBS/vzdump recovery into a reproducible 0600+.sha256 manifest or pre_delete tombstone (read-only PVE; write_file requires audit/mutate).',
    annotations: MUTATE_NON_DESTRUCTIVE,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full', 'sre-ro', 'secops-audit', 'vmware-migration'],
  },
  {
    name: 'proxmox_plan_remediation',
    title: 'Plan Guardrailed Remediation',
    description:
      'Build deterministic remediation plan, blast radius, rollback, and signed plan_id.',
    annotations: MUTATE_NON_DESTRUCTIVE,
    requiredScope: 'proxmox:mutate',
    isMutation: false,
    profiles: ['full', 'secops-audit', 'pbs-backup', 'vmware-migration'],
  },
  {
    name: 'proxmox_export_remediation_bundle',
    title: 'Export Ansible & OpenTofu Remediation Bundle',
    description: 'Generate dynamic Ansible inventory, curated playbooks, and bpg/proxmox HCL.',
    annotations: RO_LOCAL,
    requiredScope: 'proxmox:audit',
    isMutation: false,
    profiles: ['full', 'secops-audit', 'vmware-migration'],
  },
  {
    name: 'proxmox_semaphore_list_templates',
    title: 'List Allowlisted Semaphore Templates (Opt-In)',
    description: 'Discover curated allowlisted Ansible templates in Semaphore UI over HTTPS REST.',
    annotations: RO_OPEN_WORLD,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full'],
  },
  {
    name: 'proxmox_search_docs',
    title: 'Search Proxmox Official Docs & REST API Schema',
    description:
      'Search PVE/PBS REST API schema (apidoc.js with 24h cache, local node air-gap support & offline fallback) and official Admin Guide chapters.',
    annotations: RO_OPEN_WORLD,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full', 'sre-ro', 'secops-audit', 'pbs-backup', 'vmware-migration'],
  },
  {
    name: 'proxmox_get_doc_topic',
    title: 'Get Proxmox API Endpoint or Admin Guide Topic',
    description:
      'Fetch structured PVE/PBS REST API endpoint contract or readable text from official pve-docs/pbs HTML chapters with anti-SSRF protection.',
    annotations: RO_OPEN_WORLD,
    requiredScope: 'proxmox:read',
    isMutation: false,
    profiles: ['full', 'sre-ro', 'secops-audit', 'pbs-backup', 'vmware-migration'],
  },
  {
    name: 'proxmox_apply_planned_change',
    title: 'Apply Planned Change (Safe Mode)',
    description:
      'Execute signed plan_id with protected-tag lock, snapshot, post-fix check & rollback.',
    annotations: MUTATE_SAFE,
    requiredScope: 'proxmox:mutate',
    isMutation: true,
    profiles: ['full'],
  },
  {
    name: 'proxmox_manage_snapshot',
    title: 'Manage VM/LXC Snapshots (Safe Mode)',
    description: 'Create, rollback, or prune non-protected snapshots with dry_run default.',
    annotations: MUTATE_SAFE,
    requiredScope: 'proxmox:mutate',
    isMutation: true,
    profiles: ['full', 'pbs-backup'],
  },
  {
    name: 'proxmox_trigger_backup_or_verify',
    title: 'Trigger On-Demand Backup or PBS Verify',
    description: 'Trigger vzdump to PBS or PBS datastore verify job with bounded UPID polling.',
    annotations: MUTATE_NON_DESTRUCTIVE,
    requiredScope: 'proxmox:mutate',
    isMutation: true,
    profiles: ['full', 'pbs-backup'],
  },
  {
    name: 'proxmox_live_migrate_workload',
    title: 'Live Migrate Workload (Blast-Radius Gated)',
    description: 'Live migrate VM/LXC after passing N+1 capacity and protected-tag checks.',
    annotations: MUTATE_SAFE,
    requiredScope: 'proxmox:mutate',
    isMutation: true,
    profiles: ['full'],
  },
  {
    name: 'proxmox_semaphore_run_template',
    title: 'Dispatch Allowlisted Semaphore Template (Opt-In)',
    description:
      'Run allowlisted Semaphore template via HTTPS REST requiring --check dry-run first.',
    annotations: MUTATE_OPEN_WORLD,
    requiredScope: 'proxmox:semaphore',
    isMutation: true,
    profiles: ['full'],
  },
  {
    name: 'proxmox_provision_guest',
    title: 'Provision Curated LXC or QEMU Guest (Safe Mode v2)',
    description:
      'Provision LXC (ostemplate or template_vmid clone) or Cloud-Init QEMU VM over PVEAPIToken with dry_run default, PlanStore approval, Docker-LXC handoff, and PBS coverage check.',
    annotations: MUTATE_NON_DESTRUCTIVE,
    requiredScope: 'proxmox:mutate',
    isMutation: true,
    profiles: ['full'],
  },
]);

export function getToolInputSchema(toolName: string): z.ZodType {
  return TOOL_INPUT_SCHEMAS[toolName]!;
}

export const MUTATION_TOOL_NAMES: ReadonlySet<string> = new Set(
  ALL_TOOL_DESCRIPTORS.filter((t) => t.isMutation).map((t) => t.name)
);

export interface ToolSelectionContext {
  readonly serverProfile: ToolsetProfileName;
  readonly principal?: ScopedPrincipal;
}

function isPermittedByProfile(
  tool: ToolDescriptor,
  serverProfile: ToolsetProfileName,
  principalProfile?: ToolsetProfileName
): boolean {
  if (!tool.profiles.includes(serverProfile)) {
    return false;
  }
  if (principalProfile !== undefined && !tool.profiles.includes(principalProfile)) {
    return false;
  }
  return true;
}

export function selectAuthorizedTools(context: ToolSelectionContext): readonly ToolDescriptor[] {
  return ALL_TOOL_DESCRIPTORS.filter((tool) => {
    if (!isPermittedByProfile(tool, context.serverProfile, context.principal?.toolsetProfile)) {
      return false;
    }
    if (context.principal !== undefined) {
      return principalHasScope(context.principal, tool.requiredScope);
    }
    return true;
  });
}
