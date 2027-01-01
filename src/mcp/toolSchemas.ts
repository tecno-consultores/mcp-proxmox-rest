// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { z } from 'zod';

const TargetId = z.string().min(1).max(64).optional();
const Limit = z.number().int().min(1).max(100).optional();
const Offset = z.number().int().min(0).optional();
const NodeName = z.string().min(1).max(64);
const Vmid = z.number().int().min(100).max(999_999_999);
const GuestKind = z.enum(['qemu', 'lxc']);
const SnapName = z.string().min(1).max(64);

const SignedGuestSchema = z
  .object({
    node: NodeName,
    kind: GuestKind,
    vmid: Vmid,
  })
  .strict();

const EmptyParamsSchema = z.object({}).strict().optional();

const TargetOnlySchema = z
  .object({
    target_id: TargetId,
    params: EmptyParamsSchema,
  })
  .strict();

const TargetPaginatedSchema = z
  .object({
    target_id: TargetId,
    limit: Limit,
    offset: Offset,
    params: EmptyParamsSchema,
  })
  .strict();

const TargetWithRpoSchema = z
  .object({
    target_id: TargetId,
    limit: Limit,
    offset: Offset,
    params: z
      .object({
        rpo_hours: z.number().positive().optional(),
        snapshot_max_age_days: z.number().positive().optional(),
        snapshot: z.record(z.string(), z.unknown()).optional(),
      })
      .strict()
      .optional(),
  })
  .strict();

const WorkloadMetadataSchema = z
  .object({
    role: z.string().min(1).max(64).optional(),
    stack: z.string().min(1).max(128).optional(),
    hostgrid_profile: z.string().min(1).max(64).optional(),
    notes: z.string().min(1).max(512).optional(),
  })
  .strict();

const TargetWithOfflineBaselineSchema = z
  .object({
    target_id: TargetId,
    params: z
      .object({
        baseline_path: z.string().min(1).max(512).optional(),
        baseline_source: z.enum(['baseline', 'manifest']).optional(),
        guest: SignedGuestSchema.optional(),
        expected_sha256: z.string().min(64).max(64).optional(),
        signature_file_path: z.string().min(1).max(512).optional(),
        ed25519_public_key_path: z.string().min(1).max(512).optional(),
        live_config: z.record(z.string(), z.unknown()).optional(),
      })
      .strict()
      .optional(),
  })
  .strict();

const BlastRadiusInputSchema = z
  .object({
    action: z.enum([
      'evacuate_node',
      'upgrade_node',
      'live_migrate',
      'firewall_change',
      'storage_op',
    ]),
    target_node: NodeName.optional(),
    totalVotingNodes: z.number().int().min(1),
    onlineVotingNodes: z.number().int().min(0),
    nodesRemovedByAction: z.number().int().min(0),
    clusterRamTotalGb: z.number().min(0),
    clusterRamUsedGb: z.number().min(0),
    targetNodeRamTotalGb: z.number().min(0),
    cephDegraded: z.boolean().optional(),
    workloadTags: z.array(z.string()).optional(),
  })
  .strict();

const VmwareMigrationRequiredSchema = z
  .object({
    phase: z.enum(['pre_migration', 'post_migration']),
    vmName: z.string().min(1).max(128),
    diskSizeGb: z.number().min(0),
    targetStorageFreeGb: z.number().min(0),
    virtioDriversReady: z.boolean().default(false),
    scsiController: z.string().min(1).max(64).default(''),
    nicModel: z.string().min(1).max(64).default(''),
    efiDiskConfigured: z.boolean().default(false),
    vlanMapped: z.boolean().default(false),
    guestAgentRunning: z.boolean().default(false),
    initialPbsBackupVerified: z.boolean().default(false),
  })
  .strict();

export const TOOL_INPUT_SCHEMAS: Readonly<Record<string, z.ZodType>> = Object.freeze({
  proxmox_list_targets: z.object({}).strict(),
  proxmox_get_cluster_health: z
    .object({
      target_id: TargetId,
      params: z
        .object({
          snapshot: z.record(z.string(), z.unknown()).optional(),
        })
        .strict()
        .optional(),
    })
    .strict(),
  proxmox_inspect_storage_and_ceph: TargetPaginatedSchema,
  proxmox_inspect_workloads: TargetPaginatedSchema,
  proxmox_inspect_network_and_firewall: TargetPaginatedSchema,
  proxmox_inspect_ha_and_replication: TargetOnlySchema,
  proxmox_run_360_diagnostics: TargetWithRpoSchema,
  proxmox_query_readonly: z
    .object({
      target_id: TargetId,
      limit: Limit,
      offset: Offset,
      params: z
        .object({
          path: z
            .string()
            .min(1)
            .max(512)
            .describe(
              "Canonical Proxmox REST API GET path; MUST start with '/api2/json/' (e.g. '/api2/json/nodes/{node}/storage/{storage}/content')."
            ),
          method: z.literal('GET').optional(),
          query: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).optional(),
        })
        .strict(),
    })
    .strict(),
  proxmox_inspect_pbs_datastores: TargetWithRpoSchema,
  proxmox_audit_backup_coverage: TargetWithRpoSchema,
  proxmox_inspect_snapshots_and_orphans: TargetWithRpoSchema,
  proxmox_run_cis_audit: z
    .object({
      target_id: TargetId,
      params: z
        .object({
          checks: z.record(z.string(), z.boolean()).optional(),
          forbiddenEndpoints: z.array(z.string()).optional(),
        })
        .strict()
        .optional(),
    })
    .strict(),
  proxmox_check_fleet_cves: z
    .object({
      target_id: TargetId,
      params: z
        .object({
          components: z
            .array(z.object({ component: z.string().min(1), version: z.string().min(1) }).strict())
            .optional(),
        })
        .strict()
        .optional(),
    })
    .strict(),
  proxmox_diff_config: TargetWithOfflineBaselineSchema,
  proxmox_evaluate_change_blast_radius: z
    .object({
      target_id: TargetId,
      params: BlastRadiusInputSchema.partial().optional(),
    })
    .strict(),
  proxmox_audit_vmware_migration: z
    .object({
      target_id: TargetId,
      params: VmwareMigrationRequiredSchema,
    })
    .strict(),
  proxmox_get_task_logs: z
    .object({
      target_id: TargetId,
      limit: Limit,
      offset: Offset,
      params: z
        .object({
          node: NodeName.optional(),
          upid: z.string().min(1).max(256).optional(),
        })
        .strict()
        .optional(),
    })
    .strict(),
  proxmox_export_compliance_sarif: z
    .object({
      target_id: TargetId,
      params: z
        .object({
          output_dir: z.string().min(1).max(512).optional(),
          host_fqdns: z.array(z.string().min(1).max(255)).optional(),
        })
        .strict()
        .optional(),
    })
    .strict(),
  proxmox_plan_remediation: z
    .object({
      target_id: TargetId,
      params: z
        .object({
          targetId: z.string().min(1).max(64).optional(),
          target_id: z.string().min(1).max(64).optional(),
          action: z.string().min(1).max(128),
          resourceId: z.string().min(1).max(128).optional(),
          resource_id: z.string().min(1).max(128).optional(),
          findingIds: z.array(z.string()).optional(),
          finding_ids: z.array(z.string()).optional(),
          tags: z.array(z.string()).optional(),
          guest: SignedGuestSchema.nullable().optional(),
          method: z.enum(['POST', 'PUT']).optional(),
          endpoint: z.string().min(1).max(512).optional(),
          body: z.record(z.string(), z.unknown()).optional(),
          verify_endpoint: z.string().min(1).max(512).optional(),
          verify_field: z.string().min(1).max(128).optional(),
          verify_expected: z.unknown().optional(),
          ttlSeconds: z.number().int().min(1).max(300).optional(),
        })
        .strict(),
    })
    .strict(),
  proxmox_export_remediation_bundle: z
    .object({
      target_id: TargetId,
      params: z
        .object({
          finding_ids: z.array(z.string()).optional(),
        })
        .strict()
        .optional(),
    })
    .strict(),
  proxmox_semaphore_list_templates: z.object({ params: EmptyParamsSchema }).strict(),
  proxmox_search_docs: z
    .object({
      target_id: TargetId,
      query: z.string().min(1).max(256).optional(),
      product: z.enum(['all', 'pve', 'pbs']).optional(),
      kind: z.enum(['all', 'api', 'guide']).optional(),
      method: z.string().min(1).max(16).optional(),
      max_results: z.number().int().min(1).max(10).optional(),
      params: z
        .object({
          query: z.string().min(1).max(256).optional(),
          product: z.enum(['all', 'pve', 'pbs']).optional(),
          kind: z.enum(['all', 'api', 'guide']).optional(),
          method: z.string().min(1).max(16).optional(),
          max_results: z.number().int().min(1).max(10).optional(),
        })
        .strict()
        .optional(),
    })
    .strict(),
  proxmox_get_doc_topic: z
    .object({
      target_id: TargetId,
      doc_path_or_url: z.string().min(1).max(512).optional(),
      product: z.enum(['pve', 'pbs']).optional(),
      method: z.enum(['GET', 'POST', 'PUT', 'DELETE']).optional(),
      max_characters: z.number().int().min(256).max(32_000).optional(),
      params: z
        .object({
          doc_path_or_url: z.string().min(1).max(512).optional(),
          product: z.enum(['pve', 'pbs']).optional(),
          method: z.enum(['GET', 'POST', 'PUT', 'DELETE']).optional(),
          max_characters: z.number().int().min(256).max(32_000).optional(),
        })
        .strict()
        .optional(),
    })
    .strict(),
  proxmox_apply_planned_change: z
    .object({
      target_id: TargetId,
      params: z
        .object({
          plan_id: z.string().min(1).max(128),
          approval_code: z.string().min(1).max(64).optional(),
          override_protected_tags: z.boolean().optional(),
          method: z.enum(['POST', 'PUT']).optional(),
          endpoint: z.string().min(1).max(512).optional(),
          body: z.record(z.string(), z.unknown()).optional(),
          verify_endpoint: z.string().min(1).max(512).optional(),
          verify_field: z.string().min(1).max(128).optional(),
          verify_expected: z.unknown().optional(),
        })
        .strict(),
    })
    .strict(),
  proxmox_manage_snapshot: z
    .object({
      target_id: TargetId,
      dry_run: z.boolean().optional(),
      params: z
        .object({
          action: z.enum(['create', 'rollback', 'delete']).optional(),
          node: NodeName,
          kind: GuestKind.optional(),
          vmid: Vmid,
          snapname: SnapName,
          tags: z.array(z.string()).optional(),
          override_protected_tags: z.boolean().optional(),
        })
        .strict(),
    })
    .strict(),
  proxmox_trigger_backup_or_verify: z
    .object({
      target_id: TargetId,
      dry_run: z.boolean().optional(),
      params: z
        .object({
          mode: z.enum(['vzdump', 'pbs_verify']).optional(),
          node: NodeName.optional(),
          vmid: Vmid.optional(),
          storage: z.string().min(1).max(128).optional(),
          datastore: z.string().min(1).max(128).optional(),
        })
        .strict(),
    })
    .strict(),
  proxmox_live_migrate_workload: z
    .object({
      target_id: TargetId,
      dry_run: z.boolean().optional(),
      params: z
        .object({
          node: NodeName,
          target_node: NodeName,
          kind: GuestKind.optional(),
          vmid: Vmid,
          tags: z.array(z.string()).optional(),
          override_protected_tags: z.boolean().optional(),
          override_destructive: z.boolean().optional(),
          blast_radius: BlastRadiusInputSchema.optional(),
        })
        .strict(),
    })
    .strict(),
  proxmox_semaphore_run_template: z
    .object({
      target_id: TargetId,
      dry_run: z.boolean().optional(),
      params: z
        .object({
          template_id: z.number().int().min(1),
          mode: z.enum(['check', 'apply']),
          dry_run_task_id: z.number().int().min(1).optional(),
          message: z.string().min(1).max(256).optional(),
        })
        .strict(),
    })
    .strict(),
  proxmox_provision_guest: z
    .object({
      target_id: TargetId,
      dry_run: z.boolean().optional(),
      params: z
        .object({
          kind: GuestKind,
          node: NodeName,
          vmid: Vmid.optional(),
          hostname: z.string().min(1).max(253),
          cores: z.number().int().min(1).max(128).optional(),
          memory_mb: z.number().int().min(128).max(1_048_576).optional(),
          disk_gb: z.number().int().min(1).max(65_536).optional(),
          storage: z.string().min(1).max(64),
          network: z
            .object({
              bridge: z.string().min(1).max(32),
              ip: z.string().min(1).max(64).optional(),
              gw: z.string().min(1).max(64).optional(),
              ip6: z.string().min(1).max(64).optional(),
              gw6: z.string().min(1).max(64).optional(),
              vlan_tag: z.number().int().min(1).max(4094).optional(),
              firewall: z
                .boolean()
                .optional()
                .describe(
                  'Enable Proxmox guest firewall on net0 (defaults to true -> firewall=1 when omitted).'
                ),
              name: z.string().min(1).max(15).optional(),
            })
            .strict(),
          ssh_public_keys: z
            .union([
              z.string().min(1).max(16_384),
              z.array(z.string().min(1).max(4096)).min(1).max(16),
            ])
            .optional()
            .describe(
              'Required for LXC ostemplate and QEMU Cloud-Init; omit for LXC template_vmid clones (inherited from template).'
            ),
          client_slug: z.string().min(1).max(48).optional(),
          env: z.string().min(1).max(32).optional(),
          tags: z.array(z.string().min(1).max(64)).max(32).optional(),
          start: z.boolean().optional(),
          swap_mb: z.number().int().min(0).max(1_048_576).optional(),
          onboot: z.boolean().optional(),
          nameserver: z.string().min(1).max(256).optional(),
          description: z.string().min(1).max(512).optional(),
          ostemplate: z.string().min(1).max(256).optional(),
          unprivileged: z.boolean().optional(),
          approve_privileged_lxc: z.boolean().optional(),
          require_docker_features: z.boolean().optional(),
          download_template_if_missing: z.boolean().optional(),
          template_vmid: Vmid.optional(),
          configure_existing_vm: z.boolean().optional(),
          ciuser: z.string().min(1).max(32).optional(),
          resize_disk: z.string().min(1).max(16).optional(),
          plan_id: z.string().min(1).max(128).optional(),
          approval_code: z.string().min(1).max(64).optional(),
          override_protected_tags: z.boolean().optional(),
          export_manifest: z.boolean().optional(),
          manifest_subdir: z.string().min(1).max(256).optional(),
          filename: z.string().min(1).max(160).optional(),
          workload_metadata: WorkloadMetadataSchema.optional(),
        })
        .strict(),
    })
    .strict(),
  proxmox_export_guest_blueprint: z
    .object({
      target_id: TargetId,
      params: z
        .object({
          node: NodeName,
          kind: GuestKind,
          vmid: Vmid,
          purpose: z.enum(['replica', 'pre_delete', 'audit']).optional(),
          write_file: z.boolean().optional(),
          inline_manifest: z.boolean().optional(),
          manifest_subdir: z.string().min(1).max(256).optional(),
          filename: z.string().min(1).max(160).optional(),
          include_ssh_public_keys: z.boolean().optional(),
          sanitize_network: z.boolean().optional(),
          rpo_hours: z.number().positive().max(8760).optional(),
          allow_stateless: z.boolean().optional(),
          workload_metadata: WorkloadMetadataSchema.optional(),
        })
        .strict(),
    })
    .strict(),
});
