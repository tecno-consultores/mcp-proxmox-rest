// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetDiagnosticInput } from '../../src/services/diagnostics.js';

const BASE_NOW_MS = Date.UTC(2026, 11, 21, 12, 0, 0);

/**
 * QA-11X L13 Trimodal Fixture 1: VIRGIN (fresh empty cluster, 1 node, zero workloads/backups/snapshots).
 */
export const VIRGIN_FLEET_FIXTURE: FleetDiagnosticInput = {
  quorate: true,
  nowMs: BASE_NOW_MS,
  failedTaskCount: 0,
  datacenterFirewallEnabled: true,
  nodes: [
    {
      node: 'pve-virgin-01',
      online: true,
      cpuRatio: 0.02,
      memRatio: 0.03,
      ramUsedGb: 2,
      ramTotalGb: 64,
      certNotAfterEpochMs: BASE_NOW_MS + 180 * 86_400_000,
    },
  ],
  storagePools: [{ name: 'local-lvm', type: 'lvmthin', usedRatio: 0.02, health: 'ONLINE' }],
  disks: [{ device: '/dev/nvme0n1', smartPassed: true, wearoutPercent: 1 }],
  workloads: [],
  firewallRules: [],
  pbsDatastores: [],
  backups: [],
  snapshots: [],
};

/**
 * QA-11X L13 Trimodal Fixture 2: NOMINAL (healthy 3-node HA cluster, N+1 safe, fresh PBS verified backups).
 */
export const NOMINAL_FLEET_FIXTURE: FleetDiagnosticInput = {
  quorate: true,
  nowMs: BASE_NOW_MS,
  failedTaskCount: 0,
  datacenterFirewallEnabled: true,
  rpoHours: 24,
  staleSnapshotDays: 14,
  cephHealth: 'HEALTH_OK',
  nodes: [
    {
      node: 'pve-01',
      online: true,
      cpuRatio: 0.28,
      memRatio: 0.25,
      ramUsedGb: 32,
      ramTotalGb: 128,
      certNotAfterEpochMs: BASE_NOW_MS + 120 * 86_400_000,
    },
    {
      node: 'pve-02',
      online: true,
      cpuRatio: 0.31,
      memRatio: 0.28,
      ramUsedGb: 36,
      ramTotalGb: 128,
      certNotAfterEpochMs: BASE_NOW_MS + 120 * 86_400_000,
    },
    {
      node: 'pve-03',
      online: true,
      cpuRatio: 0.24,
      memRatio: 0.22,
      ramUsedGb: 28,
      ramTotalGb: 128,
      certNotAfterEpochMs: BASE_NOW_MS + 120 * 86_400_000,
    },
  ],
  storagePools: [{ name: 'ceph-pool', type: 'rbd', usedRatio: 0.42, health: 'HEALTH_OK' }],
  disks: [
    { device: '/dev/nvme0n1', smartPassed: true, wearoutPercent: 8 },
    { device: '/dev/nvme1n1', smartPassed: true, wearoutPercent: 11 },
  ],
  workloads: [
    {
      vmid: 100,
      name: 'app-web-01',
      kind: 'qemu',
      node: 'pve-01',
      status: 'running',
      guestAgentEnabled: true,
      tags: ['prod'],
    },
    {
      vmid: 101,
      name: 'app-db-01',
      kind: 'lxc',
      node: 'pve-02',
      status: 'running',
      unprivileged: true,
      tags: ['managed-by:opentofu'],
    },
  ],
  firewallRules: [
    {
      scope: 'datacenter',
      enabled: true,
      action: 'ACCEPT',
      dport: '8006',
      source: '10.10.0.0/24',
    },
  ],
  pbsDatastores: [
    {
      name: 'pbs-main',
      usedRatio: 0.48,
      dedupFactor: 4.2,
      lastVerifyAgeHours: 12,
      pruneConfigured: true,
      gcLastAgeDays: 2,
    },
  ],
  backups: [
    { vmid: 100, lastBackupAgeHours: 6, verified: true },
    { vmid: 101, lastBackupAgeHours: 8, verified: true },
  ],
  snapshots: [{ vmid: 100, name: 'pre-patch', ageDays: 2 }],
};

/**
 * QA-11X L13 Trimodal Fixture 3: DEGRADED (quorum lost, node offline, Ceph ERR, SMART fail, stale backups & snapshots).
 */
export const DEGRADED_FLEET_FIXTURE: FleetDiagnosticInput = {
  quorate: false,
  nowMs: BASE_NOW_MS,
  failedTaskCount: 7,
  datacenterFirewallEnabled: false,
  rpoHours: 24,
  staleSnapshotDays: 14,
  cephHealth: 'HEALTH_ERR',
  nodes: [
    {
      node: 'pve-01',
      online: true,
      cpuRatio: 0.94,
      memRatio: 0.92,
      ramUsedGb: 118,
      ramTotalGb: 128,
      certNotAfterEpochMs: BASE_NOW_MS + 3 * 86_400_000,
    },
    {
      node: 'pve-02',
      online: false,
      cpuRatio: 0,
      memRatio: 0,
      ramUsedGb: 0,
      ramTotalGb: 128,
      certNotAfterEpochMs: BASE_NOW_MS - 86_400_000,
    },
  ],
  storagePools: [
    { name: 'ceph-pool', type: 'rbd', usedRatio: 0.93, health: 'HEALTH_ERR' },
    { name: 'orphan-nfs', type: 'nfs', usedRatio: 0.95, health: 'INACTIVE' },
  ],
  disks: [{ device: '/dev/sda', smartPassed: false, wearoutPercent: 91, orphan: true }],
  workloads: [
    {
      vmid: 200,
      name: 'legacy-erp',
      kind: 'qemu',
      node: 'pve-01',
      status: 'running',
      locked: true,
      guestAgentEnabled: false,
      tags: ['prod'],
    },
  ],
  firewallRules: [
    { scope: 'datacenter', enabled: true, action: 'ACCEPT', dport: '8006', source: '0.0.0.0/0' },
  ],
  pbsDatastores: [
    {
      name: 'pbs-main',
      usedRatio: 0.94,
      dedupFactor: 1.1,
      lastVerifyAgeHours: 300,
      pruneConfigured: false,
      gcLastAgeDays: 45,
    },
  ],
  backups: [{ vmid: 200, lastBackupAgeHours: 72, verified: false }],
  snapshots: [{ vmid: 200, name: 'old-snap', ageDays: 45 }],
};

/**
 * Sanitized Proxmox VE apidoc.js fixture including escaped quotes and "];" inside descriptions.
 */
export const SAMPLE_PVE_APIDOC_JS = `const apiSchema = [
  {
    "path": "/nodes",
    "info": {
      "GET": {
        "name": "index",
        "method": "GET",
        "allowtoken": 1,
        "description": "Cluster node index with array marker [\\"]; still inside string.",
        "permissions": { "user": "all" },
        "parameters": { "additionalProperties": 0, "properties": {} },
        "returns": { "type": "array" }
      }
    },
    "children": [
      {
        "path": "/nodes/{node}/qemu/{vmid}/config",
        "info": {
          "GET": {
            "name": "vm_config",
            "method": "GET",
            "allowtoken": 1,
            "description": "Get the virtual machine configuration with pending configuration changes applied.",
            "permissions": { "check": ["perm", "/vms/{vmid}", ["VM.Audit"]] },
            "parameters": {
              "additionalProperties": 0,
              "properties": {
                "node": { "type": "string", "description": "The cluster node name." },
                "vmid": { "type": "integer", "minimum": 100 }
              }
            },
            "returns": { "type": "object" }
          },
          "PUT": {
            "name": "update_vm",
            "method": "PUT",
            "allowtoken": 1,
            "description": "Set virtual machine options (synchronous API)."
          }
        }
      },
      {
        "path": "/nodes/{node}/empty-info",
        "info": {}
      },
      null
    ]
  }
];
Ext.onReady(function() { console.log("viewer ui"); });
`;

/**
 * Sanitized Proxmox Backup Server apidoc.js fixture (declares var apiSchema = [...]).
 */
export const SAMPLE_PBS_APIDOC_JS = `var apiSchema = [
  {
    "path": "/admin/datastore",
    "info": {
      "GET": {
        "name": "list_datastores",
        "method": "GET",
        "allowtoken": 1,
        "description": "List all configured PBS datastores."
      }
    },
    "children": [
      {
        "path": "/admin/datastore/{store}/status",
        "info": {
          "GET": {
            "name": "datastore_status",
            "method": "GET",
            "description": "Get PBS datastore disk usage and deduplication status."
          }
        }
      }
    ]
  }
];
Ext.onReady(function() {});
`;
