// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

/**
 * Centralized registry of all Proxmox VE 8.x and PBS 3.x REST API endpoints
 * consumed by live collectors and CIS/diagnostic evaluators (REQ-070).
 * Every entry is verified against real Proxmox apidoc.js schemas by tests/contract/apidocPaths.unit.ts.
 */

export interface CollectorEndpointSpec {
  readonly product: 'pve' | 'pbs';
  readonly schemaPath: string;
  readonly method: 'GET';
  readonly query?: string;
}

export const PVE_COLLECTOR_ENDPOINTS = Object.freeze({
  version: '/api2/json/version',
  accessUsersFull: '/api2/json/access/users?full=1',
  accessTfa: '/api2/json/access/tfa',
  accessAcl: '/api2/json/access/acl',
  clusterStatus: '/api2/json/cluster/status',
  clusterResources: '/api2/json/cluster/resources',
  clusterTasks: '/api2/json/cluster/tasks',
  clusterOptions: '/api2/json/cluster/options',
  clusterConfigNodes: '/api2/json/cluster/config/nodes',
  clusterNotBackedUp: '/api2/json/cluster/backup-info/not-backed-up',
  clusterFirewallOptions: '/api2/json/cluster/firewall/options',
  clusterFirewallRules: '/api2/json/cluster/firewall/rules',
  clusterHaCurrent: '/api2/json/cluster/ha/status/current',
  clusterHaResources: '/api2/json/cluster/ha/resources',
  clusterReplication: '/api2/json/cluster/replication',
  clusterBackup: '/api2/json/cluster/backup',
  clusterNotificationTargets: '/api2/json/cluster/notifications/targets',
  pools: '/api2/json/pools',
  nodes: '/api2/json/nodes',
  nodeStorage: (node: string) => `/api2/json/nodes/${encodeURIComponent(node)}/storage`,
  nodeStorageBackupContent: (node: string, storage: string, vmid: number) =>
    `/api2/json/nodes/${encodeURIComponent(node)}/storage/${encodeURIComponent(storage)}/content?content=backup&vmid=${vmid}`,
  nodeCertificatesInfo: (node: string) =>
    `/api2/json/nodes/${encodeURIComponent(node)}/certificates/info`,
  nodeAptUpdate: (node: string) => `/api2/json/nodes/${encodeURIComponent(node)}/apt/update`,
  nodeAptVersions: (node: string) => `/api2/json/nodes/${encodeURIComponent(node)}/apt/versions`,
  nodeNetwork: (node: string) => `/api2/json/nodes/${encodeURIComponent(node)}/network`,
  nodeCephStatus: (node: string) => `/api2/json/nodes/${encodeURIComponent(node)}/ceph/status`,
  nodeDisksZfs: (node: string) => `/api2/json/nodes/${encodeURIComponent(node)}/disks/zfs`,
  nodeDisksList: (node: string) => `/api2/json/nodes/${encodeURIComponent(node)}/disks/list`,
  nodeTasks: (node: string) => `/api2/json/nodes/${encodeURIComponent(node)}/tasks`,
  guestConfig: (node: string, kind: 'qemu' | 'lxc', vmid: number) =>
    `/api2/json/nodes/${encodeURIComponent(node)}/${kind}/${vmid}/config`,
  guestPending: (node: string, kind: 'qemu' | 'lxc', vmid: number) =>
    `/api2/json/nodes/${encodeURIComponent(node)}/${kind}/${vmid}/pending`,
  guestStatusCurrent: (node: string, kind: 'qemu' | 'lxc', vmid: number) =>
    `/api2/json/nodes/${encodeURIComponent(node)}/${kind}/${vmid}/status/current`,
  guestSnapshot: (node: string, kind: 'qemu' | 'lxc', vmid: number) =>
    `/api2/json/nodes/${encodeURIComponent(node)}/${kind}/${vmid}/snapshot`,
  guestFirewallOptions: (node: string, kind: 'qemu' | 'lxc', vmid: number) =>
    `/api2/json/nodes/${encodeURIComponent(node)}/${kind}/${vmid}/firewall/options`,
  guestFirewallRules: (node: string, kind: 'qemu' | 'lxc', vmid: number) =>
    `/api2/json/nodes/${encodeURIComponent(node)}/${kind}/${vmid}/firewall/rules`,
  guestFirewallAliases: (node: string, kind: 'qemu' | 'lxc', vmid: number) =>
    `/api2/json/nodes/${encodeURIComponent(node)}/${kind}/${vmid}/firewall/aliases`,
  guestFirewallIpset: (node: string, kind: 'qemu' | 'lxc', vmid: number) =>
    `/api2/json/nodes/${encodeURIComponent(node)}/${kind}/${vmid}/firewall/ipset`,
  guestFirewallIpsetEntries: (node: string, kind: 'qemu' | 'lxc', vmid: number, name: string) =>
    `/api2/json/nodes/${encodeURIComponent(node)}/${kind}/${vmid}/firewall/ipset/${encodeURIComponent(name)}`,
});

export const PBS_COLLECTOR_ENDPOINTS = Object.freeze({
  version: '/api2/json/version',
  adminDatastore: '/api2/json/admin/datastore',
  adminVerify: '/api2/json/admin/verify',
  adminPrune: '/api2/json/admin/prune',
  configVerify: '/api2/json/config/verify',
  configPrune: '/api2/json/config/prune',
  configSync: '/api2/json/config/sync',
  datastoreUsage: '/api2/json/status/datastore-usage',
  nodeCertificatesInfo: '/api2/json/nodes/localhost/certificates/info',
  nodeTasks: '/api2/json/nodes/localhost/tasks',
  datastoreStatus: (store: string) =>
    `/api2/json/admin/datastore/${encodeURIComponent(store)}/status`,
  datastoreGc: (store: string) => `/api2/json/admin/datastore/${encodeURIComponent(store)}/gc`,
  datastoreSnapshots: (store: string) =>
    `/api2/json/admin/datastore/${encodeURIComponent(store)}/snapshots`,
  datastoreNamespace: (store: string) =>
    `/api2/json/admin/datastore/${encodeURIComponent(store)}/namespace`,
});

export const PDM_COLLECTOR_ENDPOINTS = Object.freeze({
  version: '/api2/json/version',
  remotes: '/api2/json/remotes',
  resources: '/api2/json/resources',
  resourcesList: '/api2/json/resources/list',
  resourcesStatus: '/api2/json/resources/status',
  ceph: '/api2/json/ceph',
  sdn: '/api2/json/sdn',
  nodeTasks: '/api2/json/nodes/localhost/tasks',
});

export const COLLECTOR_ENDPOINT_REGISTRY: readonly CollectorEndpointSpec[] = Object.freeze([
  { product: 'pve', schemaPath: '/version', method: 'GET' },
  { product: 'pve', schemaPath: '/access/users', method: 'GET', query: 'full=1' },
  { product: 'pve', schemaPath: '/access/tfa', method: 'GET' },
  { product: 'pve', schemaPath: '/access/acl', method: 'GET' },
  { product: 'pve', schemaPath: '/cluster/status', method: 'GET' },
  { product: 'pve', schemaPath: '/cluster/resources', method: 'GET' },
  { product: 'pve', schemaPath: '/cluster/tasks', method: 'GET' },
  { product: 'pve', schemaPath: '/cluster/options', method: 'GET' },
  { product: 'pve', schemaPath: '/cluster/config/nodes', method: 'GET' },
  { product: 'pve', schemaPath: '/cluster/backup-info/not-backed-up', method: 'GET' },
  { product: 'pve', schemaPath: '/cluster/firewall/options', method: 'GET' },
  { product: 'pve', schemaPath: '/cluster/firewall/rules', method: 'GET' },
  { product: 'pve', schemaPath: '/cluster/ha/status/current', method: 'GET' },
  { product: 'pve', schemaPath: '/cluster/ha/resources', method: 'GET' },
  { product: 'pve', schemaPath: '/cluster/replication', method: 'GET' },
  { product: 'pve', schemaPath: '/cluster/backup', method: 'GET' },
  { product: 'pve', schemaPath: '/cluster/notifications/targets', method: 'GET' },
  { product: 'pve', schemaPath: '/pools', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/storage', method: 'GET' },
  {
    product: 'pve',
    schemaPath: '/nodes/{node}/storage/{storage}/content',
    method: 'GET',
    query: 'content=backup',
  },
  { product: 'pve', schemaPath: '/nodes/{node}/certificates/info', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/apt/update', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/apt/versions', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/network', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/ceph/status', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/disks/zfs', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/disks/list', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/tasks', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/tasks/{upid}/status', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/tasks/{upid}/log', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/qemu/{vmid}/config', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/qemu/{vmid}/pending', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/qemu/{vmid}/status/current', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/qemu/{vmid}/snapshot', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/qemu/{vmid}/firewall/options', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/qemu/{vmid}/firewall/rules', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/qemu/{vmid}/firewall/aliases', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/qemu/{vmid}/firewall/ipset', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/qemu/{vmid}/firewall/ipset/{name}', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/lxc/{vmid}/config', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/lxc/{vmid}/pending', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/lxc/{vmid}/status/current', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/lxc/{vmid}/snapshot', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/lxc/{vmid}/firewall/options', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/lxc/{vmid}/firewall/rules', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/lxc/{vmid}/firewall/aliases', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/lxc/{vmid}/firewall/ipset', method: 'GET' },
  { product: 'pve', schemaPath: '/nodes/{node}/lxc/{vmid}/firewall/ipset/{name}', method: 'GET' },
  { product: 'pbs', schemaPath: '/version', method: 'GET' },
  { product: 'pbs', schemaPath: '/admin/datastore', method: 'GET' },
  { product: 'pbs', schemaPath: '/admin/datastore/{store}/status', method: 'GET' },
  { product: 'pbs', schemaPath: '/admin/datastore/{store}/gc', method: 'GET' },
  { product: 'pbs', schemaPath: '/admin/datastore/{store}/snapshots', method: 'GET' },
  { product: 'pbs', schemaPath: '/admin/datastore/{store}/namespace', method: 'GET' },
  { product: 'pbs', schemaPath: '/admin/verify', method: 'GET' },
  { product: 'pbs', schemaPath: '/admin/prune', method: 'GET' },
  { product: 'pbs', schemaPath: '/config/verify', method: 'GET' },
  { product: 'pbs', schemaPath: '/config/prune', method: 'GET' },
  { product: 'pbs', schemaPath: '/config/sync', method: 'GET' },
  { product: 'pbs', schemaPath: '/status/datastore-usage', method: 'GET' },
  { product: 'pbs', schemaPath: '/nodes/{node}/certificates/info', method: 'GET' },
  { product: 'pbs', schemaPath: '/nodes/{node}/tasks', method: 'GET' },
  { product: 'pbs', schemaPath: '/nodes/{node}/tasks/{upid}/status', method: 'GET' },
  { product: 'pbs', schemaPath: '/nodes/{node}/tasks/{upid}/log', method: 'GET' },
]);
