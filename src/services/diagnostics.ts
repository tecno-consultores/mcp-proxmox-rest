// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { paginateList } from '../proxmox/readonlyGuard.js';

export interface NodeTelemetry {
  readonly node: string;
  readonly online: boolean;
  readonly cpuRatio: number;
  readonly memRatio: number;
  readonly ramTotalGb: number;
  readonly ramUsedGb: number;
  readonly certNotAfterEpochMs: number;
}

export interface StoragePoolStatus {
  readonly name: string;
  readonly type: string;
  readonly usedRatio: number;
  readonly health: string;
}

export interface DiskStatus {
  readonly device: string;
  readonly smartPassed: boolean;
  readonly wearoutPercent?: number;
  readonly orphan?: boolean;
}

export interface WorkloadSummary {
  readonly vmid: number;
  readonly name: string;
  readonly node: string;
  readonly kind: 'qemu' | 'lxc';
  readonly status: 'running' | 'stopped';
  readonly unprivileged?: boolean;
  readonly guestAgentEnabled?: boolean;
  readonly locked?: boolean;
  readonly tags: readonly string[];
}

export interface FirewallRuleSummary {
  readonly scope: 'datacenter' | 'node' | 'guest';
  readonly enabled: boolean;
  readonly action: 'ACCEPT' | 'DROP' | 'REJECT';
  readonly source: string;
  readonly dport: string;
}

export interface PbsDatastoreSummary {
  readonly name: string;
  readonly usedRatio: number;
  readonly dedupFactor: number;
  readonly lastVerifyAgeHours: number;
  readonly pruneConfigured: boolean;
  readonly gcLastAgeDays: number;
}

export interface BackupRecord {
  readonly vmid: number;
  readonly lastBackupAgeHours: number;
  readonly verified: boolean;
}

export interface SnapshotRecord {
  readonly vmid: number;
  readonly name: string;
  readonly ageDays: number;
}

export interface FleetDiagnosticInput {
  readonly quorate: boolean;
  readonly nodes: readonly NodeTelemetry[];
  readonly failedTaskCount: number;
  readonly cephHealth?: 'HEALTH_OK' | 'HEALTH_WARN' | 'HEALTH_ERR';
  readonly storagePools: readonly StoragePoolStatus[];
  readonly disks: readonly DiskStatus[];
  readonly workloads: readonly WorkloadSummary[];
  readonly datacenterFirewallEnabled: boolean;
  readonly firewallRules: readonly FirewallRuleSummary[];
  readonly pbsDatastores: readonly PbsDatastoreSummary[];
  readonly backups: readonly BackupRecord[];
  readonly snapshots: readonly SnapshotRecord[];
  readonly nowMs?: number;
  readonly rpoHours?: number;
  readonly staleSnapshotDays?: number;
}

const DAY_MS = 86_400_000;
const IAC_TAG_PATTERNS: readonly string[] = Object.freeze([
  'managed-by:opentofu',
  'opentofu',
  'terraform',
  'iac',
]);
const ADMIN_PORTS: ReadonlySet<string> = new Set(['22', '8006', '8007']);

export function isIacManagedTags(tags: readonly string[]): boolean {
  return tags.some((tag) => IAC_TAG_PATTERNS.includes(tag.trim().toLowerCase()));
}

function classifyCertExpiryDays(certNotAfterEpochMs: number, nowMs: number): number {
  return Math.floor((certNotAfterEpochMs - nowMs) / DAY_MS);
}

export function analyzeClusterHealth(
  quorate: boolean,
  nodes: readonly NodeTelemetry[],
  failedTaskCount: number,
  nowMs = Date.now()
): Record<string, unknown> {
  const alerts: string[] = [];
  if (!quorate) {
    alerts.push('QUORUM_LOST');
  }
  const offlineNodes = nodes.filter((n) => !n.online).map((n) => n.node);
  const pressuredNodes = nodes
    .filter((n) => n.cpuRatio >= 0.85 || n.memRatio >= 0.85)
    .map((n) => n.node);
  const expiringCerts = nodes
    .map((n) => ({ node: n.node, daysLeft: classifyCertExpiryDays(n.certNotAfterEpochMs, nowMs) }))
    .filter((c) => c.daysLeft <= 30);
  if (offlineNodes.length > 0) {
    alerts.push(`OFFLINE_NODES:${offlineNodes.join(',')}`);
  }
  if (expiringCerts.length > 0) {
    alerts.push(`TLS_CERT_EXPIRING:${expiringCerts.map((c) => c.node).join(',')}`);
  }
  return {
    quorate,
    nodeCount: nodes.length,
    offlineNodes,
    pressuredNodes,
    expiringCerts,
    failedTaskCount,
    alerts,
  };
}

export function analyzeStorageAndCeph(
  pools: readonly StoragePoolStatus[],
  disks: readonly DiskStatus[],
  cephHealth?: 'HEALTH_OK' | 'HEALTH_WARN' | 'HEALTH_ERR'
): Record<string, unknown> {
  const highUsagePools = pools.filter((p) => p.usedRatio >= 0.85).map((p) => p.name);
  const smartFailures = disks.filter((d) => !d.smartPassed).map((d) => d.device);
  const orphanDisks = disks.filter((d) => d.orphan === true).map((d) => d.device);
  const cephDegraded = cephHealth === 'HEALTH_WARN' || cephHealth === 'HEALTH_ERR';
  return {
    cephHealth: cephHealth ?? 'NOT_CONFIGURED',
    cephDegraded,
    highUsagePools,
    smartFailures,
    orphanDisks,
  };
}

export function analyzeWorkloads(
  workloads: readonly WorkloadSummary[],
  limit?: number,
  offset?: number
): Record<string, unknown> {
  const page = paginateList(workloads, limit, offset);
  const privilegedLxcs = workloads
    .filter((w) => w.kind === 'lxc' && w.unprivileged === false)
    .map((w) => w.vmid);
  const missingGuestAgent = workloads
    .filter((w) => w.kind === 'qemu' && w.status === 'running' && w.guestAgentEnabled === false)
    .map((w) => w.vmid);
  const iacManagedVmids = workloads.filter((w) => isIacManagedTags(w.tags)).map((w) => w.vmid);
  const lockedVmids = workloads.filter((w) => w.locked === true).map((w) => w.vmid);
  return {
    page,
    privilegedLxcs,
    missingGuestAgent,
    iacManagedVmids,
    lockedVmids,
  };
}

const OPEN_FW_SOURCES: ReadonlySet<string> = new Set(['0.0.0.0/0', '::/0', '']);

function isBroadAdminRule(rule: FirewallRuleSummary): boolean {
  return (
    rule.enabled &&
    rule.action === 'ACCEPT' &&
    OPEN_FW_SOURCES.has(rule.source) &&
    ADMIN_PORTS.has(rule.dport)
  );
}

export function analyzeNetworkAndFirewall(
  datacenterFirewallEnabled: boolean,
  rules: readonly FirewallRuleSummary[]
): Record<string, unknown> {
  const exposedAdminRules = rules.filter(isBroadAdminRule);
  return {
    datacenterFirewallEnabled,
    exposedAdminRuleCount: exposedAdminRules.length,
    exposedAdminRules,
  };
}

function isDatastoreDegraded(ds: PbsDatastoreSummary): boolean {
  return ds.usedRatio >= 0.85 || !ds.pruneConfigured || ds.lastVerifyAgeHours > 168;
}

function classifyBackupStatus(
  rec: BackupRecord | undefined,
  rpoHours: number
): 'unprotected' | 'stale' | 'ok' {
  if (rec === undefined) {
    return 'unprotected';
  }
  return rec.lastBackupAgeHours > rpoHours || !rec.verified ? 'stale' : 'ok';
}

export function analyzePbsAndBackupCoverage(
  datastores: readonly PbsDatastoreSummary[],
  workloads: readonly WorkloadSummary[],
  backups: readonly BackupRecord[],
  rpoHours = 24
): Record<string, unknown> {
  const byVmid = new Map<number, BackupRecord>(backups.map((rec) => [rec.vmid, rec]));
  const unprotectedVmids = workloads
    .filter((g) => classifyBackupStatus(byVmid.get(g.vmid), rpoHours) === 'unprotected')
    .map((g) => g.vmid);
  const staleOrUnverifiedVmids = workloads
    .filter((g) => classifyBackupStatus(byVmid.get(g.vmid), rpoHours) === 'stale')
    .map((g) => g.vmid);
  const degradedDatastores = datastores.filter(isDatastoreDegraded).map((d) => d.name);
  return {
    datastoreCount: datastores.length,
    degradedDatastores,
    unprotectedVmids,
    staleOrUnverifiedVmids,
    rpoHours,
  };
}

export function analyzeSnapshots(
  snapshots: readonly SnapshotRecord[],
  staleSnapshotDays = 7
): Record<string, unknown> {
  const stale = snapshots.filter((s) => s.ageDays > staleSnapshotDays);
  return {
    totalSnapshots: snapshots.length,
    staleSnapshotDays,
    staleCount: stale.length,
    staleSnapshots: stale,
  };
}

export function run360Diagnostics(
  input: FleetDiagnosticInput,
  limit?: number,
  offset?: number
): Record<string, unknown> {
  return {
    cluster: analyzeClusterHealth(
      input.quorate,
      input.nodes,
      input.failedTaskCount,
      input.nowMs ?? Date.now()
    ),
    storage: analyzeStorageAndCeph(input.storagePools, input.disks, input.cephHealth),
    workloads: analyzeWorkloads(input.workloads, limit, offset),
    network: analyzeNetworkAndFirewall(input.datacenterFirewallEnabled, input.firewallRules),
    backups: analyzePbsAndBackupCoverage(
      input.pbsDatastores,
      input.workloads,
      input.backups,
      input.rpoHours ?? 24
    ),
    snapshots: analyzeSnapshots(input.snapshots, input.staleSnapshotDays ?? 7),
  };
}
