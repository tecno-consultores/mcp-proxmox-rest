// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { paginateList } from '../security/pagination.js';
import { isIacManagedTags } from '../security/policy.js';

export { isIacManagedTags };

export interface NodeTelemetry {
  readonly node: string;
  readonly online: boolean;
  readonly cpuRatio: number;
  readonly cpuCores?: number;
  readonly memRatio: number;
  readonly ramTotalGb: number;
  readonly ramUsedGb: number;
  readonly certNotAfterEpochMs?: number;
}

export interface StoragePoolStatus {
  readonly name: string;
  readonly type: string;
  readonly usedRatio: number;
  readonly health: string;
  readonly totalGb?: number;
  readonly usedGb?: number;
  readonly availGb?: number;
  readonly content?: readonly string[];
}

export interface NetworkBridgeSummary {
  readonly node: string;
  readonly iface: string;
  readonly type: string;
  readonly active: boolean;
  readonly cidr?: string;
  readonly address?: string;
  readonly bridgePorts?: string;
  readonly vlanAware?: boolean;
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
  readonly direction?: 'in' | 'out';
  readonly action: 'ACCEPT' | 'DROP' | 'REJECT';
  readonly source: string;
  readonly dport: string;
  readonly macro?: string;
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
  readonly namespace?: string;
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
  readonly bridges?: readonly NetworkBridgeSummary[];
  readonly pbsDatastores: readonly PbsDatastoreSummary[];
  readonly backups: readonly BackupRecord[];
  readonly snapshots: readonly SnapshotRecord[];
  readonly nowMs?: number;
  readonly rpoHours?: number;
  readonly staleSnapshotDays?: number;
  readonly warnings?: readonly string[];
}

const DAY_MS = 86_400_000;
const ADMIN_PORT_NUMBERS: readonly number[] = Object.freeze([22, 8006, 8007]);
const FIREWALL_MACRO_PORTS: Readonly<Record<string, readonly number[]>> = Object.freeze({
  SSH: [22],
  HTTPS: [443],
  HTTP: [80],
  PROXMOX: [8006],
});

function classifyCertExpiryDays(certNotAfterEpochMs: number, nowMs: number): number {
  return Math.floor((certNotAfterEpochMs - nowMs) / DAY_MS);
}

function summarizeNodeTelemetry(n: NodeTelemetry): Record<string, unknown> {
  const ramAvailGb = Math.max(0, Math.round((n.ramTotalGb - n.ramUsedGb) * 10) / 10);
  return {
    node: n.node,
    online: n.online,
    cpuRatio: n.cpuRatio,
    ...(n.cpuCores !== undefined ? { cpuCores: n.cpuCores } : {}),
    memRatio: n.memRatio,
    ramTotalGb: n.ramTotalGb,
    ramUsedGb: n.ramUsedGb,
    ramAvailGb,
  };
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
    .filter((n) => n.online && n.certNotAfterEpochMs !== undefined && n.certNotAfterEpochMs > 0)
    .map((n) => ({
      node: n.node,
      daysLeft: classifyCertExpiryDays(n.certNotAfterEpochMs!, nowMs),
    }))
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
    nodes: nodes.map(summarizeNodeTelemetry),
    offlineNodes,
    pressuredNodes,
    expiringCerts,
    failedTaskCount,
    alerts,
  };
}

function summarizeStorageCapacity(p: StoragePoolStatus): Record<string, unknown> {
  return {
    ...(p.totalGb !== undefined ? { totalGb: p.totalGb } : {}),
    ...(p.usedGb !== undefined ? { usedGb: p.usedGb } : {}),
    ...(p.availGb !== undefined ? { availGb: p.availGb } : {}),
  };
}

function summarizeStoragePool(p: StoragePoolStatus): Record<string, unknown> {
  return {
    name: p.name,
    type: p.type,
    usedRatio: Math.round(p.usedRatio * 1000) / 1000,
    health: p.health,
    ...summarizeStorageCapacity(p),
    ...(p.content !== undefined && p.content.length > 0 ? { content: [...p.content] } : {}),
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
    storages: pools.map(summarizeStoragePool),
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

const OPEN_FW_SOURCES: ReadonlySet<string> = new Set(['0.0.0.0/0', '::/0', '0.0.0.0', '']);

function portMatchesRange(port: number, loRaw: string, hiRaw: string): boolean {
  const lo = Number.parseInt(loRaw, 10);
  const hi = Number.parseInt(hiRaw, 10);
  return Number.isInteger(lo) && Number.isInteger(hi) && port >= lo && port <= hi;
}

function portMatchesToken(port: number, token: string): boolean {
  const trimmed = token.trim();
  const sep = trimmed.includes(':') ? ':' : '-';
  if (trimmed.includes(sep)) {
    const [loRaw = '', hiRaw = ''] = trimmed.split(sep, 2);
    return portMatchesRange(port, loRaw, hiRaw);
  }
  return Number.parseInt(trimmed, 10) === port;
}

function matchesMacroPort(macro: string, port: number): boolean {
  if (macro === '') {
    return false;
  }
  const macroPorts = FIREWALL_MACRO_PORTS[macro.toUpperCase()] ?? [];
  return macroPorts.includes(port);
}

function matchesDportList(cleanDport: string, port: number): boolean {
  return cleanDport !== '' && cleanDport.split(',').some((tok) => portMatchesToken(port, tok));
}

function trimOptional(value: string | undefined): string {
  return value === undefined ? '' : value.trim();
}

function firewallSpecMatchesPort(dport: string, macro: string | undefined, port: number): boolean {
  const cleanMacro = trimOptional(macro);
  const cleanDport = dport.trim();
  if (cleanMacro === '' && cleanDport === '') {
    return true;
  }
  return matchesMacroPort(cleanMacro, port) || matchesDportList(cleanDport, port);
}

export function isOpenIngressFirewallRuleForPort(rule: FirewallRuleSummary, port: number): boolean {
  const isInbound = rule.direction !== 'out';
  return (
    rule.enabled &&
    isInbound &&
    rule.action === 'ACCEPT' &&
    OPEN_FW_SOURCES.has(rule.source.trim()) &&
    firewallSpecMatchesPort(rule.dport, rule.macro, port)
  );
}

function isBroadAdminRule(rule: FirewallRuleSummary): boolean {
  return ADMIN_PORT_NUMBERS.some((port) => isOpenIngressFirewallRuleForPort(rule, port));
}

export function analyzeNetworkAndFirewall(
  datacenterFirewallEnabled: boolean,
  rules: readonly FirewallRuleSummary[],
  bridges: readonly NetworkBridgeSummary[] = []
): Record<string, unknown> {
  const exposedAdminRules = rules.filter(isBroadAdminRule);
  return {
    datacenterFirewallEnabled,
    bridges: [...bridges],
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

function isBetterBackupRecord(candidate: BackupRecord, existing: BackupRecord): boolean {
  if (candidate.verified !== existing.verified) {
    return candidate.verified;
  }
  return candidate.lastBackupAgeHours < existing.lastBackupAgeHours;
}

function indexBestBackupByVmid(backups: readonly BackupRecord[]): Map<number, BackupRecord> {
  const byVmid = new Map<number, BackupRecord>();
  for (const rec of backups) {
    const prev = byVmid.get(rec.vmid);
    if (prev === undefined || isBetterBackupRecord(rec, prev)) {
      byVmid.set(rec.vmid, rec);
    }
  }
  return byVmid;
}

export function analyzePbsAndBackupCoverage(
  datastores: readonly PbsDatastoreSummary[],
  workloads: readonly WorkloadSummary[],
  backups: readonly BackupRecord[],
  rpoHours = 24
): Record<string, unknown> {
  const byVmid = indexBestBackupByVmid(backups);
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
    network: analyzeNetworkAndFirewall(
      input.datacenterFirewallEnabled,
      input.firewallRules,
      input.bridges
    ),
    backups: analyzePbsAndBackupCoverage(
      input.pbsDatastores,
      input.workloads,
      input.backups,
      input.rpoHours ?? 24
    ),
    snapshots: analyzeSnapshots(input.snapshots, input.staleSnapshotDays ?? 7),
  };
}
